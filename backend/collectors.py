"""Bounded, dependency-free collectors for the HomeRadar process."""

try:
    import fcntl
except ImportError:
    fcntl = None
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone


def timestamp(value=None):
    return datetime.fromtimestamp(time.time() if value is None else value, timezone.utc).astimezone().isoformat(timespec="milliseconds")


def epoch(value):
    try:
        if isinstance(value, str):
            value = re.sub(r"(\.\d{6})\d+(?=[+-]|Z|$)", r"\1", value).replace("Z", "+00:00")
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError, OverflowError):
        return 0


def text(path, limit=65536):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit)
    except OSError:
        return None


def number(path, divide=1):
    try:
        return int(text(path, 100)) / divide
    except (TypeError, ValueError):
        return None


def json_file(path, limit=65536):
    try:
        value = json.loads(text(path, limit) or "null")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def command(args, timeout=2, env=None):
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def link_ipv4(interface):
    if fcntl is None:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            name = struct.pack("256s", interface.encode()[:15])
            addr = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, name)[20:24])
            mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x891B, name)[20:24])
        return ipaddress.IPv4Interface(f"{addr}/{mask}")
    except (OSError, ValueError):
        return None


def key_values(payload, separator="="):
    return dict(line.split(separator, 1) for line in payload.splitlines() if separator in line)


def numeric(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def channel(frequency):
    if frequency == 2484:
        return 14
    if frequency == 5935:
        return 2
    if frequency is None:
        return None
    for low, high, offset in ((2412, 2472, 2407), (4910, 4980, 4000),
                              (5000, 5895, 5000), (5955, 7115, 5950)):
        if low <= frequency <= high and (frequency - offset) % 5 == 0:
            return (frequency - offset) // 5
    return None


class WPA:
    def __init__(self, interface):
        self.path = f"/run/wpa_supplicant/{interface}"
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            self.sock.bind(f"\0homenode-{os.getpid()}-{time.monotonic_ns()}")
            self.sock.settimeout(.5)
            self.sock.connect(self.path)
        except OSError:
            self.sock.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def query(self, request):
        self.sock.send(request.encode("ascii"))
        deadline = time.monotonic() + .6
        while time.monotonic() < deadline:
            response = self.sock.recv(65536).decode("utf-8", errors="replace")
            if not response.startswith("<"):
                return response
        raise TimeoutError


def parse_wpa_wifi(interface, status_raw, signal_raw=None):
    status = key_values(status_raw or "")
    mode = status.get("wpa_state")
    if not mode:
        return None
    if mode != "COMPLETED":
        return {"connected": False}
    signal = key_values(signal_raw or "")
    frequency = numeric(signal.get("FREQUENCY") or status.get("freq"))
    quality = None
    for line in (text("/proc/net/wireless", 8192) or "").splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == interface + ":":
            try:
                quality = float(fields[2].rstrip("."))
            except ValueError:
                pass
    return {
        "connected": True, "ssid": status.get("ssid"), "bssid": status.get("bssid"),
        "frequency_mhz": frequency, "freq": frequency, "channel": channel(frequency),
        "signal_dbm": numeric(signal.get("RSSI")), "rssi": numeric(signal.get("RSSI")),
        "bitrate_mbps": numeric(signal.get("LINKSPEED")), "signal_pct": None, "quality_raw": quality,
    }


def wifi_link(interface, pre_fetched=None):
    if isinstance(pre_fetched, dict) and pre_fetched.get("STATUS"):
        return parse_wpa_wifi(interface, pre_fetched.get("STATUS"), pre_fetched.get("SIGNAL_POLL"))
    try:
        with WPA(interface) as wpa:
            status_raw = wpa.query("STATUS")
            try:
                signal_raw = wpa.query("SIGNAL_POLL")
            except OSError:
                signal_raw = ""
    except OSError:
        return None
    return parse_wpa_wifi(interface, status_raw, signal_raw)


def nearby_points(response):
    points = []
    for line in response.splitlines()[1:]:
        parts = line.split("\t", 4)
        if len(parts) != 5 or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", parts[0], re.I):
            continue
        bssid, freq, rssi, flags, ssid = parts
        frequency = numeric(freq)
        known = [label for label, pattern in (("WPA3", "SAE"), ("WPA2", "WPA2"), ("WPA", "WPA-"), ("OWE", "OWE"), ("WEP", "WEP"))
                 if pattern in flags]
        security = " / ".join(known) if known else "开放" if flags == "[ESS]" else flags[:80] or None
        points.append({"bssid": bssid, "frequency_mhz": frequency, "channel": channel(frequency),
                       "signal_dbm": numeric(rssi), "security": security, "ssid": ssid[:128]})
    return sorted(points, key=lambda item: -(item["signal_dbm"] if item["signal_dbm"] is not None else -150))[:150]


class WifiScan:
    def __init__(self, interface, enabled, events, helper_scan=None):
        self.interface = interface
        self.enabled = enabled
        self.events = events
        self.helper_scan = helper_scan
        self.lock = threading.Lock()
        self.last_start = None
        self.data = {"scanning": False, "scanned_at": None, "access_points": [], "error": None}

    def snapshot(self):
        supported = self.enabled and (self.helper_scan is not None or os.path.exists(f"/run/wpa_supplicant/{self.interface}"))
        reason = None if supported else "部署配置已禁用无线扫描" if not self.enabled else "未找到无线控制接口"
        with self.lock:
            return {**self.data, "supported": supported, "reason": reason}

    def start(self):
        if not self.snapshot()["supported"]:
            return 503, "无线扫描当前不可用"
        with self.lock:
            now = time.monotonic()
            if self.data["scanning"]:
                return 409, "无线扫描正在进行"
            if self.last_start is not None and now - self.last_start < 45:
                return 429, "无线扫描冷却时间为 45 秒"
            self.last_start = now
            self.data.update(scanning=True, error=None)
        threading.Thread(target=self._scan, name="wifi-scan", daemon=True).start()
        return 202, None

    def _scan(self):
        error = "无线驱动拒绝扫描"
        points = None
        if self.helper_scan is not None and not os.access(f"/run/wpa_supplicant/{self.interface}", os.R_OK | os.W_OK):
            try:
                raw = self.helper_scan(self.interface)
                if raw and raw.startswith("bssid"):
                    points = nearby_points(raw)
                    error = None
                else:
                    error = "无法读取无线扫描结果"
            except Exception as exc:
                error = str(exc)[:100] or "无线扫描失败"
        else:
            try:
                with WPA(self.interface) as wpa:
                    if wpa.query("ATTACH").strip() == "OK":
                        try:
                            if wpa.query("SCAN").strip() == "OK":
                                error = "等待无线扫描结果超时"
                                deadline = time.monotonic() + 14
                                while time.monotonic() < deadline:
                                    try:
                                        event = wpa.sock.recv(4096).decode("utf-8", errors="replace")
                                    except socket.timeout:
                                        continue
                                    if "CTRL-EVENT-SCAN-RESULTS" in event:
                                        response = wpa.query("SCAN_RESULTS")
                                        if response.startswith("bssid"):
                                            points = nearby_points(response)
                                            error = None
                                        else:
                                            error = "无法读取无线扫描结果"
                                        break
                                    if "CTRL-EVENT-SCAN-FAILED" in event:
                                        error = "无线驱动报告扫描失败"
                                        break
                        finally:
                            try:
                                wpa.query("DETACH")
                            except OSError:
                                pass
            except OSError:
                error = "无线控制接口没有响应"
        with self.lock:
            self.data.update(scanning=False, error=error)
            if points is not None:
                self.data.update(scanned_at=timestamp(), access_points=points)
        self.events("network", "周边 Wi-Fi 扫描失败" if error else "完成周边 Wi-Fi 扫描",
                    error or f"观察到 {len(points)} 个热点")


class InterfaceSampler:
    """Tracks independent byte counters and rates for a single Linux netdev."""

    def __init__(self, interface):
        self.interface = interface
        self.previous = None

    def read(self, now):
        path = f"/sys/class/net/{self.interface}"
        rx = numeric(text(path + "/statistics/rx_bytes"))
        tx = numeric(text(path + "/statistics/tx_bytes"))
        index = numeric(text(path + "/ifindex"))
        if None in (rx, tx, index):
            self.previous = None
            return None
        rx_rate = tx_rate = None
        if self.previous is not None:
            old_time, old_index, old_rx, old_tx = self.previous
            dt = now - old_time
            if old_index == index and rx >= old_rx and tx >= old_tx and 0 < dt <= 60:
                rx_rate = round((rx - old_rx) / dt, 1)
                tx_rate = round((tx - old_tx) / dt, 1)
        self.previous = (now, index, rx, tx)
        return {
            "interface": self.interface,
            "rx_bytes": rx,
            "tx_bytes": tx,
            "rx_bytes_per_sec": rx_rate,
            "tx_bytes_per_sec": tx_rate,
            "down_kbps": scaled(rx_rate, 1024),
            "up_kbps": scaled(tx_rate, 1024),
            "total_rx_mb": scaled(rx, 1024 ** 2),
            "total_tx_mb": scaled(tx, 1024 ** 2),
        }


class SystemSampler:
    def __init__(self, interface, wpa_provider=None):
        self.interface = interface
        self.wpa_provider = wpa_provider
        self.lock = threading.Lock()
        self.previous_cpu = None
        self.wlan_tracker = InterfaceSampler(interface)
        self.tun_tracker = InterfaceSampler("tun0")
        self.previous_net = None  # Kept for test compatibility
        self.last_wifi = -60
        self.wifi = None
        self.sampled = -60
        self.data = {}

    def sample(self):
        now = time.monotonic()
        if not self.lock.acquire(blocking=False):
            return self.data
        try:
            if now - self.sampled >= 4.5:
                self.data = self._read(now)
                self.sampled = now
            return self.data
        finally:
            self.lock.release()

    def _read(self, now):
        usage = None
        stat = text("/proc/stat", 16384)
        if stat:
            try:
                ticks = [int(item) for item in stat.splitlines()[0].split()[1:9]]
                total, idle = sum(ticks), ticks[3] + ticks[4]
                if self.previous_cpu is not None:
                    dt, di = total - self.previous_cpu[0], idle - self.previous_cpu[1]
                    if dt > 0 and 0 <= di <= dt:
                        usage = round(100 * (dt - di) / dt, 1)
                self.previous_cpu = total, idle
            except (IndexError, ValueError):
                self.previous_cpu = None
        else:
            self.previous_cpu = None
        load = None
        try:
            load = [float(value) for value in (text("/proc/loadavg") or "").split()[:3]] or None
        except ValueError:
            pass
        cores = os.cpu_count() or 1
        temp = number("/sys/class/thermal/thermal_zone0/temp", 1000)
        cpu_paths = [f"/sys/devices/system/cpu/cpu{index}/cpufreq/" for index in range(cores)]
        cpu = {"usage_pct": usage, "temp_c": temp, "temperature_c": temp, "load_avg": load, "load": load,
               "cores": cores, "cores_mhz": [number(path + "scaling_cur_freq", 1000) for path in cpu_paths],
               "cores_max_mhz": [number(path + "scaling_max_freq", 1000) for path in cpu_paths]}
        info = {}
        for key, value in key_values(text("/proc/meminfo") or "", ":").items():
            if value.endswith(" kB") and (amount := numeric(value.split()[0])) is not None:
                info[key] = amount * 1024
        total, available = info.get("MemTotal"), info.get("MemAvailable")
        memory = size_pair(total, difference(total, available))
        memory.update(available_bytes=available, available_mb=scaled(available, 1024 ** 2),
                      reclaimable_bytes=memory_reclaimable(info))
        swap = size_pair(info.get("SwapTotal"), difference(info.get("SwapTotal"), info.get("SwapFree")))
        disk_total = disk_used = disk_available = None
        try:
            disk = os.statvfs("/")
            disk_total = disk.f_blocks * disk.f_frsize
            disk_available = disk.f_bavail * disk.f_frsize
            disk_used = (disk.f_blocks - disk.f_bfree) * disk.f_frsize
        except OSError:
            pass
        disk = {"total_bytes": disk_total, "used_bytes": disk_used, "available_bytes": disk_available, "mount": "/",
                "total_gb": scaled(disk_total, 1024 ** 3, 2), "used_gb": scaled(disk_used, 1024 ** 3, 2),
                "free_gb": scaled(disk_available, 1024 ** 3, 2), "percent": ratio(disk_used, disk_total)}
        elapsed = None
        try:
            elapsed = int(float((text("/proc/uptime") or "").split()[0]))
        except (ValueError, IndexError):
            pass
        day, hour, minute = (elapsed or 0) // 86400, (elapsed or 0) // 3600 % 24, (elapsed or 0) // 60 % 60
        sampled = timestamp()
        network = self._network(now)
        network["sampled_at"] = sampled
        return {"sampled_at": sampled, "cpu": cpu, "memory": memory, "swap": swap, "disk": disk,
                "network": network, "uptime_seconds": elapsed,
                "uptime": {"seconds": elapsed, "text": f"{day}天 {hour}小时 {minute}分" if elapsed is not None else None}}

    def _network(self, now):
        rx = tx = rx_rate = tx_rate = None
        path = f"/sys/class/net/{self.interface}"
        address = link_ipv4(self.interface)
        rx = numeric(text(path + "/statistics/rx_bytes"))
        tx = numeric(text(path + "/statistics/tx_bytes"))
        index = numeric(text(path + "/ifindex"))
        if None not in (rx, tx, index):
            if self.previous_net:
                old_time, old_index, old_rx, old_tx = self.previous_net
                if old_index == index and rx >= old_rx and tx >= old_tx and 0 < now - old_time <= 45:
                    rx_rate = round((rx - old_rx) / (now - old_time), 1)
                    tx_rate = round((tx - old_tx) / (now - old_time), 1)
            self.previous_net = now, index, rx, tx
        else:
            self.previous_net = None

        tun = self.tun_tracker.read(now)
        if now - self.last_wifi >= 25:
            pre = self.wpa_provider() if self.wpa_provider else None
            self.wifi = wifi_link(self.interface, pre)
            self.last_wifi = now

        return {"interface": self.interface, "ip": str(address.ip) if address else None,
                "cidr": str(address.network) if address else None, "rx_bytes": rx, "tx_bytes": tx,
                "rx_bytes_per_sec": rx_rate, "tx_bytes_per_sec": tx_rate, "wifi": self.wifi,
                "down_kbps": scaled(rx_rate, 1024), "up_kbps": scaled(tx_rate, 1024),
                "total_rx_mb": scaled(rx, 1024 ** 2), "total_tx_mb": scaled(tx, 1024 ** 2),
                "tun": tun,
                "traffic_note": "wlan0 为局域网物理接口计数，tun0 为代理隧道计数，二者存在重叠不可简单相加"}


def percentile95(values):
    """Nearest-rank P95. A smaller window cannot distinguish P95 from max."""
    ordered = sorted(v for v in values if v is not None)
    n = len(ordered)
    return ordered[(95 * n + 99) // 100 - 1] if n >= 20 else None


class QualitySampler:
    """Lightweight serial ICMP quality monitor for local gateway & Mesh nodes."""

    def __init__(self, events=None):
        self.events = events
        self.lock = threading.Lock()
        self.windows = {}  # role -> {"target": ip, "samples": deque(maxlen=60), "fail_streak": int, "last_success_at": str}
        self.latest = {"gateway": None, "mesh_node": None, "sampled_at": None}

    @staticmethod
    def ping_target(ip):
        res = command(["ping", "-n", "-c", "3", "-i", "0.2", "-W", "1", ip],
                      timeout=3.5, env={**os.environ, "LC_ALL": "C"})
        if res is None:
            return None
        out = res.stdout + res.stderr
        rtts = [float(m) for m in re.findall(r"time=([0-9.]+)\s*ms", out)]
        loss_m = re.search(r"([0-9]+(?:\.[0-9]+)?)%\s*packet loss", out)
        if not loss_m and len(rtts) != 3:
            return None
        loss = float(loss_m.group(1)) if loss_m else 0.0
        if not rtts and loss < 100:
            return None
        avg = round(sum(rtts) / len(rtts), 2) if rtts else None
        jitter = round(sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / (len(rtts) - 1), 2) if len(rtts) >= 2 else (0.0 if len(rtts) == 1 else None)
        return {"avg_ms": avg, "loss_pct": round(loss, 1), "jitter_ms": jitter, "rtts": rtts}

    def sample(self, gateway_ip, mesh_ip=None):
        targets = []
        if gateway_ip:
            targets.append(("gateway", gateway_ip))
        if mesh_ip and mesh_ip != gateway_ip:
            targets.append(("mesh_node", mesh_ip))

        now_iso = timestamp()
        now_ts = time.time()
        results = {"gateway": None, "mesh_node": None, "sampled_at": now_iso}
        for role, ip in targets:
            probe = self.ping_target(ip)
            with self.lock:
                win = self.windows.get(role)
                if not win or win["target"] != ip:
                    win = {"target": ip, "samples": deque(maxlen=60), "fail_streak": 0, "last_success_at": None}
                    self.windows[role] = win
                if probe is None:
                    # Local tool failures provide no evidence about reachability.
                    win["fail_streak"] = 0
                elif probe["avg_ms"] is not None:
                    win["fail_streak"] = 0
                    win["last_success_at"] = now_iso
                    win["samples"].append({"ts": now_ts, "avg_ms": probe["avg_ms"], "loss_pct": probe["loss_pct"], "jitter_ms": probe["jitter_ms"]})
                else:
                    win["fail_streak"] += 1
                    win["samples"].append({"ts": now_ts, "avg_ms": None, "loss_pct": 100.0, "jitter_ms": None})

                valid_rtts = [s["avg_ms"] for s in win["samples"] if s["avg_ms"] is not None]
                p95 = percentile95(valid_rtts)
                avg_win = round(sum(valid_rtts) / len(valid_rtts), 2) if valid_rtts else None
                loss_win = round(sum(s["loss_pct"] for s in win["samples"]) / len(win["samples"]), 1) if win["samples"] else None
                span_sec = int(win["samples"][-1]["ts"] - win["samples"][0]["ts"]) if len(win["samples"]) >= 2 else 0

                if win["fail_streak"] >= 2:
                    status = "unreachable"
                elif probe and ((probe["loss_pct"] or 0) > 0 or (probe["avg_ms"] or 0) >= 40):
                    status = "degraded"
                elif probe and probe["avg_ms"] is not None:
                    status = "good"
                else:
                    status = "unknown"

                results[role] = {
                    "target": ip,
                    "status": status,
                    "avg_ms": probe["avg_ms"] if probe else None,
                    "loss_pct": probe["loss_pct"] if probe else None,
                    "jitter_ms": probe["jitter_ms"] if probe else None,
                    "window_avg_ms": avg_win,
                    "p95_ms": round(p95, 2) if p95 is not None else None,
                    "window_loss_pct": loss_win,
                    "samples": len(win["samples"]),
                    "valid_samples": len(valid_rtts),
                    "window_span_sec": span_sec,
                    "sampled_at": now_iso,
                    "last_success_at": win["last_success_at"],
                }

        with self.lock:
            self.latest = results
        return results

    def snapshot(self):
        with self.lock:
            return dict(self.latest)


def scaled(value, scale, digits=1):
    return round(value / scale, digits) if value is not None else None


def difference(total, available):
    return max(0, total - available) if total is not None and available is not None else None


def ratio(value, total):
    return round(100 * value / total, 1) if value is not None and total else 0 if total == 0 else None


def size_pair(total, used):
    return {"total_bytes": total, "used_bytes": used, "total_mb": scaled(total, 1024 ** 2),
            "used_mb": scaled(used, 1024 ** 2), "percent": ratio(used, total)}


def memory_reclaimable(info):
    keys = ("Cached", "SReclaimable", "Shmem")
    if all(key in info for key in keys):
        return max(0, info["Cached"] + info["SReclaimable"] - info["Shmem"])
    return None
