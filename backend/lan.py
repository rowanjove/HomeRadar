"""Device state and active probing for the existing HomeRadar API."""

import ipaddress
import json
import os
import re
import threading
import time
from pathlib import Path

from collectors import command, epoch, link_ipv4, text, timestamp
from events import atomic_json

MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)
CATEGORIES = {"router", "phone", "computer", "tv", "iot", "other"}
CATEGORY_ORDER = ("router", "phone", "computer", "tv", "iot", "other")
CONNECTIONS = {"wired", "wifi24", "wifi5", "wifi"}
FLAP_TITLES = {"设备重新上线", "设备离线", "设备 IP 已变化"}
ACTIVITY_QUIET = 6 * 3600
DEVICE_HISTORY_LIMIT = 512
DEVICE_HISTORY_DAYS = 30
AUTO_PINGS_PER_SCAN = 5
AUTO_PING_INTERVAL = 300


def is_placeholder_name(name):
    if not name or not isinstance(name, str):
        return True
    trimmed = name.strip()
    if not trimmed:
        return True
    if trimmed.startswith("局域网设备"):
        return True
    if trimmed.endswith(" 设备"):
        return True
    if MAC.fullmatch(trimmed):
        return True
    if trimmed.lower() in {"unknown", "未知设备", "未知厂商", "private"}:
        return True
    return False


def device_offline_threshold(device):
    cat = (device.get("category") or "").lower()
    conn = (device.get("connection") or "").lower()
    name = (device.get("name") or device.get("detected_name") or "").lower()
    # 移动手机/平板/穿戴设备：锁屏后 Wi-Fi 进入深度 DTIM 省电休眠，设为 15 分钟（900 秒）
    if cat in {"phone", "tablet"} or any(k in name for k in ("phone", "iphone", "ipad", "pad", "watch", "k20", "k30")):
        return 900
    # Wi-Fi IoT 与电视等无线智能家居：心跳间隔较长，设为 10 分钟（600 秒）
    if conn.startswith("wifi") or cat in {"iot", "tv"}:
        return 600
    # 有线设备与网络基础设施：不断电通常保持连通，设为 5 分钟（300 秒）
    if conn == "wired" or cat in {"computer", "router"}:
        return 300
    return 600


def infer_category(name):
    if not name or not isinstance(name, str):
        return None
    n = name.lower()
    if any(k in n for k in ("ziluyou", "router", "gateway", "hub", "repeater", "route")) or re.search(r"\bap\b", n):
        return "router"
    if any(k in n for k in ("miap", "mibt", "lumi-", "yeelink", "midea", "haier", "uplus", "cuco", "plug", "sensor", "soundbox", "xiaoai", "speaker", "switch", "light", "lamp", "camera", "acpartner")):
        return "iot"
    if any(k in n for k in ("tv", "appletv", "chromecast", "mibox", "projector")):
        return "tv"
    if any(k in n for k in ("desktop", "laptop", "macbook", "thinkpad", "workstation", "surface")) or re.search(r"\bpc\b", n):
        return "computer"
    if any(k in n for k in ("iphone", "redmi", "android", "huawei", "galaxy", "oppo", "vivo", "phone", "pixel", "oneplus")):
        return "phone"
    return None


def infer_vendor(name):
    if not name or not isinstance(name, str):
        return None
    n = name.lower()
    if "lumi" in n:
        return "绿米联创 (Aqara)"
    if "yeelink" in n:
        return "易来 (Yeelight)"
    if "midea" in n:
        return "美的 (Midea)"
    if "haier" in n or "uplus" in n:
        return "海尔 (Haier)"
    if "cuco" in n:
        return "酷客 (CUCO)"
    if any(k in n for k in ("xiaoai", "soundbox", "redmi", "ziluyou", "xiaomi")):
        return "小米 (Xiaomi)"
    if "iphone" in n or "ipad" in n or "macbook" in n:
        return "Apple"
    if "huawei" in n:
        return "华为 (Huawei)"
    return None


def local_target(interface, value):
    address = link_ipv4(interface)
    if not address:
        return False
    try:
        target = ipaddress.IPv4Address(value)
        return target in address.network and target not in {address.network.network_address, address.network.broadcast_address}
    except ipaddress.AddressValueError:
        return False


def probe(ip):
    result = command(["ping", "-n", "-c", "1", "-W", "1", ip], timeout=2, env={**os.environ, "LC_ALL": "C"})
    if result is None:
        return "error", None
    output = result.stdout + result.stderr
    if result.returncode == 0:
        match = re.search(r"time=([0-9.]+)\s*ms", output)
        return "ok", round(float(match.group(1)), 2) if match else None
    if re.search(r"unreachable|no route|network is down|packet filtered", output, re.I):
        return "unreachable", None
    return ("timeout" if result.returncode == 1 else "error"), None


def default_gateway(interface):
    for line in (text("/proc/net/route", 16384) or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 4 and fields[0] == interface and fields[1] == "00000000":
            try:
                return str(ipaddress.IPv4Address(bytes.fromhex(fields[2])[::-1]))
            except ValueError:
                continue
    return None


def arp_records(payload, network):
    found = {}
    for line in payload.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not MAC.fullmatch(parts[1]):
            continue
        ip, mac = parts[:2]
        try:
            if ipaddress.IPv4Address(ip) not in network:
                continue
        except ValueError:
            continue
        vendor = re.sub(r'\(DUP:?\s*\d*\)', '', parts[2] if len(parts) >= 3 else "").strip(" ()")
        if vendor.lower() in {"", "unknown"}:
            vendor = "未知厂商"
        elif "locally administered" in vendor.lower():
            vendor = "私有/随机 MAC"
        found[mac.lower()] = (ip, vendor[:120])
    return found


class LAN:
    def __init__(self, interface, path, events, alert, arp_scan_fn=None):
        self.interface = interface
        self.path = Path(path)
        self.events = events
        self.alert = alert
        self.arp_scan_fn = arp_scan_fn
        self.lock = threading.RLock()
        self.persist_lock = threading.Lock()
        self.ping_lock = threading.Lock()
        self.ping_slots = threading.BoundedSemaphore(2)
        self.last_ping = -10
        self.devices = {}
        self.gateway_mac = None
        self.last_scan = ""
        self.sampled_at = None
        self.scanning = False
        self.scan_error = None
        self.last_logged_error = None
        self.manual_start = -60
        self.last_save = -300
        self.dirty = False
        self.revision = 0
        self.persisted_revision = 0
        self.ping_cursor = 0
        self.stopping = threading.Event()
        self.first_scan = True
        self.last_synced_router_sample = None
        self.activity_path = self.path.with_name("activity-settings.json")
        self.activity_categories = set(CATEGORIES) - {"iot"}
        self.quiet_at = {}
        self._load_activity()
        try:
            with self.path.open(encoding="utf-8") as stream:
                stored = json.load(stream)
                if not isinstance(stored, dict):
                    raise ValueError("invalid device database")
                for key, device in stored.items():
                    if not isinstance(device, dict):
                        continue
                    record = dict(device)
                    for field in ("first_seen", "last_seen"):
                        if field + "_at" not in record and (seen := epoch(record.get(field))) > 0:
                            record[field + "_at"] = timestamp(seen)
                    if record.get("latency_source") != "icmp":
                        record["latency_ms"] = None
                    if not record.get("latency_sampled_at"):
                        record["latency_ms"] = None
                    self.devices[key] = record
            self.first_scan = not bool(self.devices)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            # A malformed database must not be silently overwritten on startup.
            raise RuntimeError("HomeRadar 设备库不可读取") from None

    def _load_activity(self):
        try:
            with self.activity_path.open(encoding="utf-8") as stream:
                stored = json.load(stream)
            chosen = stored.get("categories") if isinstance(stored, dict) else None
            if isinstance(chosen, list) and all(isinstance(item, str) and item in CATEGORIES for item in chosen):
                self.activity_categories = set(chosen)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            print("[!] HomeRadar 活动类别设置不可读取，使用默认值", flush=True)

    def activity_view(self):
        with self.lock:
            chosen = set(self.activity_categories)
        return {"categories": [item for item in CATEGORY_ORDER if item in chosen], "quiet_hours": ACTIVITY_QUIET // 3600}

    def set_activity_categories(self, categories):
        if not isinstance(categories, list) or any(not isinstance(item, str) or item not in CATEGORIES for item in categories):
            return 400, {"error": "活动类别无效"}
        chosen = [item for item in CATEGORY_ORDER if item in categories]
        try:
            atomic_json(self.activity_path, {"categories": chosen}, mode=0o600, compact=True)
        except OSError:
            return 503, {"error": "活动设置保存失败"}
        with self.lock:
            self.activity_categories = set(chosen)
        return 200, self.activity_view()

    def activity_filter(self):
        with self.lock:
            allowed = set(self.activity_categories)
            categories = {mac: device.get("category") for mac, device in self.devices.items()}

        def include(item):
            if item.get("type") != "device":
                return True
            category = categories.get(item.get("device"), "other")
            return category in allowed if category in CATEGORIES else "other" in allowed

        return include

    def _allow_flap(self, mac, device, title, now):
        if title not in FLAP_TITLES:
            return True
        category = device.get("category")
        if category not in CATEGORIES:
            category = "other"
        if category in self.activity_categories:
            return True
        last = self.quiet_at.get(mac)
        if last is not None and now - last < ACTIVITY_QUIET:
            return False
        self.quiet_at[mac] = now
        return True

    def persist(self):
        try:
            mode = self.path.stat().st_mode & 0o777
        except FileNotFoundError:
            mode = 0o600
        with self.persist_lock:
            with self.lock:
                records = {key: dict(device) for key, device in self.devices.items()}
                revision = self.revision
            atomic_json(self.path, records, mode=mode, compact=True)
            with self.lock:
                self.persisted_revision = revision
                self.last_save = time.monotonic()
                self.dirty = self.revision != revision

    def flush(self):
        with self.lock:
            dirty = self.dirty
        if dirty:
            self.persist()

    def snapshot(self):
        with self.lock:
            records = [dict(device) for device in self.devices.values()]
            scanned, running, error, sampled = self.last_scan, self.scanning, self.scan_error, self.sampled_at
        now = time.time()
        for device in records:
            latency_at = epoch(device.get("latency_sampled_at"))
            if not latency_at or now - latency_at > AUTO_PING_INTERVAL * 2:
                device["latency_ms"] = None
                device["ping_result"] = None
        def address(device):
            try:
                return int(ipaddress.IPv4Address(device.get("ip")))
            except ValueError:
                return 2 ** 32
        records.sort(key=address)
        return {"status": "ok", "last_scan": scanned, "is_scanning": running, "scan_error": error, "sampled_at": sampled,
                "stats": {"total": len(records), "online": sum(item.get("status") == "online" for item in records),
                          "offline": sum(item.get("status") == "offline" for item in records),
                          "new_devices": sum(bool(item.get("is_new")) for item in records),
                          "unknown": sum(item.get("status") not in {"online", "offline"} for item in records)},
                "devices": records}

    def ping(self, ip):
        if not local_target(self.interface, ip):
            return 400, {"error": "Ping 仅允许当前局域网中的 IPv4 地址"}
        with self.ping_lock:
            now = time.monotonic()
            if now - self.last_ping < .8 or not self.ping_slots.acquire(blocking=False):
                return 429, {"error": "Ping 过于频繁，请稍后再试"}
            self.last_ping = now
        try:
            status, latency = probe(ip)
            return 200, {"ip": ip, "latency_ms": latency, "online": status == "ok", "result": status}
        finally:
            self.ping_slots.release()

    def update(self, data, delete=False):
        mac = data.get("mac")
        if not isinstance(mac, str) or not MAC.fullmatch(mac):
            return 400, {"error": "MAC 地址格式不正确"}
        key = mac.lower()
        name = data.get("name")
        category = data.get("category")
        vendor = data.get("vendor")
        connection = data.get("connection")
        if "name" in data and (not isinstance(name, str) or not name.strip() or
                               len(name.strip()) > 40 or any(ord(char) < 32 or ord(char) == 127 for char in name)):
            return 400, {"error": "设备名称需为 1–40 个字符"}
        if "vendor" in data and (not isinstance(vendor, str) or len(vendor.strip()) > 40 or
                                 any(ord(char) < 32 or ord(char) == 127 for char in vendor)):
            return 400, {"error": "设备品牌需为 0–40 个字符"}
        if "category" in data and (not isinstance(category, str) or category not in CATEGORIES):
            return 400, {"error": "未知设备分类"}
        if "connection" in data and connection not in CONNECTIONS | {"auto"}:
            return 400, {"error": "未知连接方式"}
        if "clear_new" in data and not isinstance(data["clear_new"], bool):
            return 400, {"error": "确认字段格式不正确"}
        for field in ("name", "category", "vendor", "connection"):
            if "expected_" + field in data and not isinstance(data["expected_" + field], str):
                return 400, {"error": "记录版本格式不正确"}
        with self.lock:
            device = self.devices.get(key)
            if device is None:
                return 404, {"error": "设备记录不存在"}
            for field in ("name", "category", "vendor"):
                expected = "expected_" + field
                if expected in data and (device.get(field) or "") != data[expected]:
                    return 409, {"error": "设备已在另一个会话修改，请关闭详情后重新打开"}
            if "expected_connection" in data:
                current_connection = device.get("connection") if device.get("connection_source") == "user" else "auto"
                if current_connection != data["expected_connection"]:
                    return 409, {"error": "设备已在另一个会话修改，请关闭详情后重新打开"}
            new_records = self.devices.copy()
            if delete:
                new_records.pop(key)
                title = "忘记设备"
                response = {"status": "deleted"}
            else:
                updated = dict(device)
                if name is not None:
                    updated.update(name=name.strip(), name_source="user")
                if "vendor" in data:
                    if vendor.strip():
                        updated.update(vendor=vendor.strip(), vendor_source="user")
                    else:
                        updated.pop("vendor_source", None)
                        updated["vendor"] = ""
                if category is not None:
                    updated.update(category=category, category_source="user")
                if connection == "auto":
                    updated.pop("connection", None)
                    updated.pop("connection_source", None)
                elif connection in CONNECTIONS:
                    updated.update(connection=connection, connection_source="user")
                if data.get("clear_new"):
                    updated["is_new"] = False
                if updated == device:
                    return 200, {"status": "ok", "device": device}
                new_records[key] = updated
                title = "更新设备资料" if any(field in data for field in ("name", "category", "vendor", "connection")) else "确认新设备"
                response = {"status": "ok", "device": updated}
            old_records = self.devices
            self.devices = new_records
            self.revision += 1
            revision = self.revision
            self.dirty = True
        try:
            self.persist()
        except OSError:
            with self.lock:
                if self.revision == revision:
                    self.devices = old_records
                    self.revision += 1
                    self.persisted_revision = self.revision
                    self.dirty = False
            return 503, {"error": "设备记录保存失败"}
        self.events.record("device", title, device_label(new_records.get(key, device)), device=key)
        return 200, response

    def acknowledge_new(self):
        with self.lock:
            changed = []
            records = self.devices.copy()
            for key, device in self.devices.items():
                if not device.get("is_new"):
                    continue
                updated = dict(device)
                updated["is_new"] = False
                records[key] = updated
                changed.append(key)
            if not changed:
                return 200, {"status": "ok", "updated": 0, "acknowledged_count": 0}
            old_records = self.devices
            self.devices = records
            self.revision += 1
            revision = self.revision
            self.dirty = True
        try:
            self.persist()
        except OSError:
            with self.lock:
                if self.revision == revision:
                    self.devices = old_records
                    self.revision += 1
                    self.persisted_revision = self.revision
                    self.dirty = False
            return 503, {"error": "设备记录保存失败"}
        self.events.record("device", "标记已知设备", f"已确认 {len(changed)} 台新设备")
        return 200, {"status": "ok", "updated": len(changed), "acknowledged_count": len(changed)}

    def device_category(self, mac):
        with self.lock:
            d = self.devices.get((mac or "").lower())
            return d.get("category") if d else None

    def sync_router_data(self, connections, sampled_at=None):
        if not connections or not isinstance(connections, dict):
            return 0
        with self.lock:
            if sampled_at and self.last_synced_router_sample == sampled_at:
                return 0
            updated_count = 0
            records = self.devices.copy()
            for mac, info in connections.items():
                if not isinstance(info, dict):
                    continue
                mac_key = mac.lower()
                device = records.get(mac_key)
                if device is None:
                    continue
                device = dict(device)
                changed = False
                r_name = (info.get("name") or "").strip()
                if r_name and not MAC.fullmatch(r_name):
                    if device.get("name_source") != "user":
                        if is_placeholder_name(device.get("name")) or device.get("name_source") == "router":
                            if device.get("name") != r_name:
                                device["name"] = r_name
                                device["name_source"] = "router"
                                changed = True
                    if not device.get("detected_name") or is_placeholder_name(device.get("detected_name")):
                        device["detected_name"] = r_name
                        changed = True
                    if device.get("category_source") != "user" and (device.get("category") in {None, "", "other"} or device.get("name_source") == "router"):
                        inferred = infer_category(r_name)
                        if inferred and inferred in CATEGORIES and inferred != device.get("category"):
                            device["category"] = inferred
                            changed = True
                    if device.get("vendor_source") != "user" and device.get("vendor") in {None, "", "未知厂商", "Private"}:
                        v = infer_vendor(r_name)
                        if v and v != device.get("vendor"):
                            device["vendor"] = v
                            changed = True
                link = info.get("connection")
                if device.get("connection_source") != "user" and link in CONNECTIONS and device.get("connection") != link:
                    device["connection"] = link
                    changed = True
                if changed:
                    records[mac_key] = device
                    updated_count += 1
            if updated_count > 0:
                self.devices = records
                self.dirty = True
                self.revision += 1
            if sampled_at:
                self.last_synced_router_sample = sampled_at
        if updated_count > 0:
            self.persist()
            self.events.record("network", "同步主路由设备", f"已更新 {updated_count} 台设备的名称、分类或连接方式")
        return updated_count

    def start_scan(self, manual):
        with self.lock:
            now = time.monotonic()
            if self.scanning:
                return 409, {"error": "局域网扫描正在运行"}
            if manual and now - self.manual_start < 12:
                return 429, {"error": "请间隔 12 秒后重新扫描"}
            self.scanning, self.scan_error = True, None
            if manual:
                self.manual_start = now
        if manual:
            threading.Thread(target=self._scan, args=(True,), name="manual-arp", daemon=True).start()
        else:
            self._scan(False)
        return 200, {"status": "scan_started"}

    def background(self):
        while not self.stopping.is_set():
            self.start_scan(False)
            self.stopping.wait(180)

    def _scan(self, manual):
        error = None
        try:
            self._observe(manual)
        except (OSError, RuntimeError, ValueError) as exc:
            error = str(exc) if type(exc) is RuntimeError else "无法采集或保存局域网设备"
            if manual or self.last_logged_error != error:
                self.events.record("network", "局域网扫描失败", error)
        finally:
            with self.lock:
                self.scanning, self.scan_error = False, error
                self.last_logged_error = error

    def _observe(self, manual):
        address = link_ipv4(self.interface)
        if not address or address.network.num_addresses > 1024:
            raise RuntimeError("当前网卡缺少可安全扫描的 IPv4 网段")
        if self.arp_scan_fn is not None:
            stdout = self.arp_scan_fn(self.interface)
        else:
            result = command(["arp-scan", "-I", self.interface, "-l", "-r", "1", "-t", "300"], timeout=13)
            if not result or result.returncode != 0:
                raise RuntimeError("ARP 探测失败或超时")
            stdout = result.stdout
        found = arp_records(stdout, address.network)
        gateway = default_gateway(self.interface)
        gw_mac = next((m for m, (ip, _) in found.items() if ip == gateway), None) if gateway else None
        self_mac = (text(f"/sys/class/net/{self.interface}/address", 100) or "").strip().lower()
        if MAC.fullmatch(self_mac):
            found[self_mac] = (str(address.ip), "本节点")
        tested = {}
        candidates = [(key, ip) for key, (ip, _) in found.items() if key != self_mac]
        if candidates:
            now_epoch = time.time()
            start = self.ping_cursor % len(candidates)
            rotated = candidates[start:] + candidates[:start]
            eligible = [(key, ip) for key, ip in rotated
                        if now_epoch - epoch(self.devices.get(key, {}).get("latency_sampled_at")) >= AUTO_PING_INTERVAL]
            selected = eligible[:AUTO_PINGS_PER_SCAN]
            self.ping_cursor = (start + len(selected)) % len(candidates)
            for key, ip in selected:
                if self.stopping.is_set():
                    break
                tested[key] = probe(ip)
        if self.stopping.is_set():
            return
        now = time.time()
        at = timestamp(now)
        legacy = at[:19].replace("T", " ")
        transitions = []
        alerts = []
        with self.lock:
            records = self.devices.copy()
            for mac, (ip, vendor) in found.items():
                old = self.devices.get(mac)
                if old is None:
                    device = {"mac": mac, "vendor": vendor, "name": "", "category": "other",
                              "first_seen": legacy, "first_seen_at": at, "is_new": True}
                    if mac == self_mac or ip == gateway:
                        device.update(detected_name="本节点" if mac == self_mac else "默认网关", category="router")
                    title = "发现新设备"
                else:
                    device = dict(old)
                    if device.get("vendor_source") != "user" and (not device.get("vendor") or device["vendor"] == "未知厂商"):
                        device["vendor"] = vendor
                    title = "设备重新上线" if old.get("status") == "offline" else "设备 IP 已变化" if old.get("ip") != ip else None
                device.update(ip=ip, status="online", last_seen=legacy, last_seen_at=at)
                if mac in tested:
                    result, latency = tested[mac]
                    device.update(latency_ms=latency, latency_source="icmp", ping_result=result,
                                  latency_sampled_at=at)
                elif old is None or old.get("ip") != ip:
                    device.update(latency_ms=None, latency_source=None, ping_result=None, latency_sampled_at=None)
                records[mac] = device
                if title and self._allow_flap(mac, device, title, now):
                    transitions.append({"type": "device", "title": title, "detail": device_label(device), "device": mac, "at": at})
                if old is None and not self.first_scan and mac != self_mac:
                    alerts.append((ip, mac, device_label(device), vendor))
            for key, device in self.devices.items():
                seen_at = epoch(device.get("last_seen_at") or device.get("last_seen"))
                threshold = device_offline_threshold(device)
                if key not in found and device.get("status") != "offline" and seen_at and now - seen_at > threshold:
                    ip = device.get("ip")
                    if ip:
                        ping_stat, ping_lat = probe(ip)
                        if ping_stat == "ok":
                            device_up = dict(device)
                            device_up.update(status="online", last_seen=legacy, last_seen_at=at,
                                             latency_ms=ping_lat, latency_source="icmp", ping_result="ok",
                                             latency_sampled_at=at)
                            records[key] = device_up
                            continue
                    records[key] = {**device, "status": "offline"}
                    if self._allow_flap(key, device, "设备离线", now):
                        transitions.append({"type": "device", "title": "设备离线", "detail": device_label(device), "device": key, "at": at})
            cutoff = now - DEVICE_HISTORY_DAYS * 86400
            def user_maintained(device):
                return (device.get("name_source") == "user" or bool(device.get("name")) or
                        device.get("category") not in {None, "", "other", "router"} or not device.get("is_new", False))
            for key, device in sorted(records.items(), key=lambda item: epoch(item[1].get("last_seen_at") or item[1].get("last_seen"))):
                if device.get("status") == "offline" and not user_maintained(device) and epoch(device.get("last_seen_at") or device.get("last_seen")) < cutoff:
                    records.pop(key, None)
            if len(records) > DEVICE_HISTORY_LIMIT:
                removable = sorted(((epoch(device.get("last_seen_at") or device.get("last_seen")), key)
                                    for key, device in records.items()
                                    if device.get("status") == "offline" and not user_maintained(device)))
                for _, key in removable[:max(0, len(records) - DEVICE_HISTORY_LIMIT)]:
                    records.pop(key, None)
            self.dirty = True
            self.revision += 1
            persist_now = bool(transitions) or time.monotonic() - self.last_save >= 300
            self.devices = records
            self.last_scan, self.sampled_at, self.first_scan = legacy, at, False
        if persist_now:
            self.persist()
        if gw_mac:
            if self.gateway_mac and self.gateway_mac != gw_mac:
                transitions.append({
                    "type": "network",
                    "title": "默认网关 MAC 地址变化",
                    "detail": f"网关 {gateway} MAC 由 {self.gateway_mac} 变为 {gw_mac}（保守告警，未自动阻断）",
                    "severity": "warn",
                    "dedup_key": f"gw-mac-{gateway}",
                    "at": at,
                })
            self.gateway_mac = gw_mac
        if manual:
            transitions.append({"type": "network", "title": "完成局域网扫描", "detail": f"观察到 {len(found)} 台设备", "at": at})
        self.events.record_many(transitions)
        for alert in alerts:
            self.alert(*alert, at)


def device_label(device):
    return (device.get("name") or device.get("detected_name") or device.get("ip") or "未知设备")[:100]
