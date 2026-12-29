"""Read-only snapshots and Mesh wireless monitoring for Xiaomi RA74/RA81 routers."""

from collections import deque
import json
import os
from pathlib import Path
import re
import threading
import time

from collectors import timestamp
from events import atomic_json
from lan import MAC, default_gateway, local_target

SUPPORTED_MAIN = {"RA74"}
SUPPORTED_MESH = {"RA74", "RA81"}
BAND_LABELS = {"wifi24": "2.4 GHz", "wifi5": "5 GHz", "wifi": "无线"}
SIGNAL_TREND_LIMIT = 16
DEVICE_ROAM_LIMIT = 12
GLOBAL_ROAM_LIMIT = 40
OFFLINE_RESET_MULTIPLIER = 3
TRACKER_RETENTION_SEC = 7 * 86400


def _env_int(name, default, low, high):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
        return max(low, min(high, value))
    except (TypeError, ValueError):
        return default


DEFAULT_CONFIG = {
    "poll_interval_sec": _env_int("HOMENODE_ROUTER_POLL_INTERVAL", 60, 30, 300),
    "weak_signal_threshold": _env_int("HOMENODE_WEAK_SIGNAL_THRESHOLD", 35, 10, 80),
    "recover_signal_threshold": _env_int("HOMENODE_RECOVER_SIGNAL_THRESHOLD", 45, 15, 100),
    "weak_duration_sec": _env_int("HOMENODE_WEAK_DURATION_SEC", 180, 60, 1800),
    "ignore_weak_categories": ["iot", "tv"],
}
if DEFAULT_CONFIG["recover_signal_threshold"] <= DEFAULT_CONFIG["weak_signal_threshold"]:
    DEFAULT_CONFIG["recover_signal_threshold"] = min(100, DEFAULT_CONFIG["weak_signal_threshold"] + 10)


class RouterError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def fetch(host, path, fingerprint=None, form=None, label="主路由"):
    # Lazy imports keep the unbound service's footprint close to its baseline.
    import hashlib
    import http.client
    import ssl
    from urllib.parse import urlencode

    connection = http.client.HTTPSConnection(host, timeout=8 if form is not None else 4,
                                             context=ssl._create_unverified_context())
    try:
        connection.connect()
        identity = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).digest()
        if fingerprint is not None and fingerprint != identity:
            raise RouterError(409, f"{label}的 HTTPS 证书已变化，请重新绑定")
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if form is not None else {}
        connection.request("POST" if form is not None else "GET", path,
                           body=urlencode(form).encode() if form is not None else None, headers=headers)
        with connection.getresponse() as response:
            if response.status in (301, 302, 303, 307, 308, 401, 403) and ";stok=" in path:
                raise RouterError(409, f"{label}会话已失效，请重新绑定")
            if response.status != 200:
                raise RouterError(502, f"{label}接口未返回正常响应")
            data = response.read(262145)
        if len(data) > 262144:
            raise RouterError(502, f"{label}响应超出大小限制")
        return data.decode("utf-8"), identity
    except RouterError:
        raise
    except (OSError, http.client.HTTPException, ValueError):
        message = f"{label}登录接口未及时响应" if form is not None else f"暂时无法读取{label}"
        raise RouterError(502, message) from None
    finally:
        connection.close()


def object_response(body, label="主路由"):
    try:
        data = json.loads(body)
    except ValueError:
        raise RouterError(502, f"{label}返回了无效数据") from None
    if not isinstance(data, dict):
        raise RouterError(502, f"{label}返回了无效数据")
    return data


def api_get(host, identity, token, endpoint, label="主路由"):
    body, _ = fetch(host, f"/cgi-bin/luci/;stok={token}{endpoint}", identity, label=label)
    data = object_response(body, label=label)
    if data.get("code") in (401, 403):
        raise RouterError(409, f"{label}会话已失效，请重新绑定")
    if data.get("code") != 0:
        raise RouterError(502, f"{label}暂未返回有效数据")
    return data


def authenticate(host, username, password, allowed_models=SUPPORTED_MAIN, label="主路由"):
    import hashlib
    import secrets

    html, identity = fetch(host, "/cgi-bin/luci/web", label=label)
    model = re.search(r"hardwareVersion:\s*'([^']+)'", html)
    key = re.search(r"key:\s*'([a-f0-9]{32})'", html)
    device = re.search(r"var deviceId\s*=\s*'([a-f0-9:]{17})'", html, re.I)
    hw = model[1].upper() if model else ""
    if not hw or hw not in allowed_models or not key or not device:
        supported = "/".join(sorted(allowed_models))
        raise RouterError(422, f"{label}型号未适配，当前支持小米 {supported}")
    nonce = f"0_{device[1]}_{int(time.time())}_{secrets.randbelow(10000)}"
    intermediate = hashlib.sha1((password + key[1]).encode()).hexdigest()
    proof = hashlib.sha1((nonce + intermediate).encode()).hexdigest()
    body, _ = fetch(host, "/cgi-bin/luci/api/xqsystem/login", identity,
                    {"username": username, "password": proof, "logtype": 2, "nonce": nonce}, label=label)
    result = object_response(body, label=label)
    token = result.get("token")
    if result.get("code") != 0 or not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{16,128}", token, re.I):
        raise RouterError(422, f"{label}登录失败，请检查用户名和密码")
    return identity, token, hw


def nonnegative(value):
    if isinstance(value, bool):
        return None
    try:
        text = str(value)
        if re.fullmatch(r"[0-9]{1,18}(?:\.[0-9]{1,4})?", text):
            number = int(text) if "." not in text else float(text)
            return number if number <= 9007199254740991 else None
    except (TypeError, ValueError):
        pass
    return None


def int_value(value):
    if isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def float_value(value):
    if isinstance(value, bool):
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def mac_index(rows):
    if not isinstance(rows, list):
        raise RouterError(502, "主路由设备数据格式异常")
    return {row["mac"].lower(): row for row in rows[:512] if isinstance(row, dict) and
            isinstance(row.get("mac"), str) and MAC.fullmatch(row["mac"])}


def signal_level(score, weak_threshold=35, recover_threshold=45):
    if not isinstance(score, int):
        return "unknown"
    if score < weak_threshold:
        return "weak"
    if score < max(recover_threshold, 70):
        return "fair"
    return "good"


def format_duration_zh(seconds):
    if seconds is None or seconds < 0:
        return "—"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} 秒"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} 分钟"
    hours = minutes // 60
    rem_min = minutes % 60
    if hours < 24:
        return f"{hours} 小时 {rem_min} 分钟" if rem_min else f"{hours} 小时"
    days = hours // 24
    rem_hr = hours % 24
    return f"{days} 天 {rem_hr} 小时" if rem_hr else f"{days} 天"


def parse_wifi_detail(data):
    radios = {}
    for item in (data.get("info") or []):
        if not isinstance(item, dict):
            continue
        ifname = item.get("ifname")
        band = "wifi24" if ifname == "wl1" else "wifi5" if ifname == "wl0" else None
        if not band:
            continue
        ch_info = item.get("channelInfo") if isinstance(item.get("channelInfo"), dict) else {}
        radios[band] = {
            "ssid": item.get("ssid"),
            "status": str(item.get("status", "")) == "1",
            "channel": int_value(ch_info.get("channel")) or int_value(item.get("channel")),
            "config_channel": str(item.get("channel", "")),
            "bandwidth": str(ch_info.get("bandwidth") or item.get("bandwidth") or ""),
            "txpwr": item.get("txpwr"),
            "ax": str(item.get("ax", "")) == "1",
            "txbf": int_value(item.get("txbf")),
            "hidden": str(item.get("hidden", "")) == "1",
            "noise_floor": int_value(item.get("signal")),
        }
    return radios


def parse_connect_devices(data):
    clients = {}
    for item in (data.get("list") or []):
        if not isinstance(item, dict):
            continue
        mac = item.get("mac")
        if not isinstance(mac, str) or not MAC.fullmatch(mac):
            continue
        idx = int_value(item.get("wifiIndex"))
        band = "wifi24" if idx == 1 else "wifi5" if idx == 2 else "wifi"
        sig = int_value(item.get("signal"))
        clients[mac.lower()] = {"band": band, "signal": sig}
    return clients


def parse_node_vitals(status_data):
    cpu = status_data.get("cpu") if isinstance(status_data.get("cpu"), dict) else {}
    mem = status_data.get("mem") if isinstance(status_data.get("mem"), dict) else {}
    hw = status_data.get("hardware") if isinstance(status_data.get("hardware"), dict) else {}
    mem_usage = float_value(mem.get("usage"))
    cpu_load = float_value(cpu.get("load"))
    uptime = float_value(status_data.get("upTime"))
    return {
        "hardware": hw.get("platform"),
        "version": hw.get("version"),
        "mac": hw.get("mac").lower() if isinstance(hw.get("mac"), str) and MAC.fullmatch(hw.get("mac")) else None,
        "cpu_load": round(cpu_load, 2) if cpu_load is not None else None,
        "mem_usage_pct": round(mem_usage * 100, 1) if mem_usage is not None else None,
        "mem_total": mem.get("total"),
        "uptime_sec": int(uptime) if uptime is not None and uptime >= 0 else None,
    }


def parse_topo_nodes(topo_data, main_host, interface):
    graph = topo_data.get("graph") if isinstance(topo_data.get("graph"), dict) else {}
    main_ip = graph.get("ip") if isinstance(graph.get("ip"), str) and local_target(interface, graph.get("ip")) else main_host
    nodes = [{
        "id": main_ip,
        "ip": main_ip,
        "role": "main",
        "name": (graph.get("name") or "主路由")[:60],
        "locale": (graph.get("locale") or "主节点")[:30],
        "hardware": (graph.get("hardware") or "RA74").upper(),
        "mode": int_value(graph.get("mode")),
    }]
    seen = {main_ip}
    for leaf in (graph.get("leafs") or [])[:8]:
        if not isinstance(leaf, dict):
            continue
        lip = leaf.get("ip")
        if not isinstance(lip, str) or lip in seen or not local_target(interface, lip):
            continue
        hw = str(leaf.get("hardware") or "").upper()
        seen.add(lip)
        nodes.append({
            "id": lip,
            "ip": lip,
            "role": "mesh",
            "name": (leaf.get("name") or f"Mesh 节点 ({lip})")[:60],
            "locale": (leaf.get("locale") or "子节点")[:30],
            "hardware": hw or "RA81",
            "mode": int_value(leaf.get("mode")),
        })
    return nodes


def make_base_devices(devices, status):
    identity = mac_index(devices.get("list"))
    traffic = mac_index(status.get("dev"))
    result = {}
    for mac in identity.keys() | traffic.keys():
        item = identity.get(mac, {})
        name = item.get("name") or item.get("oname")
        online = str(item.get("online", ""))
        parent = item.get("parent")
        parent_mac = parent.lower() if isinstance(parent, str) and MAC.fullmatch(parent) else ""
        row = traffic.get(mac)
        result[mac] = {
            "name": name[:80] if isinstance(name, str) else None,
            "online": online == "1" if online in {"0", "1"} else None,
            "connection": {"0": "wired", "1": "wifi24", "2": "wifi5", "3": "wifi"}.get(str(item.get("type"))),
            "parent_mac": parent_mac,
            "traffic": {key: nonnegative(row.get(field)) for key, field in (
                ("rx_bytes", "download"), ("tx_bytes", "upload"),
                ("rx_bytes_per_sec", "downspeed"), ("tx_bytes_per_sec", "upspeed"))} if row is not None else None,
        }
    return result, len(identity), len(traffic)


def parse_wan_traffic(status_data):
    wan = status_data.get("wan") if isinstance(status_data, dict) else None
    if not isinstance(wan, dict):
        return None
    return {
        "rx_bytes": nonnegative(wan.get("download")),
        "tx_bytes": nonnegative(wan.get("upload")),
        "rx_bytes_per_sec": nonnegative(wan.get("downspeed")),
        "tx_bytes_per_sec": nonnegative(wan.get("upspeed")),
    }


def extract_non_sensitive_config(vitals, radios):
    r24 = (radios or {}).get("wifi24") or {}
    r50 = (radios or {}).get("wifi5") or {}
    return {
        "version": (vitals or {}).get("version"),
        "w24_ch": r24.get("channel"),
        "w24_bw": r24.get("bandwidth"),
        "w24_pwr": r24.get("txpwr"),
        "w24_hidden": r24.get("hidden"),
        "w50_ch": r50.get("channel"),
        "w50_bw": r50.get("bandwidth"),
        "w50_pwr": r50.get("txpwr"),
        "w50_hidden": r50.get("hidden"),
    }


def validate_config(raw, base=None):
    cfg = dict(base or DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        raise RouterError(400, "监控配置格式无效")
    bounds = {
        "poll_interval_sec": (30, 300, "轮询间隔需在 30 至 300 秒之间"),
        "weak_signal_threshold": (10, 80, "弱信号阈值需在 10 至 80 之间"),
        "recover_signal_threshold": (15, 100, "恢复信号阈值需在 15 至 100 之间"),
        "weak_duration_sec": (60, 1800, "持续弱信号时长需在 60 至 1800 秒之间"),
    }
    for key, (low, high, msg) in bounds.items():
        if key not in raw or raw[key] is None:
            continue
        val = int_value(raw[key])
        if val is None or not low <= val <= high:
            raise RouterError(400, msg)
        cfg[key] = val
    if cfg["recover_signal_threshold"] < cfg["weak_signal_threshold"] + 5:
        raise RouterError(400, "恢复信号阈值必须至少高于弱信号阈值 5 分")
    if "ignore_weak_categories" in raw and isinstance(raw["ignore_weak_categories"], list):
        allowed = {"router", "phone", "computer", "tv", "iot", "other"}
        cfg["ignore_weak_categories"] = [c for c in raw["ignore_weak_categories"] if isinstance(c, str) and c in allowed]
    return cfg


class XiaomiMeshCollector:
    """Read-only RA74/RA81 data adapter. Binding owns authentication and the polling lock."""

    def discover(self, host, identity, token, interface):
        topo = api_get(host, identity, token, "/api/misystem/topo_graph", label="主路由")
        return parse_topo_nodes(topo, host, interface)

    def read_main(self, main, interface):
        host, identity, token = main["ip"], main["identity"], main["token"]
        # 1. Serial read-only GETs on main router (reusing existing session)
        devicelist = api_get(host, identity, token, "/api/misystem/devicelist", label="主路由")
        status_data = api_get(host, identity, token, "/api/misystem/status", label="主路由")
        try:
            topo_data = api_get(host, identity, token, "/api/misystem/topo_graph", label="主路由")
        except RouterError:
            topo_data = {}
        try:
            wifi_detail = api_get(host, identity, token, "/api/xqnetwork/wifi_detail_all", label="主路由")
        except RouterError:
            wifi_detail = {}
        try:
            main_stas = parse_connect_devices(
                api_get(host, identity, token, "/api/xqnetwork/wifi_connect_devices", label="主路由"))
            main_sta_ok = True
        except RouterError:
            main_stas = {}
            main_sta_ok = False

        base_devices, device_count, traffic_count = make_base_devices(devicelist, status_data)
        topo_nodes = parse_topo_nodes(topo_data, host, interface)

        node_ids = {node["id"] for node in topo_nodes}
        node_mac_to_id = {}
        # Map leaf parent MACs reported in main router devicelist
        for item in (devicelist.get("list") or []):
            if not isinstance(item, dict):
                continue
            imac = item.get("mac")
            if not isinstance(imac, str) or not MAC.fullmatch(imac):
                continue
            ips = item.get("ip") if isinstance(item.get("ip"), list) else []
            for entry in ips:
                if isinstance(entry, dict) and entry.get("ip") in node_ids:
                    node_mac_to_id[imac.lower()] = entry["ip"]

        return {
            "devices": (base_devices, device_count, traffic_count),
            "nodes": topo_nodes, "node_macs": node_mac_to_id,
            "stations": main_stas, "stations_ok": main_sta_ok,
            "vitals": parse_node_vitals(status_data), "radios": parse_wifi_detail(wifi_detail),
            "wan": parse_wan_traffic(status_data), "signal_scale": "xiaomi_raw",
            "signal_note": "路由器官方信号分值（非 dBm）",
        }

    def read_leaf(self, lip, session, label):
        leaf_status = api_get(lip, session["identity"], session["token"], "/api/misystem/status", label=label)
        try:
            leaf_wifi = api_get(lip, session["identity"], session["token"], "/api/xqnetwork/wifi_detail_all", label=label)
        except RouterError:
            leaf_wifi = {}
        leaf_stas = parse_connect_devices(
            api_get(lip, session["identity"], session["token"], "/api/xqnetwork/wifi_connect_devices", label=label))
        leaf_vitals = parse_node_vitals(leaf_status)
        leaf_radios = parse_wifi_detail(leaf_wifi)
        return leaf_vitals, leaf_radios, leaf_stas


class RouterBinding:
    def __init__(self, interface, events=None, config_path=None, on_sync=None,
                 session_cache_path=None, category_fn=None, on_config_snapshot=None, collector=None):
        self.collector = collector if collector is not None else XiaomiMeshCollector()
        self.interface = interface
        self.events = events
        self.config_path = Path(config_path) if config_path else None
        self.session_cache_path = Path(session_cache_path) if session_cache_path else None
        self.on_sync = on_sync
        self.category_fn = category_fn
        self.on_config_snapshot = on_config_snapshot
        self.lock = threading.Lock()
        self.config = dict(DEFAULT_CONFIG)
        self._load_config()
        # In-memory / tmpfs-only session bundle; passwords are never stored.
        self.binding = None
        self.last_attempt = float("-inf")
        self.last_poll_mono = float("-inf")
        self.last_cfg_check_mono = float("-inf")
        self.backoff_until = 0.0
        self.fail_streak = 0
        self.error = None
        # Stateful Mesh wireless trackers (bounded in memory)
        self.trackers = {}
        self.recent_roams = deque(maxlen=GLOBAL_ROAM_LIMIT)
        self.stopping = threading.Event()
        self.wakeup = threading.Event()
        self.thread = None
        self._restore_session_cache()

    def _restore_session_cache(self):
        if not self.session_cache_path or not self.session_cache_path.exists():
            return
        try:
            data = json.loads(self.session_cache_path.read_text(encoding="utf-8"))
            host = self.gateway()
            if not isinstance(data, dict) or data.get("host") != host:
                return
            main = data.get("main") or {}
            leaves_in = data.get("leaves") or {}
            leaves = {}
            for lip, lv in leaves_in.items():
                leaves[lip] = {
                    "ip": lv["ip"],
                    "identity": bytes.fromhex(lv["identity_hex"]),
                    "token": lv["token"],
                    "hardware": lv["hardware"],
                }
            self.binding = {
                "host": host,
                "main": {
                    "ip": main["ip"],
                    "identity": bytes.fromhex(main["identity_hex"]),
                    "token": main["token"],
                    "hardware": main["hardware"],
                },
                "leaves": leaves,
                "snapshot": None,
            }
        except (OSError, ValueError, KeyError, TypeError):
            self.binding = None

    def _save_session_cache_locked(self):
        if not self.session_cache_path:
            return
        if not self.binding or not isinstance(self.binding, dict):
            self._clear_session_cache()
            return
        try:
            self.session_cache_path.parent.mkdir(parents=True, exist_ok=True)
            main = self.binding["main"]
            payload = {
                "host": self.binding["host"],
                "main": {
                    "ip": main["ip"],
                    "identity_hex": main["identity"].hex(),
                    "token": main["token"],
                    "hardware": main["hardware"],
                },
                "leaves": {
                    lip: {
                        "ip": lv["ip"],
                        "identity_hex": lv["identity"].hex(),
                        "token": lv["token"],
                        "hardware": lv["hardware"],
                    }
                    for lip, lv in (self.binding.get("leaves") or {}).items()
                },
            }
            atomic_json(self.session_cache_path, payload, mode=0o600, compact=True)
        except OSError:
            pass

    def _clear_session_cache(self):
        if self.session_cache_path and self.session_cache_path.exists():
            try:
                self.session_cache_path.unlink()
            except OSError:
                pass

    def _load_config(self):
        if not self.config_path:
            return
        try:
            with self.config_path.open(encoding="utf-8") as stream:
                stored = json.load(stream)
            self.config = validate_config(stored, DEFAULT_CONFIG)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RouterError):
            print("[!] HomeRadar Mesh 监控配置不可读取，使用默认值", flush=True)

    def get_config(self):
        return dict(self.config)

    def update_config(self, raw):
        with self.lock:
            updated = validate_config(raw, self.config)
            if self.config_path:
                try:
                    atomic_json(self.config_path, updated, mode=0o600, compact=True)
                except OSError:
                    raise RouterError(503, "保存 Mesh 监控配置失败")
            self.config = updated
        self.wakeup.set()
        return updated

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stopping.clear()
        self.thread = threading.Thread(target=self._poll_loop, name="router-mesh-poller", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        self.wakeup.set()

    def _poll_loop(self):
        while not self.stopping.is_set():
            with self.lock:
                interval = self.config["poll_interval_sec"]
                bound = self.binding is not None
                elapsed = time.monotonic() - self.last_poll_mono
            wait_sec = 5 if not bound else max(1.0, interval - elapsed)
            self.wakeup.wait(wait_sec)
            self.wakeup.clear()
            if self.stopping.is_set():
                break
            with self.lock:
                if not self.binding:
                    continue
                if time.monotonic() - self.last_poll_mono < max(5, self.config["poll_interval_sec"] - 1):
                    continue
            self._background_sync()

    def poll_once(self):
        return self._background_sync()

    def _background_sync(self):
        if time.monotonic() < self.backoff_until:
            return
        if not self.lock.acquire(blocking=False):
            return
        sampled_at = None
        devices = None
        cfg_snapshots = None
        try:
            if not self.binding or not isinstance(self.binding, dict):
                return
            host = self.gateway()
            if not host or self.binding["host"] != host:
                return
            self.last_poll_mono = time.monotonic()
            snapshot = self._collect_mesh_locked()
            self._publish_snapshot(snapshot)
            self.error = snapshot.get("warning")
            self.fail_streak = 0
            self.backoff_until = 0.0
            sampled_at = snapshot["sampled_at"]
            devices = snapshot["devices"]
            cfg_snapshots = snapshot.get("config_snapshots")
        except RouterError as err:
            self.error = str(err)
            self.last_poll_mono = time.monotonic()
            self.fail_streak += 1
            if err.status == 409:
                delay = min(600, 60 * (2 ** min(4, self.fail_streak - 1)))
                self.backoff_until = time.monotonic() + delay
                if self.events:
                    self.events.record("network", "主路由会话异常", str(err), severity="warn", dedup_key="router-auth-err")
        except Exception as exc:
            self.error = f"轮询异常 ({type(exc).__name__})"
            self.last_poll_mono = time.monotonic()
            self.fail_streak += 1
        finally:
            self.lock.release()
        if sampled_at and devices and self.on_sync:
            try:
                self.on_sync(devices, sampled_at)
            except Exception:
                pass
        if cfg_snapshots and self.on_config_snapshot:
            now_mono = time.monotonic()
            if now_mono - self.last_cfg_check_mono >= 1800 or self.last_cfg_check_mono < 0:
                self.last_cfg_check_mono = now_mono
                try:
                    self.on_config_snapshot(cfg_snapshots)
                except Exception:
                    pass

    def gateway(self):
        host = default_gateway(self.interface)
        return host if host and local_target(self.interface, host) else None

    @staticmethod
    def _binding_host(binding):
        if binding is None:
            return None
        return binding[0] if isinstance(binding, tuple) else binding.get("host")

    def gateway_changed(self, binding=None):
        binding = self.binding if binding is None else binding
        return bool(binding and self._binding_host(binding) != self.gateway())

    def mesh_node_ips(self):
        binding = self.binding
        if not isinstance(binding, dict) or self.gateway_changed(binding):
            return []
        snap = binding.get("snapshot") or {}
        mesh = snap.get("mesh") or {}
        return [n["ip"] for n in (mesh.get("nodes") or []) if n.get("role") == "mesh" and n.get("online") and n.get("ip")]

    def _node_label(self, node_meta):
        if not node_meta:
            return "未知节点"
        locale = node_meta.get("locale")
        name = node_meta.get("name") or node_meta.get("ip")
        return f"{locale} · {name}" if locale and locale not in name else name

    def _collect_mesh_locked(self):
        """Serially poll main router + authenticated Mesh leaf nodes via unicast HTTPS."""
        cfg = dict(self.config)
        now = time.time()
        at = timestamp(now)
        sample = self.collector.read_main(self.binding["main"], self.interface)
        base_devices, device_count, traffic_count = sample["devices"]
        topo_nodes = sample["nodes"]
        main_stas, main_sta_ok = sample["stations"], sample["stations_ok"]

        node_summaries = []
        node_meta_by_id = {}
        node_mac_to_id = {}
        node_observations = {}
        warnings = []
        all_mesh_nodes_ok = main_sta_ok

        main_meta = topo_nodes[0]
        main_vitals = sample["vitals"]
        main_radios = sample["radios"]
        main_24 = sum(1 for v in main_stas.values() if v["band"] == "wifi24")
        main_5 = sum(1 for v in main_stas.values() if v["band"] == "wifi5")
        main_summary = {
            **main_meta,
            "label": self._node_label(main_meta),
            "online": True,
            "authenticated": True,
            "sta_ok": main_sta_ok,
            "error": None if main_sta_ok else "未读取到无线终端列表",
            "vitals": main_vitals,
            "radios": main_radios,
            "sta_counts": {"wifi24": main_24, "wifi5": main_5, "total": len(main_stas)},
            "sampled_at": at,
        }
        node_summaries.append(main_summary)
        node_meta_by_id[main_meta["id"]] = main_summary
        if main_vitals.get("mac"):
            node_mac_to_id[main_vitals["mac"]] = main_meta["id"]
        if main_sta_ok:
            node_observations[main_meta["id"]] = main_stas
        else:
            warnings.append("主路由无线终端接口读取失败")

        # 2. Serial read-only GETs on each discovered Mesh leaf node
        leaf_sessions = self.binding.get("leaves", {})
        for leaf in topo_nodes[1:]:
            lip = leaf["ip"]
            label = self._node_label(leaf)
            session = leaf_sessions.get(lip)
            if not session:
                all_mesh_nodes_ok = False
                err = "子节点未认证，请重新绑定主路由以同步 Mesh 节点"
                warnings.append(f"{label} 未认证")
                summary = {
                    **leaf, "label": label, "online": False, "authenticated": False,
                    "sta_ok": False, "error": err, "vitals": None, "radios": {},
                    "sta_counts": {"wifi24": 0, "wifi5": 0, "total": 0}, "sampled_at": None,
                }
                node_summaries.append(summary)
                node_meta_by_id[leaf["id"]] = summary
                continue
            try:
                leaf_vitals, leaf_radios, leaf_stas = self.collector.read_leaf(lip, session, label)
                c24 = sum(1 for v in leaf_stas.values() if v["band"] == "wifi24")
                c5 = sum(1 for v in leaf_stas.values() if v["band"] == "wifi5")
                summary = {
                    **leaf, "label": label, "online": True, "authenticated": True,
                    "sta_ok": True, "error": None, "vitals": leaf_vitals, "radios": leaf_radios,
                    "sta_counts": {"wifi24": c24, "wifi5": c5, "total": len(leaf_stas)}, "sampled_at": at,
                }
                node_summaries.append(summary)
                node_meta_by_id[leaf["id"]] = summary
                if leaf_vitals.get("mac"):
                    node_mac_to_id[leaf_vitals["mac"]] = leaf["id"]
                node_observations[leaf["id"]] = leaf_stas
            except RouterError as err:
                all_mesh_nodes_ok = False
                warnings.append(str(err))
                summary = {
                    **leaf, "label": label, "online": False, "authenticated": err.status != 409,
                    "sta_ok": False, "error": str(err), "vitals": None, "radios": {},
                    "sta_counts": {"wifi24": 0, "wifi5": 0, "total": 0}, "sampled_at": None,
                }
                node_summaries.append(summary)
                node_meta_by_id[leaf["id"]] = summary

        node_mac_to_id.update(sample["node_macs"])

        wireless_clients, sticky_clients = self._evaluate_wireless_locked(
            now, at, base_devices, node_observations, node_meta_by_id, node_mac_to_id,
            all_mesh_nodes_ok, cfg, signal_scale=sample["signal_scale"])

        wireless_by_mac = {item["mac"]: item for item in wireless_clients}
        for mac, dev in base_devices.items():
            if mac in wireless_by_mac:
                dev["wireless"] = wireless_by_mac[mac]

        roams_24h = sum(1 for ev in self.recent_roams if ev.get("kind") == "node_roam" and now - ev.get("ts", 0) <= 86400)
        band_switches_24h = sum(1 for ev in self.recent_roams if ev.get("kind") == "band_switch" and now - ev.get("ts", 0) <= 86400)
        wan_traffic = sample["wan"]
        config_snapshots = [
            {"node_id": main_meta["id"], "node_label": main_summary["label"],
             "snapshot": extract_non_sensitive_config(main_vitals, main_radios)}
        ]
        for ns in node_summaries[1:]:
            if ns.get("online") and ns.get("vitals") is not None:
                config_snapshots.append({
                    "node_id": ns["id"], "node_label": ns["label"],
                    "snapshot": extract_non_sensitive_config(ns.get("vitals"), ns.get("radios")),
                })

        mesh_view = {
            "sampled_at": at,
            "complete": all_mesh_nodes_ok,
            "warning": "；".join(warnings) if warnings else None,
            "signal_scale": sample["signal_scale"],
            "signal_note": sample["signal_note"],
            "config": cfg,
            "wan": wan_traffic,
            "summary": {
                "nodes_total": len(node_summaries),
                "nodes_online": sum(1 for n in node_summaries if n["online"]),
                "wireless_online": len(wireless_clients),
                "wifi5_online": sum(1 for c in wireless_clients if c["band"] == "wifi5"),
                "wifi24_online": sum(1 for c in wireless_clients if c["band"] == "wifi24"),
                "suspected_sticky": len(sticky_clients),
                "roams_24h": roams_24h,
                "band_switches_24h": band_switches_24h,
            },
            "nodes": node_summaries,
            "clients": wireless_clients,
            "sticky_clients": sticky_clients,
            "recent_roams": [{k: v for k, v in ev.items() if k != "ts"} for ev in list(self.recent_roams)[:30]],
        }
        return {
            "sampled_at": at,
            "device_count": device_count,
            "traffic_count": traffic_count,
            "wan": wan_traffic,
            "config_snapshots": config_snapshots,
            "devices": base_devices,
            "mesh": mesh_view,
            "warning": mesh_view["warning"],
        }

    def _evaluate_wireless_locked(self, now, at, base_devices, node_observations, node_meta_by_id,
                                  node_mac_to_id, all_mesh_nodes_ok, cfg, signal_scale="xiaomi_raw"):
        observed = {}
        for node_id, stas in node_observations.items():
            for mac, info in stas.items():
                observed.setdefault(mac, []).append((node_id, info["band"], info["signal"]))

        offline_gap = max(180, cfg["poll_interval_sec"] * OFFLINE_RESET_MULTIPLIER)
        weak_th = cfg["weak_signal_threshold"]
        recover_th = cfg["recover_signal_threshold"]
        weak_dur_th = cfg["weak_duration_sec"]
        multi_node_online = sum(1 for n in node_meta_by_id.values() if n["online"]) >= 2
        new_events = []
        wireless_clients = []
        sticky_clients = []

        for mac, sightings in observed.items():
            dev = base_devices.get(mac, {})
            display_name = (dev.get("name") or mac)[:80]
            parent_node_id = node_mac_to_id.get(dev.get("parent_mac") or "")

            ambiguous = len(sightings) > 1
            if not ambiguous:
                curr_node, curr_band, curr_signal = sightings[0]
            else:
                preferred = [s for s in sightings if s[0] == parent_node_id]
                chosen = preferred[0] if preferred else max(sightings, key=lambda s: s[2] if isinstance(s[2], int) else -1)
                curr_node, curr_band, curr_signal = chosen

            tr = self.trackers.get(mac)
            if tr is None:
                tr = {
                    "mac": mac,
                    "name": display_name,
                    "node_id": curr_node,
                    "band": curr_band,
                    "node_since": now,
                    "last_seen": now,
                    "last_signal": curr_signal,
                    "trend": deque(maxlen=SIGNAL_TREND_LIMIT),
                    "roam_history": deque(maxlen=DEVICE_ROAM_LIMIT),
                    "roam_count": 0,
                    "band_switch_count": 0,
                    "last_roam_at": None,
                    "weak_since": None,
                    "weak_status": "normal",
                }
                self.trackers[mac] = tr
            else:
                tr["name"] = display_name
                prev_seen = tr["last_seen"]
                continuous = (now - prev_seen) <= offline_gap
                prev_node = tr["node_id"]
                prev_band = tr["band"]
                prev_signal = tr["last_signal"]

                node_changed = prev_node != curr_node
                band_changed = prev_band != curr_band

                if not continuous:
                    # Returned after offline/sleep gap: reset baseline, do not fabricate roam event.
                    if all_mesh_nodes_ok and not ambiguous:
                        tr["node_id"] = curr_node
                        tr["band"] = curr_band
                        tr["node_since"] = now
                        tr["weak_since"] = None
                        tr["weak_status"] = "normal"
                elif all_mesh_nodes_ok and not ambiguous:
                    if node_changed:
                        dwell_sec = int(max(0, now - tr["node_since"]))
                        from_label = self._node_label(node_meta_by_id.get(prev_node))
                        to_label = self._node_label(node_meta_by_id.get(curr_node))
                        rec = {
                            "kind": "node_roam",
                            "at": at,
                            "ts": now,
                            "mac": mac,
                            "name": display_name,
                            "from_node": prev_node,
                            "from_label": from_label,
                            "from_signal": prev_signal,
                            "to_node": curr_node,
                            "to_label": to_label,
                            "to_signal": curr_signal,
                            "band": curr_band,
                            "dwell_sec": dwell_sec,
                        }
                        tr["roam_history"].appendleft(rec)
                        self.recent_roams.appendleft(rec)
                        tr["roam_count"] += 1
                        tr["last_roam_at"] = at
                        tr["node_id"] = curr_node
                        tr["node_since"] = now
                        if tr["weak_status"] == "suspected_sticky":
                            new_events.append({
                                "type": "network",
                                "title": "切换节点后重评估弱信号",
                                "detail": f"{display_name}：已切至 {to_label}（信号分值 {curr_signal}），解除原节点疑似粘滞标记",
                                "device": mac,
                                "at": at,
                            })
                        tr["weak_since"] = None
                        tr["weak_status"] = "normal"
                        sig_from = prev_signal if prev_signal is not None else "—"
                        sig_to = curr_signal if curr_signal is not None else "—"
                        new_events.append({
                            "type": "network",
                            "title": "Mesh 节点漫游",
                            "detail": f"{display_name}：{from_label} (分值 {sig_from}) → {to_label} (分值 {sig_to}) · {BAND_LABELS.get(curr_band, curr_band)}",
                            "device": mac,
                            "at": at,
                        })
                    if band_changed:
                        to_label = self._node_label(node_meta_by_id.get(curr_node))
                        rec = {
                            "kind": "band_switch",
                            "at": at,
                            "ts": now,
                            "mac": mac,
                            "name": display_name,
                            "node": curr_node,
                            "node_label": to_label,
                            "from_band": prev_band,
                            "to_band": curr_band,
                            "from_signal": prev_signal,
                            "to_signal": curr_signal,
                        }
                        tr["roam_history"].appendleft(rec)
                        self.recent_roams.appendleft(rec)
                        tr["band_switch_count"] += 1
                        tr["band"] = curr_band
                        if curr_band != "wifi5":
                            tr["weak_since"] = None
                            tr["weak_status"] = "normal"
                        sig_to = curr_signal if curr_signal is not None else "—"
                        new_events.append({
                            "type": "network",
                            "title": "无线频段切换",
                            "detail": f"{display_name}：{to_label} · {BAND_LABELS.get(prev_band, prev_band)} → {BAND_LABELS.get(curr_band, curr_band)} (分值 {sig_to})",
                            "device": mac,
                            "at": at,
                        })
                tr["last_seen"] = now
                tr["last_signal"] = curr_signal

            tr["trend"].append({
                "at": at,
                "node_id": tr["node_id"],
                "band": tr["band"],
                "signal": curr_signal,
            })

            # 5GHz sustained weak signal / suspected sticky evaluation (complete polls only)
            ignore_cats = set(cfg.get("ignore_weak_categories") or [])
            dev_cat = self.category_fn(mac) if self.category_fn else None
            if all_mesh_nodes_ok and not ambiguous and dev_cat not in ignore_cats:
                if tr["band"] == "wifi5" and isinstance(curr_signal, int):
                    node_label = self._node_label(node_meta_by_id.get(tr["node_id"]))
                    if curr_signal < weak_th:
                        if tr["weak_since"] is None:
                            tr["weak_since"] = now
                        weak_dur = int(max(0, now - tr["weak_since"]))
                        if weak_dur >= weak_dur_th:
                            if tr["weak_status"] != "suspected_sticky":
                                tr["weak_status"] = "suspected_sticky"
                                hint = "（可能为疑似粘滞或覆盖弱区）" if multi_node_online else "（持续弱信号）"
                                new_events.append({
                                    "type": "network",
                                    "title": "疑似粘滞 / 持续弱信号",
                                    "detail": f"{display_name}：5GHz 在 {node_label} 信号分值 {curr_signal} (<{weak_th}) 已持续 {format_duration_zh(weak_dur)}{hint}",
                                    "device": mac,
                                    "at": at,
                                })
                        elif tr["weak_status"] != "suspected_sticky":
                            tr["weak_status"] = "weak_observing"
                    elif curr_signal >= recover_th:
                        if tr["weak_status"] == "suspected_sticky":
                            new_events.append({
                                "type": "network",
                                "title": "弱信号状态恢复",
                                "detail": f"{display_name}：5GHz 在 {node_label} 信号分值恢复至 {curr_signal} (≥{recover_th})",
                                "device": mac,
                                "at": at,
                            })
                        tr["weak_since"] = None
                        tr["weak_status"] = "normal"
                elif tr["band"] != "wifi5":
                    tr["weak_since"] = None
                    tr["weak_status"] = "normal"

            node_meta = node_meta_by_id.get(tr["node_id"])
            weak_dur = int(max(0, now - tr["weak_since"])) if tr["weak_since"] is not None else 0
            dwell_sec = int(max(0, now - tr["node_since"]))
            client_view = {
                "mac": mac,
                "name": display_name,
                "node_id": tr["node_id"],
                "node_name": node_meta.get("name") if node_meta else tr["node_id"],
                "node_locale": node_meta.get("locale") if node_meta else None,
                "node_label": self._node_label(node_meta),
                "band": tr["band"],
                "band_label": BAND_LABELS.get(tr["band"], tr["band"]),
                "signal_score": curr_signal,
                "signal_level": signal_level(curr_signal, weak_th, recover_th),
                "signal_scale": signal_scale,
                "handoff_overlap": ambiguous,
                "node_since": timestamp(tr["node_since"]),
                "node_dwell_sec": dwell_sec,
                "weak_status": tr["weak_status"],
                "weak_since": timestamp(tr["weak_since"]) if tr["weak_since"] is not None else None,
                "weak_duration_sec": weak_dur,
                "roam_count": tr["roam_count"],
                "band_switch_count": tr["band_switch_count"],
                "last_roam_at": tr["last_roam_at"],
                "signal_trend": list(tr["trend"]),
                "roam_history": [{k: v for k, v in ev.items() if k != "ts"} for ev in tr["roam_history"]],
            }
            wireless_clients.append(client_view)
            if tr["weak_status"] == "suspected_sticky":
                sticky_clients.append(client_view)

        if all_mesh_nodes_ok:
            stale_macs = []
            for mac, tr in self.trackers.items():
                if mac not in observed:
                    if now - tr["last_seen"] > offline_gap:
                        tr["weak_since"] = None
                        tr["weak_status"] = "normal"
                    if now - tr["last_seen"] > TRACKER_RETENTION_SEC:
                        stale_macs.append(mac)
            for mac in stale_macs:
                del self.trackers[mac]

        if new_events and self.events:
            self.events.record_many(new_events)

        status_rank = {"suspected_sticky": 0, "weak_observing": 1, "normal": 2}
        band_rank = {"wifi5": 0, "wifi24": 1, "wifi": 2}
        wireless_clients.sort(key=lambda c: (
            status_rank.get(c["weak_status"], 2),
            band_rank.get(c["band"], 2),
            c["signal_score"] if isinstance(c["signal_score"], int) else 999,
            c["name"].lower(),
        ))
        return wireless_clients, sticky_clients

    def _publish_snapshot(self, snapshot):
        # Writers hold self.lock across router I/O. Readers retain one published
        # binding and never walk the mutable trackers or wait for a network call.
        snapshot["history_by_mac"] = {
            mac: [{k: v for k, v in ev.items() if k != "ts"} for ev in tracker["roam_history"]]
            for mac, tracker in self.trackers.items() if tracker.get("roam_history")
        }
        self.binding = {**self.binding, "snapshot": snapshot}

    def status(self):
        return self._status_unlocked()

    def _status_unlocked(self):
        binding = self.binding
        changed = self.gateway_changed(binding)
        is_tuple = isinstance(binding, tuple)
        snapshot = (binding[3] if is_tuple else binding.get("snapshot")) if binding and not changed else None
        mesh = snapshot.get("mesh") if snapshot else None
        summary = mesh.get("summary") if mesh else {}
        return {
            "gateway": self.gateway(),
            "bound": binding is not None,
            "gateway_changed": changed,
            "router": self._binding_host(binding) if binding else None,
            "model": (f"小米 {binding['main']['hardware']}" if not is_tuple else "小米 RA74") if binding else None,
            "sampled_at": snapshot["sampled_at"] if snapshot else None,
            "device_count": snapshot["device_count"] if snapshot else None,
            "traffic_count": snapshot["traffic_count"] if snapshot else None,
            "mesh_nodes_total": summary.get("nodes_total"),
            "mesh_nodes_online": summary.get("nodes_online"),
            "wireless_online": summary.get("wireless_online"),
            "suspected_sticky": summary.get("suspected_sticky"),
            "roams_24h": summary.get("roams_24h"),
            "config": dict(self.config),
            "error": self.error,
        }

    def mesh_snapshot(self):
        binding = self.binding
        if not binding:
            return {"bound": False, "config": dict(self.config), "gateway": self.gateway()}
        if self.gateway_changed(binding):
            return {"bound": False, "gateway_changed": True, "config": dict(self.config),
                    "error": "当前网关已变化，请重新绑定主路由"}
        snapshot = binding[3] if isinstance(binding, tuple) else binding.get("snapshot")
        if not snapshot:
            return {"bound": True, "router": self._binding_host(binding), "model": "小米 RA74",
                    "sampled_at": None, "error": self.error, "config": dict(self.config),
                    "nodes": [], "clients": [], "sticky_clients": [], "recent_roams": [], "summary": {}}
        return {
            "bound": True,
            "router": binding["host"] if isinstance(binding, dict) else binding[0],
            "model": f"小米 {binding['main']['hardware']}" if isinstance(binding, dict) else "小米 RA74",
            "sampled_at": snapshot["sampled_at"],
            "error": self.error,
            **(snapshot.get("mesh") or {}),
            "config": dict(self.config),
        }

    def device(self, mac):
        binding = self.binding
        if not binding:
            return {"bound": False}
        if self.gateway_changed(binding):
            return {"bound": False, "gateway_changed": True, "error": "当前网关已变化，请重新绑定主路由"}
        snapshot = binding[3] if isinstance(binding, tuple) else binding.get("snapshot")
        if not snapshot:
            return {"bound": True, "sampled_at": None, "device": None, "roam_history": [], "config": dict(self.config)}
        row = snapshot["devices"].get(mac)
        roam_history = snapshot.get("history_by_mac", {}).get(mac, [])
        return {
            "bound": True,
            "sampled_at": snapshot["sampled_at"],
            "device": row,
            "roam_history": roam_history,
            "signal_scale": snapshot.get("mesh", {}).get("signal_scale", "xiaomi_raw"),
            "config": dict(self.config),
            "error": self.error,
        }

    def connection_snapshot(self):
        binding = self.binding
        if not binding or self.gateway_changed(binding):
            return None, {}
        snapshot = binding[3] if isinstance(binding, tuple) else binding.get("snapshot")
        if not snapshot:
            return None, {}
        return snapshot["sampled_at"], snapshot["devices"]

    def wan_and_traffic_summary(self):
        binding = self.binding
        if not binding or self.gateway_changed(binding) or isinstance(binding, tuple):
            return {"bound": False, "wan": None, "top_devices": []}
        snapshot = binding.get("snapshot")
        if not snapshot:
            return {"bound": True, "wan": None, "top_devices": [], "sampled_at": None}
        top = []
        for mac, dev in (snapshot.get("devices") or {}).items():
            tr = dev.get("traffic")
            if not tr:
                continue
            rx_s = tr.get("rx_bytes_per_sec") or 0
            tx_s = tr.get("tx_bytes_per_sec") or 0
            rx_b = tr.get("rx_bytes") or 0
            tx_b = tr.get("tx_bytes") or 0
            if rx_s or tx_s or rx_b or tx_b:
                top.append({
                    "mac": mac,
                    "name": dev.get("name") or mac,
                    "online": dev.get("online"),
                    "connection": dev.get("connection"),
                    **tr,
                })
        top.sort(key=lambda d: ((d.get("rx_bytes_per_sec") or 0) + (d.get("tx_bytes_per_sec") or 0), (d.get("rx_bytes") or 0) + (d.get("tx_bytes") or 0)), reverse=True)
        return {
            "bound": True,
            "sampled_at": snapshot.get("sampled_at"),
            "wan": snapshot.get("wan"),
            "top_devices": top[:15],
        }

    def run(self, action, data):
        if not self.lock.acquire(blocking=False):
            raise RouterError(409, "主路由操作正在进行")
        try:
            if action == "unbind":
                self.binding = None
                self.error = None
                self.trackers.clear()
                self.recent_roams.clear()
                self._clear_session_cache()
                self.wakeup.set()
                return self._status_unlocked()
            now = time.monotonic()
            if now - self.last_attempt < 6:
                raise RouterError(429, "请间隔 6 秒再操作主路由")
            host = self.gateway()
            if not host:
                raise RouterError(503, "未找到当前网卡的局域网网关")
            if action == "bind":
                username, password = data.get("username", ""), data.get("password")
                if (not isinstance(username, str) or len(username) > 80 or
                        not isinstance(password, str) or not 1 <= len(password) <= 256):
                    raise RouterError(400, "请输入有效的路由器登录信息")
                user = username.strip() or "admin"
                self.last_attempt = now
                identity, token, hw = authenticate(host, user, password, SUPPORTED_MAIN, label="主路由")
                leaves = {}
                try:
                    topo_nodes = self.collector.discover(host, identity, token, self.interface)
                except RouterError:
                    topo_nodes = []
                for leaf in topo_nodes[1:]:
                    lip = leaf["ip"]
                    try:
                        l_id, l_tok, l_hw = authenticate(lip, user, password, SUPPORTED_MESH,
                                                         label=self._node_label(leaf))
                        leaves[lip] = {"ip": lip, "identity": l_id, "token": l_tok, "hardware": l_hw}
                    except RouterError:
                        pass
                self.binding = {
                    "host": host,
                    "main": {"ip": host, "identity": identity, "token": token, "hardware": hw},
                    "leaves": leaves,
                    "snapshot": None,
                }
                self._save_session_cache_locked()
            else:
                if not self.binding or self.binding["host"] != host:
                    raise RouterError(409, "当前网关需要先绑定")
                self.last_attempt = now
            self.last_poll_mono = time.monotonic()
            snapshot = self._collect_mesh_locked()
            self._publish_snapshot(snapshot)
            self.error = snapshot.get("warning")
            self.fail_streak = 0
            self.backoff_until = 0.0
            self.wakeup.set()
            return self._status_unlocked()
        except RouterError as error:
            if action == "sync":
                self.error = str(error)
            raise
        finally:
            self.lock.release()
