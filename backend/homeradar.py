#!/usr/bin/env python3
"""HomeRadar V2 monitoring and management server."""

import argparse
import ipaddress
import json
import os
import re
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from collectors import QualitySampler, SystemSampler, WifiScan, json_file, link_ipv4, text, timestamp
from events import Events, TYPES
from governance import AuditLog, AuthManager, OperationCoordinator, ResourceGovernor, UnifiedScheduler, run_diagnostics
from lan import LAN, MAC, default_gateway, local_target
from ops import HelperClient, OpsCenter, OpsError
from router import RouterBinding, RouterError
from services import CHECKIN_DIR, ServiceSampler
from storage import StorageManager

BASE_DIR = str(Path(__file__).resolve().parents[1] / "state")
PORT = 8848
INTERFACE = "wlan0"
ENABLE_PUSH_ALERT = False
WATCH_MACS = []
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/mark.svg": ("mark.svg", "image/svg+xml"),
    **{f"/js/{name}.js": (f"js/{name}.js", "text/javascript; charset=utf-8")
       for name in ("app", "activity", "api", "devices", "monitor", "ui", "ops")},
}
POSTS = {
    "/api/scan", "/api/device/update", "/api/device/delete", "/api/device/acknowledge",
    "/api/device/acknowledge-all", "/api/network/wifi/scan", "/api/auth", "/api/auth/logout",
    "/api/router/bind", "/api/router/sync", "/api/router/unbind", "/api/router/config",
    "/api/activity-settings",
    "/api/v2/network/internet-check",
    "/api/v2/automation/calendar-preview", "/api/v2/automation/jobs", "/api/v2/automation/jobs/action",
    "/api/v2/automation/jobs/delete", "/api/v2/automation/scripts", "/api/v2/automation/scripts/delete",
    "/api/v2/automation/checkin/config", "/api/v2/automation/checkin/run",
    "/api/v2/proxy/select", "/api/v2/proxy/delay", "/api/v2/proxy/nodes/preview",
    "/api/v2/proxy/nodes/apply", "/api/v2/proxy/subscription/run",
    "/api/v2/agent/config", "/api/v2/agent/workspace", "/api/v2/agent/cron",
    "/api/v2/services/action", "/api/v2/services/led",
    "/api/v2/system/governance", "/api/v2/system/backups/create", "/api/v2/system/backups/restore",
}
LARGE_BODY_POSTS = {"/api/v2/automation/scripts", "/api/v2/agent/workspace", "/api/v2/proxy/nodes/preview", "/api/v2/proxy/nodes/apply"}
LEGACY_CORS = {
    "/api/devices": "GET", "/api/ping": "GET", "/api/system/status": "GET",
    "/api/scan": "POST", "/api/device/update": "POST", "/api/device/delete": "POST",
}


def setting(name, default=True):
    return os.environ.get("HOMENODE_" + name, "1" if default else "0") == "1"


def send_legacy_alert(ip, mac, name, vendor, when):
    if not (ENABLE_PUSH_ALERT or mac in {value.lower() for value in WATCH_MACS}):
        return
    import urllib.request
    token = json_file(CHECKIN_DIR / "config.json").get("notify", {}).get("pushplus_token")
    if not token:
        return
    payload = {"token": token, "title": "🚨 [家庭网络雷达] 发现新设备接入",
               "content": f"【新设备上线提醒】\n设备名称: {name}\nIP 地址: {ip}\nMAC 地址: {mac}\n设备厂商: {vendor}\n发现时间: {when}",
               "template": "txt"}
    request = urllib.request.Request("https://www.pushplus.plus/send", json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5):
            pass
    except OSError:
        print("[!] HomeRadar 设备提醒发送失败", flush=True)


class Node:
    def __init__(self, args):
        data_dir = Path(args.directory)
        self.web = Path(args.web or Path(__file__).resolve().parents[1] / "dist")
        self.interface = args.interface
        self.port = args.port
        self.hostname = {item.lower() for item in os.environ.get("HOMENODE_HOSTS", "").split(",") if item}
        self.hostname.update({"localhost", "127.0.0.1"})
        self.cors_origins = {value.strip().lower() for value in os.environ.get("HOMENODE_CORS_ORIGINS", "").split(",") if value.strip()}

        key = None
        if args.management_key_file:
            key = (text(args.management_key_file, 513) or "").strip()
            if not 24 <= len(key) <= 512 or not key.isascii():
                raise RuntimeError("HomeRadar 管理密钥不可读取或长度无效")
        self.key = key
        self.auth = AuthManager(key)

        self.helper = HelperClient()
        self.governor = ResourceGovernor(data_dir / "system-settings.json")
        self.storage = StorageManager(data_dir / "homeradar.db", data_dir)
        self.audit = AuditLog(data_dir / "homeradar-audit.jsonl")
        self.coordinator = OperationCoordinator()

        self.events = Events(data_dir / "homenode-events.jsonl")
        arp_fn = (lambda iface: self.helper.call("net-arp-scan", {"interface": iface}, timeout=16)["stdout"]) if (os.geteuid() != 0 and self.helper.available()) else None
        self.lan = LAN(self.interface, data_dir / "devices.json", self.events, send_legacy_alert, arp_scan_fn=arp_fn)

        def wpa_provider():
            if os.geteuid() != 0 and self.helper.available():
                return (self.services.protected_cache or {}).get("wpa")
            return None

        self.system = SystemSampler(self.interface, wpa_provider=wpa_provider)
        self.quality = QualitySampler(self.events)

        def protected_poll():
            if self.helper.available():
                try:
                    return self.helper.call("poll-protected", {"interface": self.interface}, timeout=8)
                except OpsError:
                    return {}
            return {}

        self.services = ServiceSampler(
            self.events,
            external=setting("INTERNET", False),
            geo=setting("IP_GEO", False),
            protected_fn=protected_poll if self.helper.available() else None,
        )

        wifi_helper = (lambda iface: self.helper.call("net-wifi-scan", {"interface": iface}, timeout=18).get("scan_results", "")) if (os.geteuid() != 0 and self.helper.available()) else None
        self.wifi = WifiScan(self.interface, setting("WIFI_SCAN", False), self.events.record, helper_scan=wifi_helper)

        session_cache = None
        self.router = RouterBinding(
            self.interface,
            events=self.events,
            config_path=data_dir / "mesh-settings.json",
            on_sync=self.lan.sync_router_data,
            session_cache_path=session_cache,
            category_fn=self.lan.device_category,
            on_config_snapshot=self._on_router_config_snapshots,
        )
        self.ops = OpsCenter(self.helper, self.coordinator, self.audit, self.governor, self.storage, self.services, self.events)

        self.scan_enabled = setting("AUTO_SCAN", False)
        self.services_enabled = setting("SERVICES", False)
        self.scheduler = None

    def _on_router_config_snapshots(self, snapshots):
        for item in snapshots:
            diff = self.storage.record_router_config(item["node_id"], item["node_label"], item["snapshot"])
            if diff and any(c.get("field") != "baseline" for c in diff.get("changes", [])):
                fields = ", ".join(c["field"] for c in diff["changes"][:4])
                self.events.record("network", "路由器无线配置变更", f"{item['node_label']}：{fields}", node=item["node_id"])

    def start(self):
        self.system.sample()
        self.governor.sample()
        tasks = [
            {"name": "system", "interval_key": "system_sec", "offset": 0.0, "default_interval": 15, "fn": self._task_system},
            {"name": "quality", "interval_key": "quality_sec", "offset": 4.0, "default_interval": 60, "fn": self._task_quality},
        ]
        if self.services_enabled:
            tasks.append({"name": "services", "interval_key": "services_sec", "offset": 8.0, "default_interval": 60, "fn": self._task_services})
        tasks.append({"name": "mesh", "interval_key": "mesh_sec", "offset": 16.0, "default_interval": 60, "resolve_interval": self._mesh_interval, "fn": self._task_mesh})
        tasks.append({"name": "persist", "interval_key": "persist_sec", "offset": 42.0, "default_interval": 60, "fn": self._task_persist})
        if self.scan_enabled:
            tasks.append({"name": "arp", "interval_key": "arp_sec", "offset": 24.0, "default_interval": 180, "fn": self._task_arp})
        self.scheduler = UnifiedScheduler(self.governor, tasks)
        self.scheduler.start()

    def _task_system(self, _gov):
        sample = self.system.sample()
        net = sample.get("network") or {}
        tun = net.get("tun") or {}
        net_bps = (net.get("rx_bytes_per_sec") or 0) + (net.get("tx_bytes_per_sec") or 0) + (tun.get("rx_bytes_per_sec") or 0)
        self.governor.sample(busy_window=self.services.busy_window(), high_net_bps=net_bps)

    def _task_quality(self, _gov):
        gw = default_gateway(self.interface)
        leaf_ips = self.router.mesh_node_ips()
        self.quality.sample(gw, leaf_ips[0] if leaf_ips else None)

    def _task_services(self, _gov):
        self.services.poll_once(force_details=False)

    def _mesh_interval(self, gov, minimum):
        configured = self.router.get_config()["poll_interval_sec"]
        return configured if gov["level"] == "normal" else max(configured, minimum)

    def _task_mesh(self, _gov):
        self.router.poll_once()

    def _task_arp(self, _gov):
        self.lan.start_scan(False)

    def _task_persist(self, gov):
        if gov.get("disk_critical") or gov.get("disk_warn") or gov.get("level") == "conservative":
            self.governor.mark_skipped("persist")
            return
        allow_maint = gov.get("level") == "normal" and not gov.get("disk_warn")
        if self.storage.history_paused(gov.get("config", {}).get("storage_budget_mb", 64), allow_maint):
            self.governor.mark_skipped("history_budget")
            return
        sample = self.system.data or {}
        cpu = sample.get("cpu") or {}
        mem = sample.get("memory") or {}
        swap = sample.get("swap") or {}
        net = sample.get("network") or {}
        tun = net.get("tun") or {}
        qual = self.quality.snapshot()
        gw = qual.get("gateway") or {}
        mn = qual.get("mesh_node") or {}
        r_status = self.router.status()
        wan = self.router.wan_and_traffic_summary().get("wan") or {}
        self.storage.enqueue_metric({
            "ts": int(time.time()),
            "cpu_pct": cpu.get("usage_pct"),
            "mem_avail_mb": mem.get("available_mb"),
            "swap_used_mb": swap.get("used_mb"),
            "temp_c": cpu.get("temperature_c"),
            "wlan_rx_bps": net.get("rx_bytes_per_sec"),
            "wlan_tx_bps": net.get("tx_bytes_per_sec"),
            "tun_rx_bps": tun.get("rx_bytes_per_sec"),
            "tun_tx_bps": tun.get("tx_bytes_per_sec"),
            "gw_rtt_ms": gw.get("avg_ms"),
            "gw_loss_pct": gw.get("loss_pct"),
            "gw_jitter_ms": gw.get("jitter_ms"),
            "mesh_rtt_ms": mn.get("avg_ms"),
            "mesh_loss_pct": mn.get("loss_pct"),
            "wan_rx_bps": wan.get("rx_bytes_per_sec"),
            "wan_tx_bps": wan.get("tx_bytes_per_sec"),
            "wireless_cnt": r_status.get("wireless_online"),
            "sticky_cnt": r_status.get("suspected_sticky"),
        })
        self.storage.flush_batch(allow_maintenance=allow_maint)

    def stop(self):
        if self.scheduler:
            self.scheduler.stop()
        self.lan.stopping.set()
        self.services.stopping.set()
        self.router.stop()
        self.lan.flush()
        try:
            self.storage.flush_batch(allow_maintenance=False)
        except Exception:
            pass
        self.storage.close()

    def devices_status(self):
        data = self.lan.snapshot()
        local_mac = (text(f"/sys/class/net/{self.interface}/address", 64) or "").strip().lower()
        sampled_at, connections = self.router.connection_snapshot()
        data["router_sampled_at"] = sampled_at
        if connections and sampled_at:
            if self.lan.sync_router_data(connections, sampled_at) > 0:
                data = self.lan.snapshot()
                data["router_sampled_at"] = sampled_at
        wifi = self.system.data.get("network", {}).get("wifi") or {}
        freq = wifi.get("frequency_mhz")
        gateway = default_gateway(self.interface)
        for device in data["devices"]:
            mac = str(device.get("mac") or "").lower()
            user_link = device.get("connection") if device.get("connection_source") == "user" else None
            link = user_link or connections.get(mac, {}).get("connection") or device.get("connection")
            if local_mac and mac == local_mac:
                device["is_local"] = True
                if not user_link and wifi.get("connected"):
                    link = ("wifi24" if isinstance(freq, int) and 2400 <= freq < 2500 else
                            "wifi5" if isinstance(freq, int) and 4900 <= freq < 5925 else "wifi")
            if gateway and not device.get("is_local") and device.get("ip") == gateway:
                device["is_gateway"] = True
            if user_link:
                link = user_link
            if link:
                device["connection"] = link
            r_name = connections.get(mac, {}).get("name")
            if r_name and not MAC.fullmatch(r_name):
                device["router_name"] = r_name
            r_traffic = connections.get(mac, {}).get("traffic")
            if isinstance(r_traffic, dict):
                device["router_traffic"] = r_traffic
            wireless = connections.get(mac, {}).get("wireless")
            if isinstance(wireless, dict):
                device["mesh_node"] = wireless.get("node_name")
                device["mesh_node_locale"] = wireless.get("node_locale")
                device["mesh_node_label"] = wireless.get("node_label")
                device["wifi_signal"] = wireless.get("signal_score")
                device["wifi_signal_level"] = wireless.get("signal_level")
                device["weak_status"] = wireless.get("weak_status")
                device["node_dwell_sec"] = wireless.get("node_dwell_sec")
                device["roam_count"] = wireless.get("roam_count")
        return data

    def trusted(self, client, host):
        try:
            peer = ipaddress.IPv4Address(client)
            parsed = urlsplit("//" + host)
            name = parsed.hostname
            if parsed.port not in (None, self.port) or parsed.path or parsed.username or not name:
                return False
            address = link_ipv4(self.interface)
            return (peer.is_loopback or local_target(self.interface, client)) and (
                name.lower() in self.hostname or (address and name == str(address.ip)))
        except (ValueError, TypeError):
            return False

    def cors_origin(self, origin):
        if not origin:
            return None
        try:
            parsed = urlsplit(origin)
            hostname = parsed.hostname
            if (parsed.scheme not in {"http", "https"} or not hostname or parsed.username or parsed.password or
                    parsed.path or parsed.query or parsed.fragment or parsed.port == 0):
                return None
            if (origin.lower() in self.cors_origins or hostname in self.hostname or
                    local_target(self.interface, hostname)):
                return origin
        except (ValueError, TypeError):
            pass
        return None

    def authorize(self, headers, require_csrf=False):
        return self.auth.authorize(headers, require_csrf=require_csrf)

    def login(self, payload):
        return self.auth.login(payload)

    def system_status(self):
        sample = self.system.data or self.system.sample()
        services = {item["id"]: item for item in self.services.services}

        def active(name, statuses):
            value = services.get(name, {}).get("status")
            return value in statuses if value and value != "unknown" else None

        return {
            **sample,
            "governor": self.governor.snapshot(),
            "services": {
                "singbox": active("singbox", {"running"}), "picoclaw": active("picoclaw", {"running"}),
                "dailycheckin": active("dailycheckin", {"running", "idle"}),
                "pushplus": services.get("pushplus", {}).get("configured"),
            },
        }


def accepts_gzip(value):
    for item in value.split(","):
        name, *parameters = item.lower().strip().split(";")
        if name.strip() != "gzip":
            continue
        try:
            return all(not param.strip().startswith("q=") or float(param.split("=", 1)[1]) > 0 for param in parameters)
        except ValueError:
            return False
    return False


class Handler(BaseHTTPRequestHandler):
    server_version = "HomeRadar/2.1.0-rc.3"
    sys_version = ""

    @property
    def node(self):
        return self.server.node

    def log_message(self, *_):
        pass

    def payload(self, data, code=200, cookie=None, clear_cookie=False):
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_cors()
        if cookie:
            self.send_header("Set-Cookie", f"homenode_session={cookie}; Path=/; Max-Age=28800; HttpOnly; SameSite=Strict")
        elif clear_cookie:
            self.send_header("Set-Cookie", "homenode_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def failure(self, code, message):
        self.payload({"status": "error", "error": message}, code)

    def data(self, data, sampled_at=None):
        self.payload({"status": "ok", "sampled_at": sampled_at or timestamp(), "data": data})

    def same_origin(self):
        origin = self.headers.get("Origin")
        fetch_site = self.headers.get("Sec-Fetch-Site")
        host = self.headers.get("Host", "")
        return fetch_site != "cross-site" and (not origin or origin.lower() == "http://" + host.lower())

    def trusted_peer(self):
        return self.node.trusted(self.client_address[0], self.headers.get("Host", ""))

    def trusted(self, path):
        if not self.trusted_peer():
            return False
        if self.same_origin():
            return True
        return path in LEGACY_CORS and self.node.cors_origin(self.headers.get("Origin")) is not None

    def send_cors(self):
        if origin := getattr(self, "allowed_origin", None):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        try:
            path = urlsplit(self.path).path
        except ValueError:
            return self.failure(400, "请求路径无效")
        if not self.trusted(path):
            return self.failure(403, "HomeRadar API 仅接受受信任来源")
        origin = self.node.cors_origin(self.headers.get("Origin")) if path in LEGACY_CORS else None
        if origin:
            method = self.headers.get("Access-Control-Request-Method", LEGACY_CORS[path]).upper()
            headers = {value.strip().lower() for value in self.headers.get("Access-Control-Request-Headers", "").split(",") if value.strip()}
            if method not in {LEGACY_CORS[path], "OPTIONS"} or not headers <= {"content-type", "authorization"}:
                return self.failure(403, "跨域请求方法或请求头未授权")
            self.allowed_origin = origin
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
        self.send_cors()
        if origin:
            self.send_header("Access-Control-Allow-Methods", LEGACY_CORS[path] + ", OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Max-Age", "300")
        self.end_headers()

    def static(self, route):
        name, content_type = STATIC[route]
        path = self.node.web / name
        compressed = Path(str(path) + ".gz")
        use_gzip = accepts_gzip(self.headers.get("Accept-Encoding", "")) and compressed.is_file()
        try:
            body = (compressed if use_gzip else path).read_bytes()
        except OSError:
            return self.failure(404, "静态资源不存在")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache" if name.endswith(".html") else "max-age=300, must-revalidate")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def legacy_static(self, path):
        if path == "/legacy/":
            rel = "legacy/index.html"
        elif path == "/legacy/index.html":
            rel = "legacy/index.html"
        else:
            return self.failure(404, "页面不存在")
        target = self.node.web / rel
        if not target.is_file():
            return self.failure(404, "旧版页面未部署")
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        try:
            route = urlsplit(self.path)
        except ValueError:
            return self.failure(400, "请求路径无效")
        path = route.path
        if path in STATIC:
            return self.static(path)
        if path.startswith("/legacy/"):
            return self.legacy_static(path)
        if path.startswith("/api/"):
            if not self.trusted(path):
                return self.failure(403, "HomeRadar API 仅接受当前局域网受信任来源")
            if path in LEGACY_CORS:
                self.allowed_origin = self.node.cors_origin(self.headers.get("Origin"))
        try:
            query = parse_qs(route.query, max_num_fields=12)
        except ValueError:
            return self.failure(400, "请求参数过多")
        node = self.node

        # V1 core endpoints (unchanged contract)
        if path == "/api/devices":
            return self.payload(node.devices_status())
        if path == "/api/ping":
            if self.command == "HEAD":
                return self.failure(405, "请使用 GET 发起 Ping")
            code, data = node.lan.ping(query.get("ip", [""])[0])
            return self.payload(data, code)
        if path == "/api/system/status":
            return self.payload(node.system_status())
        if path == "/api/network/status":
            sample = (node.system.data or node.system.sample())["network"]
            return self.data({**sample, "internet": node.services.internet, "quality": node.quality.snapshot()}, sample["sampled_at"])
        if path == "/api/network/wifi/nearby":
            return self.data(node.wifi.snapshot())
        if path == "/api/router/status":
            return self.data({**node.router.status(), "can_manage": self.router_admin()})
        if path == "/api/router/mesh":
            gov = node.governor.snapshot()
            return self.data({**node.router.mesh_snapshot(), "can_manage": self.router_admin(),
                              "effective_interval_sec": node._mesh_interval(gov, gov["intervals"]["mesh_sec"])})
        if path == "/api/router/device":
            mac = query.get("mac", [""])[0]
            if not MAC.fullmatch(mac):
                return self.failure(400, "MAC 地址格式不正确")
            return self.data(node.router.device(mac.lower()))
        if path == "/api/services":
            return self.data({"services": node.services.services}, node.services.checked_at)
        if path == "/api/automations":
            return self.data({"tasks": node.services.tasks}, node.services.checked_at)
        if path == "/api/automations/history":
            limit = parse_limit(query, 50)
            if limit is None:
                return self.failure(400, "历史记录数量无效")
            return self.data({"items": node.services.history[:limit]}, node.services.checked_at)
        if path == "/api/events":
            limit = parse_limit(query, 50)
            event_type = query.get("type", ["all"])[0]
            severity = query.get("severity", ["all"])[0]
            node_filter = query.get("node", ["all"])[0]
            cursor = query.get("before", [None])[0]
            device = query.get("device", [None])[0]
            if limit is None or event_type not in TYPES | {"all"} or (cursor and not re.fullmatch(r"[0-9]{1,16}-[0-9]{1,16}", cursor)):
                return self.failure(400, "活动查询参数无效")
            device_mac = device.lower() if device else None
            include = None if device_mac else node.lan.activity_filter()
            return self.data(node.events.page(limit, event_type, cursor, device_mac, include, severity=severity, node=node_filter))
        if path == "/api/activity-settings":
            return self.data(node.lan.activity_view())
        if path == "/api/health":
            sess = node.auth.session_info(self.headers)
            return self.data({
                "version": "2.1.0-rc.3",
                "mode": "node",
                "management_auth": node.key is not None,
                "management_unlocked": sess["authenticated"],
                "router_binding": True,
                "secure_channel": self.router_admin(),
                "resource_level": node.governor.snapshot().get("level"),
            })
        if path == "/api/auth/challenge":
            return self.data({"nonce": node.auth.issue_challenge(), "auth_required": node.key is not None})

        # V2 endpoints
        if path == "/api/v2/bootstrap":
            sess = node.auth.session_info(self.headers)
            return self.data({
                "authenticated": sess["authenticated"],
                "auth_required": node.key is not None,
                "csrf_token": sess["csrf_token"],
                "capabilities": node.ops.capabilities(self.router_admin()),
                "governor": node.governor.snapshot(),
                "scheduler": node.scheduler.status() if node.scheduler else {},
            })
        if path == "/api/v2/network/quality":
            win = query.get("window", ["1h"])[0]
            if win not in {"1h", "24h", "7d"}:
                win = "1h"
            series = node.storage.query_series(win)
            if query.get("fields") == ["gateway"]:
                keys = ("ts", "gw_rtt_ms", "gw_loss_pct") if win == "1h" else ("ts", "samples", "gw_rtt_avg", "gw_loss_avg")
                series = [{k: row.get(k) for k in keys} for row in series]
            qual = node.quality.snapshot()
            mesh = node.router.mesh_snapshot()
            gov = node.governor.snapshot()
            return self.data({
                "quality": qual,
                "series": series,
                "window": win,
                "interfaces": {
                    "wlan0": node.system.data.get("network"),
                    "tun0": (node.system.data.get("network") or {}).get("tun"),
                },
                "router_traffic": node.router.wan_and_traffic_summary(),
                "router_config_changes": node.storage.recent_router_configs(20),
                "diagnostics": run_diagnostics(gov, qual, mesh, node.services.services, node.events),
            })

        # Authenticated V2 reads for sensitive operational configs
        if path.startswith("/api/v2/"):
            if not node.authorize(self.headers, require_csrf=False):
                return self.failure(401, "管理操作已锁定，请先解锁")
            try:
                if path == "/api/v2/automation/overview":
                    return self.data(node.ops.automation_overview(refresh=query.get("refresh", ["0"])[0] == "1"))
                if path == "/api/v2/automation/jobs/logs":
                    return self.data(node.helper.call("job-logs", {"task_id": query.get("task_id", [""])[0], "limit": parse_limit(query, 50) or 50}))
                if path == "/api/v2/automation/scripts":
                    return self.data(node.helper.call("script-list", {}))
                if path == "/api/v2/automation/scripts/content":
                    return self.data(node.helper.call("script-read", {"name": query.get("name", [""])[0]}))
                if path == "/api/v2/proxy/overview":
                    return self.data(node.ops.proxy_overview(refresh=query.get("refresh", ["0"])[0] == "1"))
                if path == "/api/v2/proxy/logs":
                    return self.data(node.helper.call("service-logs", {"unit": "sing-box.service", "limit": parse_limit(query, 50) or 50}))
                if path == "/api/v2/agent/overview":
                    return self.data(node.ops.agent_overview(refresh=query.get("refresh", ["0"])[0] == "1"))
                if path == "/api/v2/agent/workspace":
                    return self.data(node.helper.call("picoclaw-ws-read", {"path": query.get("path", [""])[0]}))
                if path == "/api/v2/agent/logs":
                    return self.data(node.helper.call("service-logs", {"unit": "picoclaw.service", "limit": parse_limit(query, 50) or 50}))
                if path == "/api/v2/services/list":
                    return self.data(node.ops.services_list(refresh=query.get("refresh", ["0"])[0] == "1"))
                if path == "/api/v2/services/logs":
                    return self.data(node.helper.call("service-logs", {"unit": query.get("unit", [""])[0], "limit": parse_limit(query, 50) or 50}))
                if path == "/api/v2/system/overview":
                    return self.data(node.ops.system_overview())
            except OpsError as err:
                return self.failure(err.status, str(err))

        return self.failure(404, "接口不存在")

    def do_POST(self):
        try:
            path = urlsplit(self.path).path
        except ValueError:
            return self.failure(400, "请求路径无效")
        if path not in POSTS:
            return self.failure(404, "接口不存在")
        if not self.trusted(path):
            return self.failure(403, "管理请求必须来自当前局域网受信任来源")
        if path in LEGACY_CORS:
            self.allowed_origin = self.node.cors_origin(self.headers.get("Origin"))

        is_v2 = path.startswith("/api/v2/")
        if path not in {"/api/auth", "/api/auth/logout"}:
            if not self.node.authorize(self.headers, require_csrf=is_v2):
                return self.failure(401 if not self.node.authorize(self.headers, False) else 403,
                                    "管理操作已锁定或 CSRF 校验未通过，请在设置中重新解锁")
        if path in {"/api/router/bind", "/api/router/unbind"} and not self.router_admin():
            return self.failure(403, "绑定和解绑须从 SSH 转发的本机页面操作")

        max_body = 327680 if path in LARGE_BODY_POSTS else 16384 if is_v2 else 4096
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= max_body or self.headers.get("Transfer-Encoding"):
                return self.failure(413, "请求体超出限制")
            if size and self.headers.get_content_type() != "application/json":
                return self.failure(415, "请求体必须使用 JSON")
            body = json.loads(self.rfile.read(size)) if size else {}
            if not isinstance(body, dict):
                return self.failure(400, "请求体必须是 JSON 对象")
        except (ValueError, UnicodeError):
            return self.failure(400, "请求体格式错误")

        if path == "/api/auth":
            code, token, csrf = self.node.login(body)
            return self.payload({"status": "ok", "csrf_token": csrf}, cookie=token) if code == 200 else self.failure(code, "管理密钥验证失败")
        if path == "/api/auth/logout":
            self.node.auth.logout(self.headers)
            return self.payload({"status": "ok"}, clear_cookie=True)

        if path == "/api/router/config":
            try:
                config = self.node.router.update_config(body)
            except RouterError as error:
                return self.failure(error.status, str(error))
            return self.data({"config": config, **self.node.router.status(), "can_manage": self.router_admin()})
        if path.startswith("/api/router/"):
            try:
                status = self.node.router.run(path.rsplit("/", 1)[1], body)
            except RouterError as error:
                return self.failure(error.status, str(error))
            if path in {"/api/router/bind", "/api/router/sync"}:
                sampled_at, connections = self.node.router.connection_snapshot()
                self.node.lan.sync_router_data(connections, sampled_at)
            return self.data({**status, "can_manage": self.router_admin()})
        if path == "/api/activity-settings":
            code, result = self.node.lan.set_activity_categories(body.get("categories"))
            return self.payload(result, code) if code != 200 else self.data(result)
        if path == "/api/device/acknowledge-all":
            code, result = self.node.lan.acknowledge_new()
            return self.payload(result, code)
        if path in {"/api/scan", "/api/network/wifi/scan"}:
            gov = self.node.governor.snapshot()
            if gov.get("level") != "normal":
                self.node.governor.mark_skipped("manual_scan")
                return self.failure(429, "资源保护已暂停扫描，请在负载恢复后重试")
        if path == "/api/scan":
            code, result = self.node.lan.start_scan(True)
            return self.payload(result, code)
        if path == "/api/network/wifi/scan":
            code, error = self.node.wifi.start()
            result = {"error": error} if error else {"status": "scan_started"}
            return self.payload(result, code)
        if path in {"/api/device/update", "/api/device/delete", "/api/device/acknowledge"}:
            if path == "/api/device/acknowledge":
                body = {"mac": body.get("mac"), "clear_new": True}
            code, result = self.node.lan.update(body, path == "/api/device/delete")
            return self.payload(result, code)

        # V2 POST operations
        secure = self.router_admin()
        try:
            if path == "/api/v2/network/internet-check":
                res = self.node.coordinator.run("internet-check", self.node.services.check_internet_once)
                self.node.audit.record("network.internet_check", "external", "ok", "loopback" if secure else "lan")
                return self.data(res)
            if path == "/api/v2/automation/calendar-preview":
                return self.data(self.node.helper.call("calendar-preview", body))
            if path == "/api/v2/automation/jobs":
                return self.data(self.node.ops.save_job(body, secure))
            if path == "/api/v2/automation/jobs/action":
                return self.data(self.node.ops.job_action(body, secure))
            if path == "/api/v2/automation/jobs/delete":
                return self.data(self.node.ops.job_delete(body, secure))
            if path == "/api/v2/automation/scripts":
                return self.data(self.node.ops.save_script(body, secure))
            if path == "/api/v2/automation/scripts/delete":
                return self.data(self.node.ops.delete_script(body, secure))
            if path == "/api/v2/automation/checkin/config":
                return self.data(self.node.ops.update_checkin(body, secure))
            if path == "/api/v2/automation/checkin/run":
                return self.data(self.node.ops.run_checkin(secure))
            if path == "/api/v2/proxy/select":
                return self.data(self.node.ops.proxy_select(body, secure))
            if path == "/api/v2/proxy/delay":
                return self.data(self.node.ops.proxy_delay(body, secure))
            if path == "/api/v2/proxy/nodes/preview":
                return self.data(self.node.ops.proxy_preview(body, secure))
            if path == "/api/v2/proxy/nodes/apply":
                return self.data(self.node.ops.proxy_apply(body, secure))
            if path == "/api/v2/proxy/subscription/run":
                return self.data(self.node.ops.proxy_subscription_run(secure))
            if path == "/api/v2/agent/config":
                return self.data(self.node.ops.agent_apply(body, secure))
            if path == "/api/v2/agent/workspace":
                return self.data(self.node.ops.agent_ws_write(body, secure))
            if path == "/api/v2/agent/cron":
                return self.data(self.node.ops.agent_cron_action(body, secure))
            if path == "/api/v2/services/action":
                return self.data(self.node.ops.service_action(body, secure))
            if path == "/api/v2/services/led":
                return self.data(self.node.ops.led_action(body, secure))
            if path == "/api/v2/system/governance":
                cfg_keys = {k: body[k] for k in ("throttle_mem_mb", "conservative_mem_mb", "disk_warn_mb", "disk_critical_mb", "storage_budget_mb", "require_loopback_for_secrets") if k in body}
                for key in ("custom_scripts_enabled", "require_loopback_for_secrets"):
                    if key in body:
                        if not secure:
                            return self.failure(403, "策略开关仅允许通过 SSH 本地转发修改")
                        if type(body[key]) is not bool:
                            return self.failure(400, "策略开关须为布尔值")

                def save_governance():
                    previous = self.node.governor.get_config()
                    if cfg_keys:
                        self.node.governor.update_config(cfg_keys)
                    if "custom_scripts_enabled" in body:
                        try:
                            policy = self.node.helper.call("policy-set", {"custom_scripts_enabled": body["custom_scripts_enabled"]})
                        except OpsError:
                            if cfg_keys:
                                self.node.governor.update_config(previous)
                            raise
                        self.node.services.protected_cache = {**(self.node.services.protected_cache or {}), "policy": policy}
                try:
                    self.node.coordinator.run("system-governance", save_governance)
                except ValueError as err:
                    return self.failure(400, str(err))
                except OSError:
                    return self.failure(500, "资源策略写入失败，请重新读取当前配置")
                self.node.audit.record("system.governance", "policy", "ok", "loopback" if secure else "lan")
                return self.data(self.node.ops.system_overview())
            if path == "/api/v2/system/backups/create":
                self.node.ops._require_disk_safe()
                res = self.node.coordinator.run("backup-create", lambda: self.node.helper.call("backup-create", body))
                self.node.audit.record("backup.create", body.get("app", ""), "ok", "loopback" if secure else "lan")
                return self.data(res)
            if path == "/api/v2/system/backups/restore":
                self.node.ops._require_disk_safe()
                res = self.node.coordinator.run("backup-restore", lambda: self.node.helper.call("backup-restore", body))
                self.node.services.protected_cache = {}
                self.node.audit.record("backup.restore", body.get("id", ""), "ok", "loopback" if secure else "lan")
                return self.data(res)
        except OpsError as err:
            return self.failure(err.status, str(err))
        except RuntimeError as err:
            return self.failure(409, str(err))

        return self.failure(404, "接口不存在")

    def router_admin(self):
        host = self.headers.get("Host", "").split(":", 1)[0].lower()
        return self.client_address[0] == "127.0.0.1" and host in {"127.0.0.1", "localhost"}


def parse_limit(query, default):
    value = query.get("limit", [str(default)])[0]
    return int(value) if re.fullmatch(r"[0-9]{1,2}", value) and 1 <= int(value) <= 50 else None


class BoundedServer(ThreadingHTTPServer):
    request_queue_size = 24
    daemon_threads = True

    def __init__(self, addr, node):
        self.node = node
        self.slots = threading.BoundedSemaphore(12)
        super().__init__(addr, Handler)

    def get_request(self):
        connection, peer = super().get_request()
        connection.settimeout(6)
        return connection, peer

    def process_request(self, request, client_address):
        if self.slots.acquire(blocking=False):
            try:
                super().process_request(request, client_address)
            except Exception:
                self.slots.release()
                raise
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        import sys
        error = sys.exc_info()[1]
        if not isinstance(error, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            print(f"[!] HomeRadar 请求失败 ({type(error).__name__})", flush=True)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", default=os.environ.get("HOMENODE_DIR", BASE_DIR))
    parser.add_argument("--web", default=os.environ.get("HOMENODE_WEB"))
    parser.add_argument("--bind", default=os.environ.get("HOMENODE_BIND", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=os.environ.get("HOMENODE_PORT", PORT))
    parser.add_argument("--interface", default=os.environ.get("HOMENODE_INTERFACE", INTERFACE))
    parser.add_argument("--management-key-file", default=os.environ.get("HOMENODE_MANAGEMENT_KEY_FILE"))
    return parser.parse_args()


def main():
    args = arguments()
    if not args.management_key_file:
        raise SystemExit("Set HOMENODE_MANAGEMENT_KEY_FILE before starting HomeRadar")
    node = Node(args)

    def terminate(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    with BoundedServer((args.bind, args.port), node) as server:
        node.start()
        node.events.record("system", "HomeRadar V2 已启动")
        print(f"[*] HomeRadar V2 listening on {args.bind}:{args.port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            node.stop()


if __name__ == "__main__":
    main()
