"""Explicit loopback-only demo with in-memory sample data. Never used on the node."""

import argparse
import json
import math
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

WEB = Path(__file__).resolve().parents[1] / "dist"
TZ = timezone(timedelta(hours=8))
START = time.monotonic()
LOCK = threading.RLock()
TYPES = ("router", "phone", "computer", "tv", "iot", "other")
NAMES = ("家庭网关", "工作电脑", "客厅电视", "主力手机", "书房音箱", "厨房传感器", "便携平板",
         "书房台灯", "客厅音响", "阳台插座", "游戏主机", "文件服务器", "平板电脑", "打印机", "智能空调")
LABELS = ("阿里云盘", "百度贴吧", "恩山", "V2EX", "GLaDOS")


def stamp(seconds=0):
    return (datetime.now(TZ) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def device(index):
    return {"ip": f"192.0.2.{index + 1}", "mac": f"02:00:00:00:00:{index:02x}" if index != 29 else None,
            "name": NAMES[index % len(NAMES)] + (" 2" if index >= len(NAMES) else ""),
            "vendor": ("Apple", "Intel", "Xiaomi", "Realtek", "未知厂商")[index % 5],
            "category": TYPES[index % len(TYPES)], "status": "offline" if index in (4, 18, 26, 28) else "online" if index != 29 else "unknown",
            "latency_ms": round(2.3 + index * .7, 1) if index % 4 else None,
            "first_seen": stamp(-300 - index * 600), "last_seen": stamp(-index * 50),
            "is_new": index in (1, 3, 29)}


DEVICES = {item["mac"] or item["ip"]: item for item in map(device, range(30))}
EVENT_TYPES = ("device", "network", "system", "service", "automation")
EVENT_TITLES = ("发现设备", "完成局域网扫描", "HomeRadar 已启动", "服务状态变化", "签到任务完成")
EVENTS = [{"id": 64 - i, "at": stamp(-i * 450), "type": EVENT_TYPES[i % 5],
           "title": EVENT_TITLES[i % 5], "detail": "Mock 样例记录", "device": device(i % 28)["mac"]} for i in range(64)]
SCANS = {"lan": {"end": 0, "at": stamp(-30)}, "wifi": {"end": 0, "at": None}}


def record(kind, title, detail, mac=None):
    EVENTS.insert(0, {"id": EVENTS[0]["id"] + 1, "type": kind, "title": title, "detail": detail, "device": mac, "at": stamp()})


def scan_state(kind):
    state = SCANS[kind]
    if state["end"] and time.monotonic() >= state["end"]:
        state.update(end=0, at=stamp())
        record("network", "完成局域网扫描" if kind == "lan" else "完成周边 Wi-Fi 扫描", "Mock 样例结果")
    return state


def system():
    now = time.monotonic() - START
    network = {"interface": "wlan0", "ip": "192.0.2.28", "cidr": "192.0.2.0/24",
               "rx_bytes_per_sec": 18000 + round(7000 * math.sin(now / 9)),
               "tx_bytes_per_sec": 4500 + round(3000 * math.sin(now / 7)),
               "rx_bytes": 845019331 + int(now * 18000), "tx_bytes": 104857606 + int(now * 4500),
               "sampled_at": stamp(), "wifi": {"connected": True, "ssid": "Home Lab · Demo", "bssid": "02:00:00:00:01:07",
                                               "signal_dbm": -46, "signal_pct": 78, "channel": 7, "frequency_mhz": 2442, "bitrate_mbps": 72},
               "internet": {"ip": "203.0.113.16", "region": "示例地区", "operator": "示例运营商", "asn": "AS64500",
                            "path": "Mock 示例路径", "checked_at": stamp(-180), "probes": [
                                {"label": "国内", "target": "cn.example.test", "method": "HTTPS 首字节", "status": "connected", "latency_ms": 42.7},
                                {"label": "国外", "target": "global.example.test", "method": "HTTPS 首字节", "status": "slow", "latency_ms": 1635.2}]}}
    return {"sampled_at": stamp(), "cpu": {"usage_pct": round(14.8 + 2 * math.sin(now / 2), 1), "temperature_c": 43.5,
                                           "load": [.18, .14, .08], "cores_mhz": [800, 998, 800, 800], "cores_max_mhz": [998] * 4},
            "memory": {"total_bytes": 400629760, "available_bytes": 193333333, "reclaimable_bytes": 81587221},
            "swap": {"total_bytes": 240373760, "used_bytes": 4320133},
            "disk": {"total_bytes": 3399725056, "used_bytes": 765407232, "available_bytes": 2450877696, "mount": "/"},
            "uptime_seconds": 321900 + int(now), "network": network}


def tasks():
    return [{"id": str(index), "label": name, "status": "success" if index < 4 else "failed",
             "last_run_at": stamp(-5400), "next_run_at": stamp(81000)} for index, name in enumerate(LABELS)]


def services():
    return [
        {"id": "singbox", "status": "running", "ports": [2080, 9990], "available_nodes": 41, "tested_nodes": 43,
         "node_source": "Mock 测速记录", "node_checked_at": stamp(-120)},
        {"id": "picoclaw", "status": "running", "model": "demo-model", "telegram_status": "connected", "telegram_success_at": stamp(-900)},
        {"id": "dailycheckin", "status": "idle", "last_run_at": stamp(-5400), "next_run_at": stamp(81000)},
        {"id": "pushplus", "status": "configured", "configured": True, "last_result": "success", "last_success_at": stamp(-5370)},
    ]


class Mock(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB), **kwargs)

    def log_message(self, *_):
        pass

    def result(self, value, status=200, envelope=False):
        if envelope:
            value = {"status": "ok", "data": value, "sampled_at": stamp()}
        body = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            return super().do_GET()
        query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        with LOCK:
            route = parsed.path
            if route in ("/api/router/mesh", "/api/router/status"):
                return self.result({"bound": False, "can_manage": False}, envelope=True)
            if route == "/api/activity-settings":
                return self.result({"categories": []}, envelope=True)
            if route == "/api/health":
                return self.result({"mode": "mock", "version": "2.1.0-rc.3", "management_auth": False, "management_unlocked": True, "secure_channel": True, "resource_level": "normal"}, envelope=True)
            if route == "/api/auth/challenge":
                return self.result({"nonce": "mocknonce", "auth_required": False}, envelope=True)
            if route == "/api/v2/bootstrap":
                return self.result({
                    "authenticated": True, "auth_required": False, "csrf_token": None,
                    "capabilities": {"helper_available": True, "secure_channel": True, "secrets_writable": True, "custom_scripts_enabled": True, "resource_level": "normal", "disk_warn": False, "disk_critical": False},
                    "governor": {"level": "normal", "reasons": [], "mem_available_mb": 184.4, "disk_avail_mb": 2337.0, "self_rss_mb": 22.1, "config": {"throttle_mem_mb": 100, "conservative_mem_mb": 60, "disk_warn_mb": 256, "storage_budget_mb": 64}},
                }, envelope=True)
            if route == "/api/v2/network/quality":
                win = query.get("window", "1h")
                step, count = {"1h": (60, 60), "24h": (300, 288), "7d": (3600, 168)}[win]
                samples = [{"ts": int(time.time()) - step * (count - i - 1),
                            "gw_rtt_ms" if win == "1h" else "gw_rtt_avg": round(2.4 + math.sin(i / 5) + (2 if i % 23 == 0 else 0), 2)}
                           for i in range(count)]
                return self.result({
                    "quality": {
                        "gateway": {"target": "192.0.2.1", "status": "good", "avg_ms": 2.4, "jitter_ms": 0.3, "p95_ms": 4.1, "loss_pct": 0.0, "samples": 20, "valid_samples": 20, "window_span_sec": 1200},
                        "mesh_node": {"target": "192.0.2.2", "status": "good", "avg_ms": 3.1, "jitter_ms": 0.4, "p95_ms": 5.0, "loss_pct": 0.0, "samples": 20, "valid_samples": 20, "window_span_sec": 1200},
                    },
                    "window": win, "series": samples, "router_traffic": {"bound": False, "wan": None, "top_devices": []},
                    "router_config_changes": [],
                    "diagnostics": {"findings": [{"severity": "ok", "confidence": "observed", "title": "Mock 网络链路正常", "summary": "Mock 演示数据。", "evidence": ["RTT=2.4ms"]}], "limitations": "Mock 演示模式。"},
                }, envelope=True)
            if route == "/api/v2/automation/overview":
                return self.result({"policy": {"custom_scripts_enabled": True}, "managed_jobs": [], "native_timers": [], "system_cron": [], "picoclaw_cron": [], "checkin": {"platforms": [{"id": "aliyun", "label": "阿里云盘", "enable": True, "configured": True, "status": "success", "last_run_at": stamp(-3600)}], "notify": {"pushplus_configured": True}}, "runs": []}, envelope=True)
            if route == "/api/v2/automation/scripts":
                return self.result({"policy": {"custom_scripts_enabled": True}, "scripts": []}, envelope=True)
            if route == "/api/v2/proxy/overview":
                return self.result({"service": {"status": "running", "rss_mb": 48.2, "ports": [2080, 9990]}, "clash_reachable": True, "groups": [{"tag": "Default Proxy", "type": "selector", "outbounds": ["Auto", "HK-01"], "runtime_now": "HK-01", "selectable": True, "choices": ["Auto", "HK-01"], "persistence": "runtime_only"}], "nodes": [{"tag": "HK-01", "type": "vless", "server": "hk.example.test", "server_port": 443, "tls_enabled": True, "reality_enabled": True, "last_delay_ms": 48}], "subscription": {"script_present": True, "next_run_at": stamp(86400)}}, envelope=True)
            if route == "/api/v2/agent/overview":
                return self.result({"service": {"status": "running", "rss_mb": 18.0, "telegram_status": "connected"}, "defaults": {"model_name": "gemini", "max_tokens": 3072, "max_tool_iterations": 15, "context_window": 65536, "heartbeat_interval": 30}, "models": [{"model_name": "gemini", "provider": "gemini", "api_key_set": True}], "telegram": {"enabled": True, "token_set": True}, "workspace_files": [{"path": "AGENTS.md", "size_bytes": 1200, "mtime": stamp(-7200)}], "cron_jobs": []}, envelope=True)
            if route == "/api/v2/services/list":
                return self.result({"services": [{"unit": "sing-box.service", "label": "sing-box", "active_state": "active", "enabled_state": "enabled", "rss_mb": 48.2, "allowed_actions": ["start", "stop", "restart"]}]}, envelope=True)
            if route == "/api/v2/system/overview":
                return self.result({"governor": {"level": "normal", "mem_available_mb": 184.4, "disk_avail_mb": 2337.0, "config": {"throttle_mem_mb": 100, "conservative_mem_mb": 60, "disk_warn_mb": 256, "storage_budget_mb": 64}}, "storage": {"total_bytes": 524288, "budget_bytes": 67108864, "breakdown": {"sqlite_bytes": 65536}}, "backups": {"backups": [], "total_bytes": 0}, "audit": [], "policy": {"custom_scripts_enabled": True}}, envelope=True)
            if route == "/api/devices":
                scan = scan_state("lan")
                data = list(DEVICES.values())
                stats = {"total": len(data), "new_devices": sum(row["is_new"] for row in data),
                         **{state: sum(row["status"] == state for row in data) for state in ("online", "offline", "unknown")}}
                return self.result({"status": "ok", "devices": data, "stats": stats, "last_scan": scan["at"], "sampled_at": stamp(), "is_scanning": bool(scan["end"])})
            if route == "/api/system/status":
                return self.result(system())
            if route == "/api/network/status":
                return self.result(system()["network"], envelope=True)
            if route == "/api/ping":
                ip = query.get("ip")
                match = next((row for row in DEVICES.values() if row["ip"] == ip), {})
                online = match.get("status") == "online"
                outcome = "ok" if online and ip not in {"192.0.2.3", "192.0.2.4"} else "unreachable" if ip == "192.0.2.3" else "timeout"
                return self.result({"ip": ip, "result": outcome, "online": outcome == "ok",
                                    "latency_ms": (match.get("latency_ms") or 3.1) if outcome == "ok" else None})
            if route == "/api/services":
                return self.result({"services": [{**item, "checked_at": stamp()} for item in services()]}, envelope=True)
            if route == "/api/automations":
                return self.result({"tasks": tasks()}, envelope=True)
            if route == "/api/automations/history":
                return self.result({"items": [{**item, "at": item["last_run_at"], "detail": "Mock 样例结果"} for item in tasks()]}, envelope=True)
            if route == "/api/events":
                limit = min(50, int(query.get("limit", 50)))
                cursor = int(query.get("before", "9999"))
                kind = query.get("type", "all")
                identifier = query.get("device")
                items = [row for row in EVENTS if row["id"] < cursor and (kind == "all" or row["type"] == kind)
                         and (not identifier or row["device"] == identifier)]
                return self.result({"events": items[:limit], "next": str(items[limit - 1]["id"]) if len(items) > limit else None}, envelope=True)
            if route == "/api/network/wifi/nearby":
                scan = scan_state("wifi")
                points = [{"ssid": name, "bssid": f"02:00:00:01:01:{index:02x}", "channel": channel,
                           "signal_dbm": -32 - index * 7, "frequency_mhz": 2407 + channel * 5,
                           "security": "WPA2 / WPA3" if index % 2 else "WPA2"}
                          for index, (name, channel) in enumerate((("Home Lab", 7), ("Workshop", 1), ("", 7), ("Guest", 11), ("Storage", 11)))]
                return self.result({"supported": True, "scanning": bool(scan["end"]), "scanned_at": scan["at"],
                                    "access_points": points if scan["at"] else []}, envelope=True)
        return self.result({"error": "Mock API 不存在"}, 404)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        with LOCK:
            if self.path in ("/api/scan", "/api/network/wifi/scan"):
                kind = "lan" if self.path == "/api/scan" else "wifi"
                state = scan_state(kind)
                if state["end"]:
                    return self.result({"error": "Mock 扫描正在进行"}, 409)
                state["end"] = time.monotonic() + .8
                return self.result({"status": "scan_started"})
            mac = data.get("mac")
            item = DEVICES.get(mac)
            if not item:
                return self.result({"error": "Mock 设备不存在"}, 404)
            if self.path == "/api/device/delete":
                DEVICES.pop(mac)
                record("device", "忘记设备", item["name"], mac)
                return self.result({"status": "deleted"})
            if self.path in ("/api/device/update", "/api/device/acknowledge"):
                for field in ("name", "category"):
                    if "expected_" + field in data and data["expected_" + field] != item[field]:
                        return self.result({"error": "设备已在另一个会话修改"}, 409)
                    if field in data:
                        item[field] = data[field]
                if data.get("clear_new") or self.path.endswith("/acknowledge"):
                    item["is_new"] = False
                record("device", "更新设备资料", item["name"], mac)
                return self.result({"status": "ok", "device": item})
        return self.result({"error": "Mock API 不存在"}, 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8180)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Mock) as server:
        print(f"HomeRadar MOCK: http://127.0.0.1:{args.port}", flush=True)
        server.serve_forever()
