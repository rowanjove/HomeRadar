import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "tools"))

from collectors import SystemSampler, channel, epoch, nearby_points, timestamp
from events import Events
from homenode_pushplus import send_with_evidence
from homeradar import BoundedServer, Node, accepts_gzip
from lan import LAN, infer_category, infer_vendor, is_placeholder_name
from services import parse_checkin, proxy_health
from router import RouterBinding

MAC = "02:00:00:00:00:11"


class Collectors(unittest.TestCase):
    def test_wifi_and_invalid_fields(self):
        data = nearby_points("bssid / frequency / signal level / flags / ssid\n"
                             "02:00:00:00:00:01\t2442\t-45\t[WPA2-PSK][ESS]\t\n"
                             "02:00:00:00:00:02\t5955\t-39\t[WPA2-SAE][ESS]\tLab\n"
                             "invalid\t0\t-15\t[ESS]\tIgnore")
        self.assertEqual([entry["channel"] for entry in data], [1, 7])
        self.assertEqual(data[0]["security"], "WPA3 / WPA2")
        self.assertEqual(data[1]["ssid"], "")
        self.assertEqual(channel(2484), 14)
        self.assertIsNone(channel(2450))
        self.assertIsNone(channel(None))

    def test_counter_reset_and_unavailable(self):
        sampler = SystemSampler("test0")
        def sample(at, rx, tx, index):
            values = {"rx_bytes": str(rx) if rx is not None else None, "tx_bytes": str(tx), "ifindex": str(index)}
            with patch("collectors.text", side_effect=lambda path, *_: values.get(path.split("/")[-1])):
                with patch("collectors.link_ipv4", return_value=None), patch("collectors.wifi_link", return_value=None):
                    return sampler._network(at)["rx_bytes_per_sec"]
        self.assertIsNone(sample(1, 100, 50, 2))
        self.assertEqual(sample(6, 175, 65, 2), 15)
        self.assertEqual(sample(11, 175, 65, 2), 0)
        self.assertIsNone(sample(16, 10, 12, 2))
        self.assertIsNone(sample(21, 20, 21, 3))
        self.assertIsNone(sample(80, 30, 23, 3))
        self.assertIsNone(sample(85, None, 25, 3))
        self.assertIsNone(sample(90, 70, 30, 3))

    def test_nanoseconds_and_node_coverage(self):
        self.assertEqual(epoch("2026-11-06T10:17:03.123456789+08:00"), epoch("2026-11-06T10:17:03.123456+08:00"))
        now = timestamp()
        proxies = {"good": {"type": "Shadowsocks", "history": [{"time": now, "delay": 150}]},
                   "bad": {"type": "Shadowsocks", "history": [{"time": now, "delay": 0}]},
                   "untested": {"type": "AnyTLS", "history": []},
                   "group": {"type": "URLTest", "all": ["good", "bad"], "history": []}}
        from subprocess import CompletedProcess
        with patch("services.curl", return_value=CompletedProcess([], 0, json.dumps({"proxies": proxies}))):
            data = proxy_health()
        self.assertEqual((data["available_nodes"], data["tested_nodes"], data["total_nodes"]), (1, 2, 3))

    def test_checkin_parsing_omits_raw_data(self):
        start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [f"[{start}] 开始执行每日自动签到", "✅ 阿里云盘 (PrivateUser): 签到成功",
                 "✅ 百度贴吧: 签到 11 | 失败: 2", "❌ V2EX: 签到超时 https://example.invalid/auth=secret"]
        result = {item["id"]: item for item in parse_checkin([(None, line) for line in lines])}
        self.assertEqual(result["aliyun"]["status"], "success")
        self.assertEqual(result["tieba"]["status"], "failed")
        self.assertEqual(result["v2ex"]["detail"], "签到请求超时")
        self.assertNotIn("PrivateUser", json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))


class Persistence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.event_path = self.root / "activity.jsonl"
        self.events = Events(self.event_path)
        self.db = self.root / "devices.json"
        self.db.write_text(json.dumps({MAC: {"ip": "192.0.2.1", "mac": MAC, "name": "original",
                                            "status": "unknown", "latency_ms": 1, "category": "other"}}))
        self.lan = LAN("wlan0", self.db, self.events, lambda *_: None)

    def test_legacy_records_and_concurrent_edit(self):
        self.assertIsNone(self.lan.snapshot()["devices"][0]["latency_ms"])
        self.assertEqual(self.lan.snapshot()["stats"]["unknown"], 1)
        barrier = threading.Barrier(2)
        def edit(value):
            barrier.wait()
            return self.lan.update({"mac": MAC, "name": value, "expected_name": "original"})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(edit, ["one", "two"])), [200, 409])
        name = json.loads(self.db.read_text())[MAC]["name"]
        self.assertIn(name, {"one", "two"})
        self.assertEqual(self.lan.snapshot()["devices"][0]["name"], name)
        with patch("lan.atomic_json", side_effect=OSError):
            self.assertEqual(self.lan.update({"mac": MAC, "name": "failure"})[0], 503)
        self.assertEqual(self.lan.snapshot()["devices"][0]["name"], name)

    def test_old_unmaintained_offline_history_is_pruned_but_named_records_survive(self):
        old = timestamp(__import__("time").time() - 45 * 86400)
        for index in range(520):
            mac = f"02:00:00:00:{index // 256:02x}:{index % 256:02x}"
            self.lan.devices[mac] = {"mac": mac, "ip": "192.0.2.1", "status": "offline",
                                     "is_new": True, "last_seen_at": old, "name": "",
                                     "category": "other"}
        kept = "02:ff:ff:ff:ff:01"
        self.lan.devices[kept] = {"mac": kept, "ip": "192.0.2.2", "status": "offline",
                                  "is_new": True, "last_seen_at": old, "name": "NAS",
                                  "name_source": "user", "category": "computer"}
        with patch("lan.link_ipv4", return_value=__import__("ipaddress").ip_interface("192.0.2.3/24")), \
             patch("lan.command", return_value=type("Result", (), {"returncode": 0, "stdout": "192.0.2.9\t02:aa:bb:cc:dd:ee\tVendor"})()), \
             patch("lan.default_gateway", return_value="192.0.2.1"), \
             patch("lan.text", return_value="02:aa:bb:cc:dd:01"), \
             patch("lan.probe", return_value=("timeout", None)):
            self.lan._observe(False)
        self.assertIn(kept, self.lan.devices)
        self.assertLessEqual(len(self.lan.devices), 512)

    def test_stale_ping_is_not_returned_as_current_latency(self):
        old = timestamp(__import__("time").time() - 1200)
        self.lan.devices[MAC].update(latency_ms=12.3, latency_source="icmp", latency_sampled_at=old)
        row = self.lan.snapshot()["devices"][0]
        self.assertIsNone(row["latency_ms"])
        self.assertIsNone(row["ping_result"])

    def test_router_name_and_category_sync(self):
        mac_subrouter = "02:00:00:00:00:22"
        mac_phone = "02:00:00:00:00:33"
        mac_custom = "02:00:00:00:00:44"
        self.lan.devices[mac_subrouter] = {"mac": mac_subrouter, "ip": "192.0.2.10", "name": "局域网设备 (10)", "category": "other"}
        self.lan.devices[mac_phone] = {"mac": mac_phone, "ip": "192.0.2.11", "name": "Xiaomi 设备", "category": "other"}
        self.lan.devices[mac_custom] = {"mac": mac_custom, "ip": "192.0.2.12", "name": "我的主控台", "name_source": "user", "category": "computer"}

        connections = {
            mac_subrouter: {"name": "ziluyou", "connection": "wired"},
            mac_phone: {"name": "Redmi-K20-Pro", "connection": "wifi5"},
            mac_custom: {"name": "DESKTOP-ABC1234", "connection": "wired"},
            "02:00:00:00:00:55": {"name": "02:00:00:00:00:55", "connection": "wifi24"},
        }
        updated = self.lan.sync_router_data(connections, sampled_at="sample-1")
        self.assertEqual(updated, 3)
        # Verify subrouter
        self.assertEqual(self.lan.devices[mac_subrouter]["name"], "ziluyou")
        self.assertEqual(self.lan.devices[mac_subrouter]["name_source"], "router")
        self.assertEqual(self.lan.devices[mac_subrouter]["category"], "router")
        # Verify phone
        self.assertEqual(self.lan.devices[mac_phone]["name"], "Redmi-K20-Pro")
        self.assertEqual(self.lan.devices[mac_phone]["name_source"], "router")
        self.assertEqual(self.lan.devices[mac_phone]["category"], "phone")
        # Verify custom device name and category were not overwritten, but detected_name was recorded
        self.assertEqual(self.lan.devices[mac_custom]["name"], "我的主控台")
        self.assertEqual(self.lan.devices[mac_custom]["name_source"], "user")
        self.assertEqual(self.lan.devices[mac_custom]["detected_name"], "DESKTOP-ABC1234")
        self.assertEqual(self.lan.sync_router_data(connections, sampled_at="sample-1"), 0)
        self.assertTrue(is_placeholder_name("局域网设备 (3)"))
        self.assertTrue(is_placeholder_name("Private 设备"))
        self.assertFalse(is_placeholder_name("主路由器"))
        self.assertEqual(infer_category("cuco-plug-cp1d_miap684D"), "iot")
        self.assertEqual(infer_category("xiaomi-gateway-hub1"), "router")
        self.assertEqual(infer_category("iPhone"), "phone")
        self.assertEqual(infer_category("DESKTOP-7S4F459"), "computer")
        self.assertEqual(infer_vendor("cuco-plug-cp1d_miap684D"), "酷客 (CUCO)")
        self.assertEqual(infer_vendor("lumi-acpartner-mcn02_miap4DF0"), "绿米联创 (Aqara)")
        self.assertEqual(infer_vendor("midea_ac_2671"), "美的 (Midea)")
        self.assertEqual(infer_vendor("iPhone"), "Apple")

    def test_events_retention_pagination_and_upgrade(self):
        self.events.record_many([{"type": "device", "title": f"event-{i}", "device": MAC} for i in range(1102)])
        page = self.events.page(50, "device", device=MAC)
        following = self.events.page(50, "device", page["next"], MAC)
        self.assertEqual(page["events"][-1]["id"] - 1, following["events"][0]["id"])
        self.assertEqual(len(Events(self.event_path).items), 1000)
        at = timestamp()
        self.events.record("automation", "V2EX 签到", "任务报告成功", source_key=at)
        item = {"id": "v2ex", "status": "success", "at": at}
        self.events.record("automation", "V2EX 签到", "任务报告成功", source_key=at, automation=item)
        self.assertEqual(Events(self.event_path).automation_history(), [item])

    def test_pushplus_evidence_does_not_persist_token_or_message(self):
        path = self.root / "evidence.json"
        with patch("homenode_pushplus.EVIDENCE", path):
            self.assertEqual(send_with_evidence(lambda **_: (200, '{"code":200,"data":"private-id"}'),
                                               data={"token": "private-token"}), (200, '{"code":200,"data":"private-id"}'))
            first = json.loads(path.read_text(encoding="utf-8"))
            send_with_evidence(lambda: (200, '{"code":903,"msg":"private-value"}'))
            final = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(first["last_result"], "success")
        self.assertEqual(final["last_success_at"], first["last_success_at"])
        self.assertEqual(final["last_result"], "failed")
        self.assertIn("903", final["last_error"])
        self.assertNotIn("private", path.read_text(encoding="utf-8"))


class HTTP(unittest.TestCase):
    def test_management_session_and_cors(self):
        self.assertFalse(accepts_gzip("br, gzip;q=0"))
        self.assertTrue(accepts_gzip("br, gzip; q=0.6"))
        with tempfile.TemporaryDirectory() as directory:
            from argparse import Namespace
            path = Path(directory)
            key = "test-key-not-used-in-production"
            (path / "key").write_text(key)
            (path / "devices.json").write_text(json.dumps({MAC: {"mac": MAC, "name": "original"}}))
            args = Namespace(web=str(ROOT / "web"), directory=directory, interface="lo", port=0, management_key_file=str(path / "key"))
            node = Node(args)
            with BoundedServer(("127.0.0.1", 0), node) as server:
                node.port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    def send(path, payload=None, **headers):
                        client = HTTPConnection("127.0.0.1", node.port, timeout=3)
                        try:
                            client.request("GET" if payload is None else "POST", path,
                                           None if payload is None else json.dumps(payload), {"Content-Type": "application/json", **headers})
                            result = client.getresponse()
                            return result.status, result.getheader("Set-Cookie"), json.loads(result.read())
                        finally:
                            client.close()
                    self.assertEqual(send("/api/device/update", {"mac": MAC, "name": "changed"})[0], 401)
                    self.assertEqual(send("/api/auth", {"key": key}, Origin="http://foreign.invalid")[0], 403)
                    self.assertEqual(send("/api/devices", Host="foreign.invalid")[0], 403)
                    code, cookie, _ = send("/api/auth", {"key": key})
                    self.assertEqual(code, 200)
                    self.assertIn("HttpOnly; SameSite=Strict", cookie)
                    self.assertEqual(send("/api/device/update", {"mac": MAC, "name": "changed"}, Cookie=cookie.split(";")[0])[0], 200)
                    self.assertEqual(send("/api/devices")[2]["devices"][0]["name"], "changed")
                finally:
                    server.shutdown()
                    thread.join(2)


class ReviewRegression(unittest.TestCase):
    def test_invalid_unicode_management_key_is_rejected(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "key").write_text("test-key-not-used-in-production")
            node = Node(Namespace(web=directory, directory=directory, interface="lo", port=0, management_key_file=str(root / "key")))
            self.assertEqual(node.login({"key": chr(0xD800)}), (401, None, None))

    def test_real_http_activity_bulk_ack_and_legacy(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "legacy").mkdir()
            (root / "legacy/index.html").write_text("legacy-marker")
            (root / "devices.json").write_text(json.dumps({MAC: {"mac": MAC, "category": "phone", "is_new": True}}))
            node = Node(Namespace(web=directory, directory=directory, interface="lo", port=0, management_key_file=None))
            node.events.record("device", "phone-event", device=MAC)
            node.events.record("system", "system-event")
            with BoundedServer(("127.0.0.1", 0), node) as server:
                node.port = server.server_address[1]
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                def call(path, body=None):
                    client = HTTPConnection("127.0.0.1", node.port, timeout=3)
                    try:
                        client.request("GET" if body is None else "POST", path,
                                       None if body is None else json.dumps(body), {"Content-Type": "application/json"})
                        response = client.getresponse()
                        raw = response.read().decode()
                        return response.status, raw if path.startswith("/legacy/") else json.loads(raw)
                    finally:
                        client.close()
                try:
                    self.assertEqual(call("/legacy/"), (200, "legacy-marker"))
                    self.assertEqual(call("/legacy/index.html"), (200, "legacy-marker"))
                    self.assertEqual(len(call("/api/events")[1]["data"]["events"]), 2)
                    self.assertEqual(call("/api/events?type=device")[1]["data"]["events"][0]["title"], "phone-event")
                    self.assertEqual(call("/api/activity-settings", {"categories": ["invalid"]})[0], 400)
                    self.assertEqual(call("/api/activity-settings", {"categories": []})[0], 200)
                    self.assertEqual(call("/api/activity-settings")[1]["data"]["categories"], [])
                    self.assertEqual(len(call("/api/events")[1]["data"]["events"]), 1)
                    self.assertEqual(len(call("/api/events?device=" + MAC)[1]["data"]["events"]), 1)
                    self.assertEqual(call("/api/device/acknowledge-all", {})[1]["acknowledged_count"], 1)
                    self.assertEqual(call("/api/device/acknowledge-all", {})[1]["acknowledged_count"], 0)
                    restored = Node(Namespace(web=directory, directory=directory, interface="lo", port=0, management_key_file=None))
                    self.assertEqual(restored.lan.activity_view(), {"categories": [], "quiet_hours": 6})
                    self.assertFalse(restored.lan.devices[MAC]["is_new"])
                    with patch("lan.atomic_json", side_effect=OSError):
                        self.assertEqual(call("/api/activity-settings", {"categories": ["phone"]})[0], 503)
                    self.assertEqual(node.lan.activity_view(), {"categories": [], "quiet_hours": 6})
                finally:
                    server.shutdown()
                    worker.join(2)

    def test_failed_event_write_retries_duplicate_and_shutdown(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            events = Events(path)
            with patch.object(Path, "open", side_effect=OSError):
                events.record("automation", "first", source_key="one")
            events.record("automation", "first", source_key="one")
            self.assertEqual(len(Events(path).items), 1)
            with patch.object(Path, "open", side_effect=OSError):
                events.record("automation", "second", source_key="two")
            events.record_many([])
            self.assertEqual(len(Events(path).items), 2)
            with patch.object(Path, "open", side_effect=OSError):
                events.record("system", "third")
            events.flush()
            self.assertEqual(len(Events(path).items), 3)
            self.assertFalse(events.dirty)


class RouterSnapshot(unittest.TestCase):
    def test_snapshot_is_not_used_after_gateway_change(self):
        router = RouterBinding("wlan0")
        router.binding = ("192.0.2.1", b"fingerprint", "session", {
            "sampled_at": timestamp(), "devices": {MAC: {"connection": "wifi5"}},
            "device_count": 1, "traffic_count": 1})
        with patch.object(router, "gateway", return_value="192.0.2.254"):
            status = router.status()
            sampled_at, connections = router.connection_snapshot()
            device = router.device(MAC)
        self.assertTrue(status["gateway_changed"])
        self.assertIsNone(sampled_at)
        self.assertEqual(connections, {})
        self.assertFalse(device["bound"])
        self.assertTrue(device["gateway_changed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
