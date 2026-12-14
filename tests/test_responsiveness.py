import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from collectors import QualitySampler
from governance import UnifiedScheduler, run_diagnostics
from homeradar import Node
from router import RouterBinding


class ResponsivenessTests(unittest.TestCase):
    def test_readers_during_slow_poll(self):
        router = RouterBinding("test")
        host = "192.0.2.1"
        router.binding = {"host": host, "main": {"hardware": "RA74"}, "leaves": {}}
        old = {"sampled_at": "old", "devices": {}, "mesh": {"summary": {}},
               "device_count": 0, "traffic_count": 0}
        router._publish_snapshot(old)
        entered, release = threading.Event(), threading.Event()

        def slow():
            entered.set()
            release.wait(3)
            return {**old, "sampled_at": "new"}

        with patch.object(router, "gateway", return_value=host), patch.object(router, "_collect_mesh_locked", slow):
            thread = threading.Thread(target=router.poll_once)
            thread.start()
            try:
                self.assertTrue(entered.wait(1))
                self.assertEqual(router.status()["sampled_at"], "old")
                self.assertEqual(router.mesh_snapshot()["sampled_at"], "old")
                self.assertEqual(router.connection_snapshot()[0], "old")
                self.assertEqual(router.device("test")["sampled_at"], "old")
                self.assertEqual(router.wan_and_traffic_summary()["sampled_at"], "old")
                self.assertTrue(thread.is_alive())
            finally:
                release.set()
                thread.join(4)
            self.assertEqual(router.mesh_snapshot()["sampled_at"], "new")

    def test_dynamic_mesh_interval_and_pressure(self):
        config = {"poll_interval_sec": 30}
        node = SimpleNamespace(router=SimpleNamespace(get_config=lambda: config))
        self.assertEqual(Node._mesh_interval(node, {"level": "normal"}, 60), 30)
        self.assertEqual(Node._mesh_interval(node, {"level": "throttled"}, 120), 120)
        config["poll_interval_sec"] = 240
        self.assertEqual(Node._mesh_interval(node, {"level": "throttled"}, 120), 240)

    def test_scheduler_recalculates_deadlines(self):
        gov = {"intervals": {"mesh_sec": 120}}
        seen = []
        scheduler = UnifiedScheduler(SimpleNamespace(snapshot=lambda: gov), [
            {"name": "mesh", "interval_key": "mesh_sec", "fn": lambda g: seen.append("mesh")}])
        scheduler.last_started["mesh"] = 0
        scheduler.next_due["mesh"] = 30
        def tick(delay):
            if gov["intervals"]["mesh_sec"] == 120:
                self.assertEqual(seen, [])
                gov["intervals"]["mesh_sec"] = 30
            else:
                scheduler.stopping.set()
        with patch("governance.time.monotonic", return_value=60), patch.object(scheduler.stopping, "wait", tick):
            scheduler._loop()
        self.assertEqual(seen, ["mesh"])

    def test_overrun_skips_missed_slots_after_success_or_error(self):
        for failed in [False, True]:
            times = []
            clock = [0.0]
            def slow(gov):
                times.append(clock[0])
                clock[0] += 40
                if failed:
                    raise OSError("timeout")
            scheduler = UnifiedScheduler(SimpleNamespace(snapshot=lambda: {"intervals": {"mesh_sec": 30}}),
                                         [{"name": "mesh", "interval_key": "mesh_sec", "fn": slow}])
            def wait(seconds):
                clock[0] += seconds
                if len(times) >= 2 or clock[0] > 120:
                    scheduler.stopping.set()
            with patch("governance.time.monotonic", side_effect=lambda: clock[0]), patch.object(scheduler.stopping, "wait", wait):
                scheduler._loop()
            self.assertEqual(times, [0.0, 70.0])

    def test_tool_failure_is_not_packet_loss(self):
        q = QualitySampler()
        for res in (None, SimpleNamespace(stdout="", stderr="permission denied")):
            with patch("collectors.command", return_value=res):
                item = q.sample("192.0.2.1")["gateway"]
            self.assertEqual(item["status"], "unknown")
            self.assertEqual(item["samples"], 0)
            self.assertIsNone(item["loss_pct"])
        with patch("collectors.command", return_value=SimpleNamespace(stdout="100% packet loss", stderr="")):
            q.sample("192.0.2.1")
            item = q.sample("192.0.2.1")["gateway"]
        self.assertEqual(item["status"], "unreachable")
        self.assertEqual(item["window_loss_pct"], 100)

    def test_diagnostics_use_window_and_omit_missing_rtt(self):
        gw = {"target": "test", "loss_pct": 0, "window_loss_pct": 7, "samples": 9}
        result = run_diagnostics({}, {"gateway": gw}, {}, [], [])["findings"]
        self.assertIn("7%", result[0]["summary"])
        self.assertNotIn("None", str(result))
        gw.update(loss_pct=100, window_loss_pct=1)
        findings = run_diagnostics({}, {"gateway": gw}, {}, [], [])["findings"]
        self.assertNotIn("最近窗口至主路由", str(findings))
