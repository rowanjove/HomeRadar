import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from router import RouterBinding, RouterError, XiaomiMeshCollector


class CollectorTests(unittest.TestCase):
    def test_injected_collector_needs_no_router_io(self):
        class Fixture:
            def read_main(self, main, interface):
                return {
                    "devices": ({}, 0, 0), "nodes": [{"id": "fixture", "role": "main", "name": "Fixture"}],
                    "node_macs": {}, "stations": {}, "stations_ok": True,
                    "vitals": {}, "radios": {}, "wan": {}, "signal_scale": "fixture", "signal_note": "test",
                }
        binding = RouterBinding("fixture", collector=Fixture())
        binding.binding = {"main": {}, "leaves": {}}
        with patch("router.api_get", side_effect=AssertionError("unexpected request")):
            snapshot = binding._collect_mesh_locked()
        self.assertEqual(snapshot["mesh"]["signal_scale"], "fixture")
        self.assertEqual(snapshot["mesh"]["summary"]["nodes_total"], 1)

    def test_optional_endpoints_can_be_unavailable(self):
        session = {"ip": "192.0.2.1", "identity": "test", "token": "test"}
        error = RouterError(503, "offline")
        with patch("router.api_get", side_effect=[{"list": []}, {"dev": []}, error, error, error]):
            result = XiaomiMeshCollector().read_main(session, "fixture")
        self.assertFalse(result["stations_ok"])
        self.assertEqual(result["nodes"][0]["id"], session["ip"])
        with patch("router.api_get", side_effect=error), self.assertRaises(RouterError):
            XiaomiMeshCollector().read_main(session, "fixture")
