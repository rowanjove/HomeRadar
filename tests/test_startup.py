"""Verify standalone CLI startup with isolated state and no active discovery."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError
ROOT = Path(__file__).resolve().parents[1]

class Startup(unittest.TestCase):
    def test_cli_starts_and_stops_with_external_state(self):
        with tempfile.TemporaryDirectory() as folder:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            env = {**os.environ, "HOMENODE_AUTO_SCAN": "0", "HOMENODE_SERVICES": "0",
                   "HOMENODE_INTERNET": "0", "HOMENODE_IP_GEO": "0", "HOMENODE_WIFI_SCAN": "0",
                   "HOMENODE_ENABLE_HELPER": "0", "HOMENODE_DIR": folder, "HOMENODE_INTERFACE": "lo"}
            key = Path(folder) / "management.key"
            key.write_text(os.urandom(32).hex())
            env["HOMENODE_MANAGEMENT_KEY_FILE"] = str(key)
            process = subprocess.Popen([sys.executable, str(ROOT / "backend/homeradar.py"),
                "--port", str(port)],
                cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            client = build_opener(ProxyHandler({}))
            try:
                deadline = time.monotonic() + 8
                while True:
                    try:
                        with client.open("http://127.0.0.1:" + str(port) + "/api/health", timeout=1) as response:
                            health = json.load(response)["data"]
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() > deadline:
                            self.fail("Isolated CLI did not start")
                        time.sleep(.05)
                self.assertEqual(health["mode"], "node")
                self.assertTrue(health["management_auth"])
                self.assertFalse(health["management_unlocked"])
                base = "http://127.0.0.1:" + str(port)
                with client.open(base + "/api/v2/bootstrap", timeout=2) as response:
                    self.assertFalse(json.load(response)["data"]["capabilities"]["helper_available"])
                with self.assertRaises(HTTPError) as rejected:
                    client.open(Request(base + "/api/activity-settings", data=b"{}",
                                        headers={"Content-Type": "application/json", "Origin": base}), timeout=2)
                self.assertEqual(rejected.exception.code, 401)
                with client.open(base + "/", timeout=2) as response:
                    self.assertIn(b"HomeRadar", response.read())
            finally:
                process.terminate()
                try: stdout, stderr = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    stdout, stderr = process.communicate()
            self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
            self.assertTrue((Path(folder) / "homenode-events.jsonl").exists())

if __name__ == "__main__": unittest.main()
