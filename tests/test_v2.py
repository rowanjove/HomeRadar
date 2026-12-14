import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import homeradar_helper as helper
from collectors import InterfaceSampler, QualitySampler
from events import Events
from governance import AuthManager, ResourceGovernor, run_diagnostics
from homeradar import BoundedServer, Node
from ops import OpsError
from router import RouterBinding
from services import parse_checkin
from storage import StorageManager


class SecurityAndAuthTests(unittest.TestCase):
    def test_hmac_challenge_and_csrf_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            key = "super-secret-management-key-1234"
            (p / "key").write_text(key)
            (p / "devices.json").write_text(json.dumps({"02:00:00:00:00:11": {"mac": "02:00:00:00:00:11", "name": "dev"}}))
            node = Node(Namespace(web=str(ROOT / "dist"), directory=tmp, interface="lo", port=0, management_key_file=str(p / "key")))
            with BoundedServer(("127.0.0.1", 0), node) as srv:
                node.port = srv.server_address[1]
                import threading
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    def call(path, method="GET", body=None, headers=None):
                        c = HTTPConnection("127.0.0.1", node.port, timeout=4)
                        try:
                            hdrs = {"Content-Type": "application/json", **(headers or {})}
                            c.request(method, path, None if body is None else json.dumps(body), hdrs)
                            r = c.getresponse()
                            return r.status, r.getheader("Set-Cookie"), json.loads(r.read())
                        finally:
                            c.close()

                    # Challenge -> HMAC login
                    st, _, ch = call("/api/auth/challenge")
                    self.assertEqual(st, 200)
                    nonce = ch["data"]["nonce"]
                    sig = hmac.new(key.encode(), nonce.encode(), hashlib.sha256).hexdigest()

                    # V2 POST without auth -> 401
                    self.assertEqual(call("/api/v2/system/governance", "POST", {"throttle_mem_mb": 95})[0], 401)

                    st, set_cookie, auth_res = call("/api/auth", "POST", {"nonce": nonce, "hmac": sig})
                    self.assertEqual(st, 200)
                    cookie = set_cookie.split(";")[0]
                    csrf = auth_res["csrf_token"]
                    self.assertTrue(csrf)

                    # V2 POST with cookie but missing CSRF -> 403
                    self.assertEqual(call("/api/v2/system/governance", "POST", {"throttle_mem_mb": 95}, {"Cookie": cookie})[0], 403)

                    # V2 POST with cookie + valid CSRF -> 200
                    st, _, gres = call("/api/v2/system/governance", "POST", {"throttle_mem_mb": 95}, {"Cookie": cookie, "X-CSRF-Token": csrf})
                    self.assertEqual(st, 200)
                    self.assertEqual(gres["data"]["governor"]["config"]["throttle_mem_mb"], 95)

                    headers = {"Cookie": cookie, "X-CSRF-Token": csrf}
                    endpoint = "/api/v2/system/governance"
                    with patch("homeradar.Handler.router_admin", return_value=False):
                        for name in ("custom_scripts_enabled", "require_loopback_for_secrets"):
                            self.assertEqual(call(endpoint, "POST", {name: True}, headers)[0], 403)
                    self.assertEqual(call(endpoint, "POST", {"custom_scripts_enabled": "false"}, headers)[0], 400)
                    with patch.object(node.helper, "call", side_effect=OpsError(503, "test helper unavailable")) as helper_call:
                        self.assertEqual(call(endpoint, "POST", {"custom_scripts_enabled": True, "throttle_mem_mb": 12}, headers)[0], 400)
                        helper_call.assert_not_called()
                        self.assertEqual(call(endpoint, "POST", {"custom_scripts_enabled": True, "throttle_mem_mb": 110}, headers)[0], 503)
                    self.assertEqual(node.governor.snapshot()["config"]["throttle_mem_mb"], 95)
                    self.assertEqual(json.loads((p/"system-settings.json").read_text())["throttle_mem_mb"], 95)

                    with patch("homeradar.Handler.router_admin", return_value=False), patch.object(node.helper, "call") as helper_call:
                        for action in ("preview", "apply"):
                            payload = {"operations": [{"action": "upsert_node", "node": {"uuid": "fixture"}}]}
                            self.assertEqual(call("/api/v2/proxy/nodes/" + action, "POST", payload, headers)[0], 403)
                        helper_call.assert_not_called()
                    # Non-loopback secret rejection check
                    with patch.object(node.ops, "_protected", return_value={}):
                        with self.assertRaises(Exception):
                            node.ops._require_secret_channel(False)
                finally:
                    srv.shutdown()
                    th.join(2)

    def test_invalid_signature_is_rejected_without_encoding_error(self):
        auth = AuthManager("a" * 32)
        status, token, csrf = auth.login({"nonce": auth.issue_challenge(), "hmac": "错误"})
        self.assertEqual(status, 401)
        self.assertIsNone(token)
        self.assertIsNone(csrf)

    def test_auth_lockout_on_repeated_failures(self):
        auth = AuthManager("abcdef1234567890abcdef1234567890")
        for _ in range(5):
            auth.last_attempt = -10
            code, _, _ = auth.login({"key": "wrong"})
            self.assertEqual(code, 401)
        auth.last_attempt = -10
        code, _, _ = auth.login({"key": "wrong"})
        self.assertEqual(code, 429)


class HelperSafetyTests(unittest.TestCase):
    def test_path_traversal_symlink_and_unit_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            (root / "secret.txt").write_text("TOP_SECRET")
            sym = scripts / "evil.sh"
            os.symlink(root / "secret.txt", sym)
            with patch.object(helper, "SCRIPTS_DIR", scripts), patch.object(helper, "POLICY_PATH", root / "policy.json"):
                (root / "policy.json").write_text('{"custom_scripts_enabled": true}')
                with self.assertRaises(helper.HelperError) as ctx:
                    helper.handle_script_read({"name": "../secret.txt"})
                self.assertEqual(ctx.exception.code, 400)
                with self.assertRaises(helper.HelperError) as ctx2:
                    helper.handle_script_read({"name": "evil.sh"})
                self.assertEqual(ctx2.exception.code, 403)
            with self.assertRaises(helper.HelperError) as ctx3:
                helper.handle_service_action({"unit": "ssh.service", "action": "stop"})
            self.assertEqual(ctx3.exception.code, 403)
            with self.assertRaises(helper.HelperError) as ctx4:
                helper.handle_job_save({"task_id": "../bad", "display_name": "x", "script_name": "a.sh", "on_calendar": "daily"})
            self.assertEqual(ctx4.exception.code, 400)

    def test_singbox_boundary_preserves_secret_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sb_cfg = root / "config.json"
            bak_dir = root / "backups"
            orig = {
                "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
                "outbounds": [
                    {"type": "selector", "tag": "Default Proxy", "outbounds": ["HK-1"], "default": "HK-1"},
                    {"type": "vless", "tag": "HK-1", "server": "example.com", "server_port": 443, "uuid": "secret-uuid-1", "tls": {"enabled": True, "server_name": "sni.example.com"}},
                    {"type": "direct", "tag": "DIRECT"},
                ],
                "route": {"final": "Default Proxy"},
            }
            sb_cfg.write_text(json.dumps(orig))
            sha = helper.file_sha256(sb_cfg)

            with patch.object(helper, "SINGBOX_CONFIG", sb_cfg), \
                 patch.object(helper, "BACKUP_ROOT", bak_dir), \
                 patch.object(helper, "run_cmd", return_value=subprocess.CompletedProcess([], 0, "", "")):
                # Edit node without supplying uuid -> must keep secret-uuid-1
                res = helper.handle_singbox_apply({
                    "expected_sha256": sha,
                    "operations": [{"action": "upsert_node", "original_tag": "HK-1", "node": {"tag": "HK-1", "type": "vless", "server": "new.example.com", "server_port": 8443}}],
                    "restart": False,
                })
                self.assertTrue(res["applied"])
                saved = json.loads(sb_cfg.read_text())
                self.assertEqual(saved["outbounds"][1]["uuid"], "secret-uuid-1")
                self.assertEqual(saved["outbounds"][1]["server"], "new.example.com")
                self.assertEqual(saved["inbounds"], orig["inbounds"])

                # Conflict detection
                with self.assertRaises(helper.HelperError) as c_err:
                    helper.handle_singbox_preview({"expected_sha256": sha, "operations": []})
                self.assertEqual(c_err.exception.code, 409)

            # Verify auto-rollback when sing-box restart fails
            def fail_restart(args, **_):
                if args[:2] == ["systemctl", "restart"]:
                    return subprocess.CompletedProcess(args, 1, "", "failed")
                if args[:2] == ["systemctl", "is-active"]:
                    return subprocess.CompletedProcess(args, 3, "failed", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with patch.object(helper, "SINGBOX_CONFIG", sb_cfg), \
                 patch.object(helper, "BACKUP_ROOT", bak_dir), \
                 patch.object(helper, "run_cmd", side_effect=fail_restart):
                with self.assertRaises(helper.HelperError) as r_err:
                    helper.handle_singbox_apply({
                        "operations": [{"action": "upsert_node", "original_tag": "HK-1", "node": {"tag": "HK-1", "type": "vless", "server": "broken.example.com", "server_port": 443}}],
                        "restart": True,
                    })
                self.assertEqual(r_err.exception.code, 500)
                self.assertIn("服务未确认恢复", str(r_err.exception))
                restored = json.loads(sb_cfg.read_text())
                self.assertEqual(restored["outbounds"][1]["server"], "new.example.com")

    def test_proxy_timeout_restores_bytes_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.json"
            cfg.write_bytes(b'{"outbounds":[]}\r\n')
            cfg.chmod(0o600)
            original = cfg.read_bytes()
            snapshot = helper.file_sha256(cfg)
            candidate = ({"outbounds":[{"tag":"test"}]}, ["change"], snapshot)
            with patch.multiple(helper, SINGBOX_CONFIG=cfg, BACKUP_ROOT=root/"backups"), patch.object(
                    helper, "build_singbox_candidate", return_value=candidate), patch.object(
                    helper, "restart_and_verify_singbox", side_effect=[helper.HelperError(504, "timeout"), None]) as restart:
                with self.assertRaisesRegex(helper.HelperError, "已恢复原配置和服务"):
                    helper.handle_singbox_apply({"restart":True})
                self.assertEqual(restart.call_count, 2)
                self.assertEqual(cfg.read_bytes(), original)
                self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)

    def test_picoclaw_workspace_whitelist_and_config_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "workspace"
            ws.mkdir()
            (ws / "AGENTS.md").write_text("# rules")
            cfg = root / "config.json"
            cfg.write_text(json.dumps({
                "agents": {"defaults": {"model_name": "gemini", "provider": "gemini", "max_tokens": 3072, "restrict_to_workspace": True}},
                "model_list": [{"model_name": "gemini", "provider": "gemini", "api_base": "https://generativelanguage.googleapis.com/v1beta"}],
                "channel_list": {"telegram": {"enabled": True, "allow_from": ["123"]}},
                "tools": {"exec": {"enabled": True}},
            }))
            with patch.object(helper, "PICOCLAW_WORKSPACE", ws), \
                 patch.object(helper, "PICOCLAW_CONFIG", cfg), \
                 patch.object(helper, "PICOCLAW_ENV", root / ".env"), \
                 patch.object(helper, "PICOCLAW_SECURITY", root / ".security.yml"), \
                 patch.object(helper, "BACKUP_ROOT", root / "baks"):
                with self.assertRaises(helper.HelperError):
                    helper.handle_picoclaw_ws_read({"path": "../.env"})
                wres = helper.handle_picoclaw_ws_write({"path": "memory/note.md", "content": "hello"})
                self.assertEqual(wres["path"], "memory/note.md")
                ares = helper.handle_picoclaw_apply({"defaults": {"max_tokens": 4096}, "restart": False})
                self.assertTrue(ares["applied"])
                updated = json.loads(cfg.read_text())
                self.assertEqual(updated["agents"]["defaults"]["max_tokens"], 4096)
                self.assertTrue(updated["agents"]["defaults"]["restrict_to_workspace"])

    def test_cli_helper_error_json_under_c_locale(self):
        helper_path = ROOT / "backend" / "homeradar_helper.py"
        res = subprocess.run(
            [sys.executable, str(helper_path), "calendar-preview"],
            input=b'{"on_calendar":"invalid-expr"}',
            capture_output=True,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
            check=False,
        )
        self.assertEqual(res.returncode, 1)
        parsed = json.loads(res.stdout.decode("utf-8"))
        self.assertFalse(parsed["ok"])
        self.assertTrue(parsed["error"])


class JobRunnerAndGovernanceTests(unittest.TestCase):
    def test_system_control_rejection_is_not_success(self):
        failure = subprocess.CompletedProcess([], 1, "", "test")
        with patch.object(helper, "run_cmd", return_value=failure):
            for action in (helper.handle_checkin_run, helper.handle_singbox_sub_run):
                with self.assertRaises(helper.HelperError) as err:
                    action({})
                self.assertEqual(err.exception.code, 502)

    def test_job_save_rollback_and_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {k: root / k for k in ("SYSTEMD_DIR", "META_DIR", "ETC_DIR", "WORK_DIR", "JOB_ENV_DIR", "SCRIPTS_DIR", "STATUS_DIR")}
            for path in paths.values():
                path.mkdir()
            (paths["SCRIPTS_DIR"] / "demo.sh").write_text("echo ok")
            fail_once = []
            def control(args, **kwargs):
                if args[0] == "systemd-analyze":
                    return subprocess.CompletedProcess(args, 0, "Normalized form: daily\nNext elapse: 1\nIteration #2: 2\nIteration #3: 3", "")
                self.assertEqual(args[0], "systemctl")
                error = bool(fail_once and args[1] == fail_once[0])
                if error:
                    fail_once.pop()
                return subprocess.CompletedProcess(args, int(error), "", "")
            with patch.multiple(helper, **paths), patch.object(helper, "run_cmd", side_effect=control), patch.object(
                    helper, "load_policy", return_value={"custom_scripts_enabled": True}), patch("os.geteuid", return_value=1000):
                payload = {"task_id":"demo", "display_name":"Test", "script_name":"demo.sh", "on_calendar":"daily",
                           "args":["hello world"], "cpu_weight":42, "enabled":False, "create_only":True}
                created = helper.handle_job_save(payload)
                self.assertEqual(len(created["calendar"]["next_runs"]), 3)
                with self.assertRaises(helper.HelperError):
                    helper.handle_job_save(payload)
                meta = paths["META_DIR"] / "demo.json"
                service = paths["SYSTEMD_DIR"] / "homeradar-job-demo.service"
                before = (meta.read_bytes(), service.read_bytes())
                fail_once.append("enable")
                with self.assertRaises(helper.HelperError):
                    helper.handle_job_save(dict(payload, create_only=False, enabled=True, cpu_weight=80))
                self.assertEqual(before, (meta.read_bytes(), service.read_bytes()))
                fail_once.append("enable")
                with self.assertRaises(helper.HelperError):
                    helper.handle_job_action({"task_id":"demo", "action":"enable"})
                self.assertFalse(json.loads(meta.read_text())["enabled"])
                helper.handle_job_action({"task_id":"demo", "action":"enable"})
                self.assertTrue(json.loads(meta.read_text())["enabled"])
                helper.handle_job_delete({"task_id":"demo"})
                self.assertFalse(service.exists() or meta.exists())

    def test_job_runner_contract_and_mutex(self):
        with tempfile.TemporaryDirectory() as tmp:
            st_dir = Path(tmp)
            runner = ROOT / "backend" / "homeradar_job_runner.py"
            res = subprocess.run([sys.executable, str(runner), "--task-id", "t1", "--name", "Test Task",
                                  "--mutex", "m1", "--status-dir", str(st_dir), "--", sys.executable, "-c", "print('ok')"],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0)
            contract = json.loads((st_dir / "t1.json").read_text())
            self.assertEqual(contract["schema_version"], 1)
            self.assertEqual(contract["status"], "success")
            self.assertEqual(contract["exit_code"], 0)

            # Hold mutex lock in parent -> runner must skip cleanly
            import fcntl
            lock_f = open(st_dir / ".mutex-m1.lock", "a+")
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                res2 = subprocess.run([sys.executable, str(runner), "--task-id", "t2", "--mutex", "m1",
                                       "--status-dir", str(st_dir), "--", sys.executable, "-c", "print('should-skip')"],
                                      capture_output=True, text=True, check=False)
                self.assertEqual(res2.returncode, 0)
                c2 = json.loads((st_dir / "t2.json").read_text())
                self.assertEqual(c2["status"], "skipped")
                self.assertEqual(c2["message_code"], "MUTEX_CONFLICT")
            finally:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
                lock_f.close()

    def test_governor_hysteresis_and_storage_rollup(self):
        gov = ResourceGovernor()
        fake_now = [1000.0]
        def fake_mem(mb):
            return f"MemTotal: 391168 kB\nMemAvailable: {mb * 1024} kB\n"

        with patch("governance.time.monotonic", side_effect=lambda: fake_now[0]), \
             patch("governance.read_psi", return_value={"some": {"avg60": 0.0}}), \
             patch("governance.os.statvfs", return_value=type("S", (), {"f_blocks": 1000000, "f_frsize": 4096, "f_bavail": 600000})()):
            with patch("governance.text", side_effect=lambda p, *_: fake_mem(85) if "meminfo" in p else ""):
                gov.sample()
                self.assertEqual(gov.level, "normal")
                fake_now[0] += 130.0
                gov.sample()
                self.assertEqual(gov.level, "throttled")

            # Recovering above 100 MiB must wait 180s before stepping down
            with patch("governance.text", side_effect=lambda p, *_: fake_mem(150) if "meminfo" in p else ""):
                fake_now[0] += 60.0
                gov.sample()
                self.assertEqual(gov.level, "throttled")
                fake_now[0] += 190.0
                gov.sample()
                self.assertEqual(gov.level, "normal")

        with tempfile.TemporaryDirectory() as tmp:
            db = StorageManager(Path(tmp) / "hr.db", Path(tmp))
            now_ts = int(time.time())
            db.enqueue_metric({"ts": now_ts - 60, "cpu_pct": 12.0, "mem_avail_mb": 160.0, "swap_used_mb": 50.0, "temp_c": 42.0,
                               "wlan_rx_bps": 1000, "wlan_tx_bps": 200, "tun_rx_bps": 500, "tun_tx_bps": 100,
                               "gw_rtt_ms": 2.5, "gw_loss_pct": 0.0, "gw_jitter_ms": 0.3, "mesh_rtt_ms": 3.0, "mesh_loss_pct": 0.0,
                               "wan_rx_bps": None, "wan_tx_bps": None, "wireless_cnt": 10, "sticky_cnt": 0})
            db.flush_batch(allow_maintenance=True)
            self.assertEqual(len(db.query_series("1h")), 1)
            d1 = db.record_router_config("192.0.2.1", "客厅", {"w50_ch": 48})
            self.assertIsNotNone(d1)
            self.assertIsNone(db.record_router_config("192.0.2.1", "客厅", {"w50_ch": 48}))
            self.assertIsNotNone(db.record_router_config("192.0.2.1", "客厅", {"w50_ch": 36}))
            db.close()

    def test_events_dedup_checkin_pojie52_and_router_sync_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Events(Path(tmp) / "events.jsonl")
            ev.record("network", "网关丢包", "RTT 异常", severity="warn", dedup_key="gw-loss")
            ev.record("network", "网关丢包", "RTT 仍异常", severity="warn", dedup_key="gw-loss")
            page = ev.page(10)
            self.assertEqual(len(page["events"]), 1)
            self.assertEqual(page["events"][0]["count"], 2)

            lines = [
                (None, "[2026-11-29 08:30:00] 🚀 开始执行每日自动签到..."),
                (None, "✅ 吾爱破解: 每日签到任务完成，奖励已入账！"),
                (None, "⏭️ GLaDOS: 未配置 Cookie，已跳过"),
                (None, "⚠️ 百度贴吧: 未获取到关注的贴吧列表"),
            ]
            parsed = {x["id"]: x for x in parse_checkin(lines)}
            self.assertEqual(parsed["pojie52"]["status"], "success")
            self.assertEqual(parsed["glados"]["status"], "skipped")
            self.assertEqual(parsed["tieba"]["status"], "partial")

            # Verify RouterBinding._background_sync passes (devices, sampled_at) to on_sync
            called = []
            rb = RouterBinding("wlan0", on_sync=lambda devs, ts: called.append((devs, ts)))
            rb.binding = {"host": "192.0.2.1", "main": {}, "leaves": {}, "snapshot": None}
            with patch.object(rb, "gateway", return_value="192.0.2.1"), \
                 patch.object(rb, "_collect_mesh_locked", return_value={"sampled_at": "ts-1", "devices": {"aa:bb:cc:dd:ee:ff": {}}, "mesh": {}, "warning": None}):
                rb._background_sync()
            self.assertEqual(called, [({"aa:bb:cc:dd:ee:ff": {}}, "ts-1")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
