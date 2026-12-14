"""Local-only regression tests for backups, selector state and write conflicts."""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import homeradar_helper as helper
from governance import OperationCoordinator
from ops import OpsCenter, OpsError


class BackupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.live = root / "app.json"
        self.live.write_bytes(b'{"live":true}\n')
        self.live.chmod(0o640)
        self.bak = root / "backups"
        paths = patch.multiple(helper, BACKUP_ROOT=self.bak, SINGBOX_CONFIG=self.live,
                               PICOCLAW_CONFIG=self.live, CHECKIN_CONFIG=self.live)
        paths.start()
        self.addCleanup(paths.stop)

    def seed(self, app, content=b'{"original":true}\r\n'):
        name = app + "/20261214-000000-000000-manual-config.json.bak"
        dest = self.bak / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        return {"id": name}

    def test_all_restore_targets_keep_bytes_owner_and_mode(self):
        for app in ("sing-box", "dailycheckin", "picoclaw"):
            self.live.write_bytes(b'{"live":true}\n')
            if os.geteuid() == 0:
                os.chown(self.live, 65534, 65534)
            before = self.live.stat()
            with patch.object(helper, "run_cmd", return_value=SimpleNamespace(returncode=0)) as check:
                result = helper.handle_backup_restore(self.seed(app))
            self.assertEqual(check.call_count, int(app == "sing-box"))
            self.assertEqual(self.live.read_bytes(), b'{"original":true}\r\n')
            self.assertEqual((self.bak / result["backup"]["id"]).read_bytes(), b'{"live":true}\n')
            after = self.live.stat()
            self.assertEqual((after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)),
                             (before.st_uid, before.st_gid, 0o640))

    def test_corrupt_or_unbacked_restore_cannot_replace_config(self):
        for bad in (b'{"x":"\xff"}', b'[]', b'{'):
            with self.assertRaises(helper.HelperError):
                helper.handle_backup_restore(self.seed("picoclaw", bad))
        with patch.object(helper, "make_backup", return_value=None), self.assertRaises(helper.HelperError):
            helper.handle_backup_restore(self.seed("picoclaw"))
        with patch.object(helper.os, "fchown", side_effect=PermissionError), self.assertRaises(PermissionError):
            helper.handle_backup_restore(self.seed("picoclaw"))
        self.assertEqual(self.live.read_bytes(), b'{"live":true}\n')

    def test_concurrent_edit_during_validation_survives(self):
        def update(*args, **kwargs):
            self.live.write_bytes(b'{"changed":true}')
            return SimpleNamespace(returncode=0)
        with patch.object(helper, "run_cmd", update), self.assertRaises(helper.HelperError) as conflict:
            helper.handle_backup_restore(self.seed("sing-box"))
        self.assertEqual(conflict.exception.code, 409)
        self.assertEqual(self.live.read_bytes(), b'{"changed":true}')
        self.assertFalse(list(self.live.parent.glob(".homeradar-restore-*")))


    def test_workspace_json_is_not_a_restorable_config(self):
        other = self.live.parent / "AGENTS.md"
        other.write_bytes(b'{"test":true}')
        entry = helper.make_backup("picoclaw", other, "ws")
        self.assertFalse(helper.handle_backup_list({})["backups"][0]["restorable"])
        with self.assertRaises(helper.HelperError):
            helper.handle_backup_restore(entry)

    def test_model_and_env_rollback_on_restart_failure(self):
        env = self.live.parent / ".env"
        original = self.live.read_bytes()
        cmd = SimpleNamespace(stdout="active", returncode=0)
        payload = {"defaults":{"max_tokens":1024}, "env_secrets":{"GEMINI_API_KEY":"dummy"}, "restart":True}
        for existing in (False, True):
            if existing:
                env.write_bytes(b"GOOGLE_API_KEY=old\r\n")
            with patch.object(helper, "PICOCLAW_ENV", env), patch.object(helper, "run_cmd",
                    side_effect=[cmd, helper.HelperError(504, "timeout"), cmd, cmd]) as run:
                with self.assertRaisesRegex(helper.HelperError, "已恢复原配置"):
                    helper.handle_picoclaw_apply(payload)
                self.assertEqual(run.call_count, 4)
            self.assertEqual(self.live.read_bytes(), original)
            self.assertEqual(self.live.stat().st_mode & 0o777, 0o640)
            self.assertEqual(env.exists(), existing)
            if existing:
                self.assertEqual(env.read_bytes(), b"GOOGLE_API_KEY=old\r\n")

    def test_inactive_agent_not_started_by_configuration(self):
        with patch.object(helper, "run_cmd", return_value=SimpleNamespace(stdout="inactive", returncode=3)) as cmd:
            with self.assertRaisesRegex(helper.HelperError, "未运行"):
                helper.handle_picoclaw_apply({"defaults":{"max_tokens":1024}, "restart":True})
            self.assertEqual(cmd.call_count, 1)
        self.assertEqual(self.live.read_bytes(), b'{"live":true}\n')

    def test_second_file_failure_reverts_first(self):
        env = self.live.parent / ".env"
        write = helper.atomic_write_text
        def fault(path, *args, **kwargs):
            if path == env:
                raise OSError("full")
            return write(path, *args, **kwargs)
        with patch.object(helper, "PICOCLAW_ENV", env), patch.object(helper, "atomic_write_text", fault):
            with self.assertRaisesRegex(helper.HelperError, "已撤销"):
                helper.handle_picoclaw_apply({"defaults":{"max_tokens":1024}, "env_secrets":{"GOOGLE_API_KEY":"dummy"}})
        self.assertFalse(env.exists())
        self.assertEqual(self.live.read_bytes(), b'{"live":true}\n')


class SelectionTest(unittest.TestCase):
    def setUp(self):
        self.group = {"type": "selector", "tag": "test", "outbounds": ["a", "b", "c"], "default": "b"}
        self.live = {"type": "Selector", "now": "a", "all": ["a", "b", "not-configured"]}
        info = {"singbox": {"groups": [self.group]}}
        services = SimpleNamespace(protected_cache=info, services=[])
        self.ops = OpsCenter(Mock(call=Mock(return_value=info)), OperationCoordinator(), Mock(), None, None, services, Mock())
        self.payload = {"group": "test", "node": "b", "expected_now": "a"}
        self.writes = []
        self.apply = True
        def controller(url, method="GET", body=None, timeout=None):
            if method == "PUT":
                self.writes.append(body)
                if self.apply:
                    self.live["now"] = body["name"]
                return 204, {}
            return 200, {"proxies": {"test": self.live}}
        local = patch("ops.loopback_json", controller)
        local.start()
        self.addCleanup(local.stop)

    def test_confirmed_selection_and_idempotence(self):
        for _ in range(2):
            view = self.ops.proxy_select(self.payload, True)
            self.assertEqual(view["groups"][0]["runtime_now"], "b")
        self.assertEqual(self.writes, [{"name": "b"}])
        self.ops.events.record.assert_called_once()

    def test_unknown_or_stale_choices_are_read_only(self):
        for extra in ({"expected_now": "old"}, {"node": "c"}, {"node": "not-configured"}, {"group": "other"}):
            with self.assertRaises(OpsError):
                self.ops.proxy_select({**self.payload, **extra}, True)
        self.live["type"] = "URLTest"
        with self.assertRaises(OpsError):
            self.ops.proxy_select(self.payload, True)
        self.live.clear()
        view = self.ops.proxy_overview()["groups"][0]
        self.assertFalse(view["selectable"])
        self.assertIsNone(view["runtime_now"])
        self.assertEqual(self.writes, [])

    def test_unconfirmed_write_never_creates_success_event(self):
        self.apply = False
        self.ops.proxy_select(self.payload, True)
        self.assertEqual(self.ops.audit.record.call_args.args[2], "unconfirmed")
        self.ops.events.record.assert_not_called()
