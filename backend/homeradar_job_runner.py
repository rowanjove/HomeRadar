#!/usr/bin/env python3
"""Controlled job runner for Homeradar-managed systemd oneshot tasks."""

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

TASK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
MUTEX_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DEFAULT_STATUS_DIR = Path("/var/lib/homeradar-jobs/status")
MAX_CONTRACT_BYTES = 16384


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def atomic_write_json(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    if len(data.encode("utf-8")) > MAX_CONTRACT_BYTES:
        payload = {
            "schema_version": 1,
            "task_id": payload.get("task_id", "unknown"),
            "display_name": str(payload.get("display_name", ""))[:64],
            "run_id": payload.get("run_id"),
            "started_at": payload.get("started_at"),
            "finished_at": payload.get("finished_at"),
            "status": payload.get("status", "unknown"),
            "duration_ms": payload.get("duration_ms", 0),
            "exit_code": payload.get("exit_code"),
            "message_code": "TRUNCATED",
            "next_run_at": payload.get("next_run_at"),
        }
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd, pending = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)
    finally:
        if os.path.exists(pending):
            try:
                os.unlink(pending)
            except OSError:
                pass


def read_script_contract(path: Path, run_id: str, min_mtime: float):
    try:
        st = path.lstat()
        if os.path.islink(path) or st.st_size > MAX_CONTRACT_BYTES or st.st_mtime < min_mtime:
            return None
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        if data.get("run_id") and data.get("run_id") != run_id:
            return None
        status = data.get("status")
        if status not in {"success", "partial", "failed", "skipped", "unknown"}:
            return None
        return data
    except (OSError, ValueError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--name", default="")
    parser.add_argument("--mutex", default="")
    parser.add_argument("--status-dir", default=str(DEFAULT_STATUS_DIR))
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    if not TASK_ID_RE.fullmatch(args.task_id):
        print("Invalid task_id", file=sys.stderr)
        return 2
    if args.mutex and not MUTEX_RE.fullmatch(args.mutex):
        print("Invalid mutex", file=sys.stderr)
        return 2
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Missing command", file=sys.stderr)
        return 2

    status_dir = Path(args.status_dir)
    status_path = status_dir / f"{args.task_id}.json"
    display_name = (args.name or args.task_id)[:64]
    run_id = f"{args.task_id}-{int(time.time())}-{os.getpid()}"
    started_at = now_iso()
    t0 = time.monotonic()

    lock_handle = None
    if args.mutex:
        status_dir.mkdir(parents=True, exist_ok=True)
        lock_path = status_dir / f".mutex-{args.mutex}.lock"
        lock_handle = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock_handle.close()
            atomic_write_json(status_path, {
                "schema_version": 1,
                "task_id": args.task_id,
                "display_name": display_name,
                "run_id": run_id,
                "started_at": started_at,
                "finished_at": now_iso(),
                "status": "skipped",
                "duration_ms": 0,
                "exit_code": 0,
                "message_code": "MUTEX_CONFLICT",
                "next_run_at": None,
            })
            print(f"[homeradar-job] skipped due to mutex conflict: {args.mutex}")
            return 0

    try:
        atomic_write_json(status_path, {
            "schema_version": 1,
            "task_id": args.task_id,
            "display_name": display_name,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": None,
            "status": "running",
            "duration_ms": 0,
            "exit_code": None,
            "message_code": "RUNNING",
            "next_run_at": None,
        })

        env = dict(os.environ)
        env["HOMERADAR_TASK_ID"] = args.task_id
        env["HOMERADAR_RUN_ID"] = run_id
        env["HOMERADAR_STATUS_FILE"] = str(status_path)
        pre_mtime = time.time() - 0.1
        proc = subprocess.run(cmd, env=env, check=False)
        rc = proc.returncode
        duration_ms = max(0, int((time.monotonic() - t0) * 1000))
        finished_at = now_iso()

        script_data = read_script_contract(status_path, run_id, pre_mtime)
        if script_data and script_data.get("status") != "running":
            final_status = script_data["status"]
            msg_code = str(script_data.get("message_code") or ("OK" if rc == 0 else "NONZERO_EXIT"))[:48]
        else:
            final_status = "success" if rc == 0 else "failed"
            msg_code = "OK" if rc == 0 else f"EXIT_{rc}"

        atomic_write_json(status_path, {
            "schema_version": 1,
            "task_id": args.task_id,
            "display_name": display_name,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": finished_at,
            "status": final_status,
            "duration_ms": duration_ms,
            "exit_code": rc,
            "message_code": msg_code,
            "next_run_at": script_data.get("next_run_at") if script_data else None,
        })
        return rc
    finally:
        if lock_handle is not None:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
                lock_handle.close()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
