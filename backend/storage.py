"""Lightweight SQLite WAL tiered time-series & budget storage for HomeRadar."""

from contextlib import contextmanager
import json
import sqlite3
import threading
import time
from pathlib import Path

from collectors import percentile95, timestamp

RETENTION_1M_SEC = 48 * 3600
RETENTION_5M_SEC = 7 * 86400
RETENTION_1H_SEC = 90 * 86400
RETENTION_1D_SEC = 365 * 86400
MAX_WAL_BYTES = 1024 * 1024
MAX_CONFIG_HISTORY = 200
MAX_TASK_RUNS = 200
BUDGET_PATHS = ("/var/backups/homeradar", "/var/lib/homeradar-jobs")


class _P95:
    def __init__(self):
        self.values = []

    def step(self, value):
        if value is not None:
            self.values.append(value)

    def finalize(self):
        return percentile95(self.values)


class StorageManager:
    def __init__(self, db_path: Path, data_dir: Path):
        self.db_path = Path(db_path)
        self.data_dir = Path(data_dir)
        self.lock = threading.Lock()
        self.pending_1m = []
        self.last_rollup = 0.0
        self.budget_check = None
        self.conn = None
        self._init_db()

    def _init_db(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.create_aggregate("p95", 1, _P95)
        self.rollup_cursor = None
        cur = self.conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA cache_size=-1024")
        cur.execute("PRAGMA temp_store=MEMORY")
        cur.execute("PRAGMA busy_timeout=3000")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS metrics_1m (
                ts INTEGER PRIMARY KEY,
                cpu_pct REAL,
                mem_avail_mb REAL,
                swap_used_mb REAL,
                temp_c REAL,
                wlan_rx_bps REAL,
                wlan_tx_bps REAL,
                tun_rx_bps REAL,
                tun_tx_bps REAL,
                gw_rtt_ms REAL,
                gw_loss_pct REAL,
                gw_jitter_ms REAL,
                mesh_rtt_ms REAL,
                mesh_loss_pct REAL,
                wan_rx_bps REAL,
                wan_tx_bps REAL,
                wireless_cnt INTEGER,
                sticky_cnt INTEGER
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS metrics_rollup (
                bucket TEXT NOT NULL,
                ts INTEGER NOT NULL,
                samples INTEGER NOT NULL,
                cpu_avg REAL,
                cpu_max REAL,
                mem_min REAL,
                mem_avg REAL,
                wlan_rx_avg REAL,
                wlan_rx_max REAL,
                tun_rx_avg REAL,
                gw_rtt_avg REAL,
                gw_rtt_p95 REAL,
                gw_loss_avg REAL,
                PRIMARY KEY (bucket, ts)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS router_config_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL,
                node_id TEXT NOT NULL,
                node_label TEXT,
                changes_json TEXT NOT NULL,
                snapshot_json TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS task_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                duration_ms INTEGER,
                exit_code INTEGER,
                summary TEXT
            )
        """)
        # Old versions overwrote partially covered buckets and stored MAX as P95.
        # Keep unrecoverable rows for audit but never mix them into verified trends.
        cur.execute("CREATE TABLE IF NOT EXISTS metric_meta (key TEXT PRIMARY KEY, value INTEGER)")
        self.conn.commit()
        # Keep a contended writer from stalling dashboard reads for seconds.
        self.conn.execute("PRAGMA busy_timeout=250")

    @contextmanager
    def _write_locked(self):
        with self.lock:
            try:
                yield
            except BaseException:
                if self.conn and self.conn.in_transaction:
                    self.conn.rollback()
                raise

    def close(self):
        with self.lock:
            if self.conn:
                try:
                    self.conn.close()
                except sqlite3.Error:
                    pass
                self.conn = None

    def enqueue_metric(self, row: dict):
        with self.lock:
            self.pending_1m.append(row)
            if len(self.pending_1m) > 120:
                self.pending_1m = self.pending_1m[-120:]

    def flush_batch(self, allow_maintenance=True):
        with self._write_locked():
            if not self.conn:
                return 0
            rows = list(self.pending_1m)
            if rows:
                self.conn.executemany("""
                    INSERT OR REPLACE INTO metrics_1m (
                        ts, cpu_pct, mem_avail_mb, swap_used_mb, temp_c,
                        wlan_rx_bps, wlan_tx_bps, tun_rx_bps, tun_tx_bps,
                        gw_rtt_ms, gw_loss_pct, gw_jitter_ms, mesh_rtt_ms, mesh_loss_pct,
                        wan_rx_bps, wan_tx_bps, wireless_cnt, sticky_cnt
                    ) VALUES (
                        :ts, :cpu_pct, :mem_avail_mb, :swap_used_mb, :temp_c,
                        :wlan_rx_bps, :wlan_tx_bps, :tun_rx_bps, :tun_tx_bps,
                        :gw_rtt_ms, :gw_loss_pct, :gw_jitter_ms, :mesh_rtt_ms, :mesh_loss_pct,
                        :wan_rx_bps, :wan_tx_bps, :wireless_cnt, :sticky_cnt
                    )
                """, rows)
                self.conn.commit()
                self.pending_1m.clear()

            now_mono = time.monotonic()
            if allow_maintenance and now_mono - self.last_rollup >= 300:
                self._rollup_and_prune_locked(int(time.time()))
                self.last_rollup = now_mono
            return len(rows)

    def _rollup_and_prune_locked(self, now_ts: int):
        # First pass rebuilds available history. Later passes revisit only buckets
        # touched since maintenance, always starting at a full bucket boundary.
        cutoff = now_ts - RETENTION_1M_SEC
        for bucket, step in (("5m", 300), ("1h", 3600), ("1d", 86400)):
            earliest = ((cutoff + step - 1) // step) * step
            since = earliest if self.rollup_cursor is None else max(earliest, self.rollup_cursor // step * step)
            self.conn.execute("INSERT OR IGNORE INTO metric_meta(key, value) VALUES (?, ?)",
                              ("verified_" + bucket, earliest))
            rows = self.conn.execute("""
                SELECT
                    (ts / ?) * ? AS bts,
                    COUNT(*) AS cnt,
                    AVG(cpu_pct) AS cpu_avg,
                    MAX(cpu_pct) AS cpu_max,
                    MIN(mem_avail_mb) AS mem_min,
                    AVG(mem_avail_mb) AS mem_avg,
                    AVG(wlan_rx_bps) AS wlan_rx_avg,
                    MAX(wlan_rx_bps) AS wlan_rx_max,
                    AVG(tun_rx_bps) AS tun_rx_avg,
                    AVG(gw_rtt_ms) AS gw_rtt_avg,
                    p95(gw_rtt_ms) AS gw_rtt_p95,
                    AVG(gw_loss_pct) AS gw_loss_avg
                FROM metrics_1m
                WHERE ts >= ? AND ts <= ?
                GROUP BY bts
            """, (step, step, since, now_ts)).fetchall()
            if rows:
                self.conn.executemany("""
                    INSERT OR REPLACE INTO metrics_rollup (
                        bucket, ts, samples, cpu_avg, cpu_max, mem_min, mem_avg,
                        wlan_rx_avg, wlan_rx_max, tun_rx_avg, gw_rtt_avg, gw_rtt_p95, gw_loss_avg
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    (bucket, r["bts"], r["cnt"], r["cpu_avg"], r["cpu_max"], r["mem_min"], r["mem_avg"],
                     r["wlan_rx_avg"], r["wlan_rx_max"], r["tun_rx_avg"], r["gw_rtt_avg"], r["gw_rtt_p95"], r["gw_loss_avg"])
                    for r in rows
                ])

        # Bounded prune after aggregation
        self.conn.execute("DELETE FROM metrics_1m WHERE ts < ?", (now_ts - RETENTION_1M_SEC,))
        self.conn.execute("DELETE FROM metrics_rollup WHERE bucket='5m' AND ts < ?", (now_ts - RETENTION_5M_SEC,))
        self.conn.execute("DELETE FROM metrics_rollup WHERE bucket='1h' AND ts < ?", (now_ts - RETENTION_1H_SEC,))
        self.conn.execute("DELETE FROM metrics_rollup WHERE bucket='1d' AND ts < ?", (now_ts - RETENTION_1D_SEC,))
        self.conn.commit()

        self.rollup_cursor = now_ts
        wal_path = Path(str(self.db_path) + "-wal")
        if wal_path.exists() and wal_path.stat().st_size > MAX_WAL_BYTES:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def query_series(self, window="1h"):
        now_ts = int(time.time())
        with self.lock:
            if not self.conn:
                return []
            if window == "1h":
                rows = self.conn.execute(
                    "SELECT * FROM metrics_1m WHERE ts BETWEEN ? AND ? ORDER BY ts LIMIT 120",
                    (now_ts - 3600, now_ts),
                ).fetchall()
            else:
                bucket, seconds = ("5m", 86400) if window == "24h" else ("1h", 7 * 86400)
                rows = self.conn.execute("""
                    SELECT *
                    FROM metrics_rollup WHERE bucket=? AND ts BETWEEN ? AND ?
                    AND ts >= (SELECT value FROM metric_meta WHERE key=?)
                    ORDER BY ts LIMIT 300
                """, (bucket, now_ts - seconds, now_ts, "verified_" + bucket)).fetchall()
            return [dict(r) for r in rows]

    def record_router_config(self, node_id, node_label, snapshot_obj):
        snap_str = json.dumps(snapshot_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._write_locked():
            if not self.conn:
                return None
            last = self.conn.execute(
                "SELECT snapshot_json FROM router_config_history WHERE node_id = ? ORDER BY id DESC LIMIT 1",
                (node_id,),
            ).fetchone()
            if last and last["snapshot_json"] == snap_str:
                return None
            changes = []
            if last:
                try:
                    prev = json.loads(last["snapshot_json"])
                    for k in sorted(set(prev.keys()) | set(snapshot_obj.keys())):
                        if prev.get(k) != snapshot_obj.get(k):
                            changes.append({"field": k, "old": prev.get(k), "new": snapshot_obj.get(k)})
                except ValueError:
                    changes = [{"field": "snapshot", "old": None, "new": "updated"}]
            else:
                changes = [{"field": "baseline", "old": None, "new": "recorded"}]
            at = timestamp()
            self.conn.execute(
                "INSERT INTO router_config_history (at, node_id, node_label, changes_json, snapshot_json) VALUES (?, ?, ?, ?, ?)",
                (at, node_id, node_label, json.dumps(changes, ensure_ascii=False), snap_str),
            )
            self.conn.execute(
                "DELETE FROM router_config_history WHERE id NOT IN (SELECT id FROM router_config_history ORDER BY id DESC LIMIT ?)",
                (MAX_CONFIG_HISTORY,),
            )
            self.conn.commit()
            return {"at": at, "node_id": node_id, "node_label": node_label, "changes": changes}

    def recent_router_configs(self, limit=30):
        with self.lock:
            if not self.conn:
                return []
            rows = self.conn.execute(
                "SELECT id, at, node_id, node_label, changes_json FROM router_config_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                try:
                    ch = json.loads(r["changes_json"])
                except ValueError:
                    ch = []
                out.append({"id": r["id"], "at": r["at"], "node_id": r["node_id"], "node_label": r["node_label"], "changes": ch})
            return out

    def record_task_run(self, task_id, source, status, started_at, finished_at, duration_ms, exit_code, summary):
        with self._write_locked():
            if not self.conn:
                return
            exists = self.conn.execute(
                "SELECT 1 FROM task_runs WHERE task_id=? AND started_at=? AND status=? LIMIT 1",
                (task_id, started_at, status),
            ).fetchone()
            if exists:
                return
            self.conn.execute(
                "INSERT INTO task_runs (task_id, source, status, started_at, finished_at, duration_ms, exit_code, summary) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (task_id, source, status, started_at, finished_at, duration_ms, exit_code, str(summary or "")[:160]),
            )
            self.conn.execute(
                "DELETE FROM task_runs WHERE id NOT IN (SELECT id FROM task_runs ORDER BY id DESC LIMIT ?)",
                (MAX_TASK_RUNS,),
            )
            self.conn.commit()

    def recent_task_runs(self, limit=40):
        with self.lock:
            if not self.conn:
                return []
            rows = self.conn.execute(
                "SELECT task_id, source, status, started_at, finished_at, duration_ms, exit_code, summary FROM task_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def history_paused(self, budget_mb, allow_maintenance):
        """Throttle optional metrics only. Never delete user data to recover space."""
        now = time.monotonic()
        if self.budget_check:
            checked, budget, paused = self.budget_check
            if budget == budget_mb and now - checked < 300:
                return paused
        usage = self.storage_usage(budget_mb, BUDGET_PATHS)
        if usage["over_budget"] and allow_maintenance:
            with self.lock:
                if self.conn and not self.conn.in_transaction:
                    try:
                        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    except sqlite3.OperationalError:
                        # A busy reader or low disk must not prevent budget backoff.
                        pass
            usage = self.storage_usage(budget_mb, BUDGET_PATHS)
        self.budget_check = (now, budget_mb, usage["over_budget"])
        return usage["over_budget"]

    def storage_usage(self, budget_mb=64, extra_paths=()):
        def file_size(p: Path):
            try:
                return p.stat().st_size if p.is_file() else 0
            except OSError:
                return 0

        def dir_size(d: Path):
            total = 0
            if d.is_dir():
                for p in d.rglob("*"):
                    if p.is_file() and not p.is_symlink():
                        try:
                            total += p.stat().st_size
                        except OSError:
                            pass
            return total

        db_bytes = sum(file_size(Path(str(self.db_path) + suf)) for suf in ("", "-wal", "-shm"))
        events_bytes = file_size(self.data_dir / "homenode-events.jsonl") + file_size(self.data_dir / "homenode-events-archive.jsonl")
        audit_bytes = file_size(self.data_dir / "homeradar-audit.jsonl")
        devices_bytes = file_size(self.data_dir / "devices.json")
        extras = {str(p): dir_size(Path(p)) for p in extra_paths}
        total = db_bytes + events_bytes + audit_bytes + devices_bytes + sum(extras.values())
        budget_bytes = budget_mb * 1024 * 1024
        return {
            "total_bytes": total,
            "budget_bytes": budget_bytes,
            "over_budget": total > budget_bytes,
            "breakdown": {
                "sqlite_bytes": db_bytes,
                "events_bytes": events_bytes,
                "audit_bytes": audit_bytes,
                "devices_bytes": devices_bytes,
                **extras,
            },
        }
