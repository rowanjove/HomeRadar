import sqlite3
import sys
import time
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from collectors import percentile95
from storage import StorageManager


class HistoryTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.db = StorageManager(Path(root.name) / "test.db", Path(root.name))
        self.addCleanup(self.db.close)
        self.t = 86400 * 20000
        self.db.conn.executemany("INSERT INTO metrics_1m(ts,gw_rtt_ms) VALUES(?,?)",
                                 [(self.t + 60*i, 500 if i == 0 else 2) for i in range(60)])

    def test_rank_and_missing_samples(self):
        self.assertIsNone(percentile95([None, *range(19)]))
        self.assertEqual(percentile95(range(1, 21)), 19)
        self.assertEqual(percentile95([None, *range(1, 61)]), 57)

    def test_complete_hour_survives_moving_cutoff_and_restart(self):
        for offset in [86400, 89700, 90000, 172830, 180000]:
            self.db.rollup_cursor = None
            self.db._rollup_and_prune_locked(self.t + offset)
            row = self.db.conn.execute("SELECT samples,gw_rtt_avg,gw_rtt_p95 FROM metrics_rollup WHERE bucket='1h' AND ts=?", (self.t,)).fetchone()
            self.assertEqual(tuple(row), (60, 10.3, 2))

    def test_rebuild_excludes_unverifiable_legacy_rows(self):
        self.db.conn.execute("INSERT INTO metrics_rollup(bucket,ts,samples,gw_rtt_p95) VALUES('1h',?,3,500)", (self.t - 3*86400,))
        self.db._rollup_and_prune_locked(self.t+3600)
        with patch("storage.time.time", return_value=self.t+3600):
            self.assertEqual(len(self.db.query_series("1h")), 60)
            self.assertEqual(len(self.db.query_series("24h")), 12)
            self.assertEqual(len(self.db.query_series("7d")), 1)
            self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM metrics_rollup WHERE bucket='1h'").fetchone()[0], 2)

    def test_incremental_rollup_keeps_whole_day(self):
        for i in range(5, 61, 5):
            self.db._rollup_and_prune_locked(self.t + i * 60)
        for bucket, count in [('5m', 5), ('1h', 60), ('1d', 60)]:
            result = self.db.conn.execute("SELECT samples FROM metrics_rollup WHERE bucket=? AND ts=?", (bucket, self.t)).fetchone()
            self.assertEqual(result[0], count)

    def test_budget_checkpoint_without_transaction(self):
        self.db.conn.commit()
        with patch.object(self.db, "storage_usage", side_effect=[
                {"over_budget": True}, {"over_budget": False}]):
            self.assertFalse(self.db.history_paused(16, True))
            self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM metrics_1m").fetchone()[0], 60)

    def test_budget_backoff_and_recovery(self):
        with patch.object(self.db, "storage_usage", side_effect=[
                {"over_budget": True}, {"over_budget": True}, {"over_budget": False}]) as usage:
            self.assertTrue(self.db.history_paused(16, True))
            self.assertTrue(self.db.history_paused(16, True))
            self.assertEqual(usage.call_count, 2)
            self.assertFalse(self.db.history_paused(64, True))
            self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM metrics_1m").fetchone()[0], 60)

    def test_busy_writer_does_not_hold_dashboard_or_drop_pending_data(self):
        self.db.conn.commit()
        row = dict(self.db.conn.execute("SELECT * FROM metrics_1m LIMIT 1").fetchone())
        row["ts"] = self.t + 4000
        self.db.enqueue_metric(row)
        other = sqlite3.connect(self.db.db_path)
        self.addCleanup(other.close)
        other.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            self.db.flush_batch(False)
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertFalse(self.db.conn.in_transaction)
        self.assertEqual(len(self.db.pending_1m), 1)
        other.rollback()
        self.assertEqual(self.db.flush_batch(False), 1)
        self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM metrics_1m").fetchone()[0], 61)

    def test_failed_maintenance_rolls_back_metadata(self):
        self.db.conn.commit()
        self.db.conn.execute("CREATE TRIGGER reject_rollup BEFORE INSERT ON metrics_rollup "
                             "BEGIN SELECT RAISE(ABORT, 'test failure'); END")
        with patch("storage.time.time", return_value=self.t+3600), patch("storage.time.monotonic", return_value=1000):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.flush_batch()
            self.assertFalse(self.db.conn.in_transaction)
            self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM metric_meta").fetchone()[0], 0)
            self.db.conn.execute("DROP TRIGGER reject_rollup")
            self.db.flush_batch()
            self.assertEqual(len(self.db.query_series("7d")), 1)
