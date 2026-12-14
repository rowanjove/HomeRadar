"""Hot event log capped at 1,000 events and 30 days.

Lines that fall outside that window are appended to a sibling archive and are
not loaded again. Reads only touch the hot window.
"""

import json
import os
import tempfile
import threading
import time
from collections import deque
from pathlib import Path

from collectors import epoch, timestamp

TYPES = {"device", "network", "system", "service", "automation"}
MAX_EVENTS = 1000
MAX_AGE = 30 * 86400
DEDUP_WINDOW_SEC = 1800


def atomic_json(path, payload, *, mode=0o600, compact=False):
    path = Path(path)
    fd, pending = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            json.dump(payload, stream, ensure_ascii=False, separators=(",", ":") if compact else None)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)
        try:
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        except OSError:
            print("[!] HomeRadar 无法确认设备库目录同步", flush=True)
    finally:
        if os.path.exists(pending):
            os.unlink(pending)


class Events:
    def __init__(self, path):
        self.path = Path(path)
        self.archive_path = self.path.with_name(self.path.stem + "-archive" + self.path.suffix)
        self.lock = threading.Lock()
        self.items = deque(maxlen=MAX_EVENTS)
        self.dirty = False
        self.saved = 0
        self.sequence = 0
        self._load()

    def _load(self):
        now = time.time()
        try:
            stream = self.path.open(encoding="utf-8")
        except OSError:
            return
        with stream:
            for raw in stream:
                self.saved += 1
                try:
                    item = json.loads(raw)
                    seq = item["seq"]
                    if not isinstance(seq, int):
                        continue
                    self.sequence = max(self.sequence, seq)
                    if self._eligible(item, now):
                        self.items.append(item)
                except (ValueError, TypeError, KeyError):
                    continue
        if self.saved == len(self.items):
            return
        keep = {item["seq"] for item in self.items}
        if self._archive_absent(keep) is None:
            return
        try:
            self._rewrite(self.items)
        except OSError:
            print("[!] HomeRadar 无法收紧活动热日志", flush=True)
            return
        self.saved = len(self.items)

    @staticmethod
    def _eligible(item, now):
        return isinstance(item, dict) and isinstance(item.get("seq"), int) and epoch(item.get("at")) > now - MAX_AGE

    @staticmethod
    def _order(item):
        return round(epoch(item["at"]) * 1000), item["seq"]

    def record(self, event_type, title, detail=None, **fields):
        self.record_many([{"type": event_type, "title": title, "detail": detail, **fields}])

    def record_many(self, rows):
        if not rows:
            try:
                self.flush()
            except OSError:
                print("[!] HomeRadar 无法重试活动日志", flush=True)
            return
        now = time.time()
        with self.lock:
            keys = {item["source_key"]: item for item in self.items if item.get("source_key")}
            dedups = {}
            for item in self.items:
                dk = item.get("dedup_key")
                if dk:
                    dedups[dk] = item
            added = []
            enriched = False
            for row in rows:
                source = row.get("source_key")
                dedup_key = row.get("dedup_key")
                at = row.get("at") or timestamp(now)
                if source and source in keys:
                    existing = keys[source]
                    if row.get("automation") and not existing.get("automation"):
                        existing["automation"] = row["automation"]
                        enriched = True
                    continue
                if dedup_key and dedup_key in dedups:
                    existing = dedups[dedup_key]
                    if abs(epoch(at) - epoch(existing.get("at"))) <= DEDUP_WINDOW_SEC:
                        existing["first_at"] = existing.get("first_at") or existing.get("at")
                        existing["at"] = at
                        existing["count"] = int(existing.get("count", 1)) + 1
                        existing["duration_sec"] = max(0, int(epoch(at) - epoch(existing["first_at"])))
                        if row.get("detail"):
                            existing["detail"] = row["detail"]
                        if row.get("severity"):
                            existing["severity"] = row["severity"]
                        enriched = True
                        continue
                if epoch(at) <= now - MAX_AGE:
                    continue
                self.sequence += 1
                item = {**row, "at": at, "seq": self.sequence}
                if dedup_key:
                    item.setdefault("first_at", at)
                    item.setdefault("count", 1)
                self.items.append(item)
                added.append(item)
                if source:
                    keys[source] = item
                if dedup_key:
                    dedups[dedup_key] = item
            if not added and not enriched and not self.dirty:
                return
            try:
                if self.dirty or enriched or self._has_stale(now) or self.saved + len(added) > MAX_EVENTS + 100:
                    self._compact(now)
                else:
                    with self.path.open("a", encoding="utf-8") as stream:
                        for item in added:
                            stream.write(self._line(item))
                    self.saved += len(added)
                self.dirty = False
            except OSError:
                self.dirty = True
                print("[!] HomeRadar 无法保存活动日志", flush=True)

    def flush(self):
        with self.lock:
            if self.dirty:
                self._compact(time.time())
                self.dirty = False

    def _has_stale(self, now):
        return any(not self._eligible(item, now) for item in self.items)

    @staticmethod
    def _line(item):
        return json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n"

    def _append_archive(self, lines):
        if not lines:
            return
        try:
            mode = self.path.stat().st_mode & 0o777
        except OSError:
            mode = 0o600
        fd = os.open(self.archive_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as stream:
                stream.writelines(lines)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            print("[!] HomeRadar 无法写入活动冷归档", flush=True)
            raise

    def _archive_absent(self, keep_seqs):
        """Append hot-file lines the hot window no longer keeps. Return how many, or None on failure."""
        batch = []
        moved = 0
        try:
            stream = self.path.open(encoding="utf-8")
        except OSError:
            return 0
        try:
            with stream:
                for raw in stream:
                    line = raw if raw.endswith("\n") else raw + "\n"
                    try:
                        item = json.loads(line)
                        seq = item["seq"]
                        if not isinstance(seq, int) or seq in keep_seqs:
                            continue
                    except (ValueError, TypeError, KeyError):
                        continue
                    batch.append(line)
                    if len(batch) >= 400:
                        self._append_archive(batch)
                        moved += len(batch)
                        batch.clear()
            if batch:
                self._append_archive(batch)
                moved += len(batch)
        except OSError:
            return None
        return moved

    def _rewrite(self, items):
        fd, pending = tempfile.mkstemp(prefix=".events-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                for item in items:
                    stream.write(self._line(item))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, self.path)
        finally:
            if os.path.exists(pending):
                os.unlink(pending)

    def _compact(self, now):
        kept = [item for item in self.items if self._eligible(item, now)]
        if self._archive_absent({item["seq"] for item in kept}) is None:
            raise OSError("archive failed")
        self.items = deque(kept, maxlen=MAX_EVENTS)
        self._rewrite(self.items)
        self.saved = len(self.items)

    def page(self, limit=50, event_type="all", before=None, device=None, include=None, severity=None, node=None):
        now = time.time()
        cursor = tuple(map(int, before.split("-"))) if before else None
        with self.lock:
            selected = [item for item in self.items if self._eligible(item, now)
                        and (event_type == "all" or item["type"] == event_type)
                        and (not device or item.get("device") == device)
                        and (not severity or severity == "all" or item.get("severity", "info") == severity)
                        and (not node or node == "all" or item.get("node") == node)
                        and (include is None or include(item))
                        and (not cursor or self._order(item) < cursor)]
        selected.sort(key=self._order, reverse=True)
        page = selected[:limit]
        next_page = "-".join(map(str, self._order(page[-1]))) if len(selected) > limit else None
        fields = ("type", "title", "detail", "at", "device", "severity", "node", "count", "first_at", "duration_sec")
        return {"events": [{"id": item["seq"], **{key: item[key] for key in fields if key in item}}
                           for item in page], "next": next_page}

    def automation_history(self):
        now = time.time()
        with self.lock:
            return [dict(item["automation"]) for item in self.items
                    if item.get("automation") and self._eligible(item, now)]
