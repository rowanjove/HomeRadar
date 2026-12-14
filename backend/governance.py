"""Resource governor, unified scheduler, HMAC/CSRF auth, audit log, and rule-based diagnostics."""

import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

from collectors import key_values, numeric, text, timestamp
from events import atomic_json

MiB = 1024 ** 2

DEFAULT_GOV_CONFIG = {
    "throttle_mem_mb": 100,
    "conservative_mem_mb": 60,
    "disk_warn_mb": 256,
    "disk_critical_mb": 128,
    "storage_budget_mb": 64,
    "require_loopback_for_secrets": True,
}


def validate_gov_config(raw, base=None):
    cfg = dict(base or DEFAULT_GOV_CONFIG)
    if not isinstance(raw, dict):
        raise ValueError("资源策略配置格式无效")
    bounds = {
        "throttle_mem_mb": (64, 220),
        "conservative_mem_mb": (32, 140),
        "disk_warn_mb": (128, 1024),
        "disk_critical_mb": (64, 512),
        "storage_budget_mb": (16, 256),
    }
    for k, (lo, hi) in bounds.items():
        if k in raw and raw[k] is not None:
            try:
                v = int(raw[k])
            except (TypeError, ValueError):
                raise ValueError(f"参数 {k} 须为整数")
            if not lo <= v <= hi:
                raise ValueError(f"参数 {k} 需在 {lo} 至 {hi} 之间")
            cfg[k] = v
    if cfg["conservative_mem_mb"] >= cfg["throttle_mem_mb"] - 10:
        raise ValueError("保守模式内存阈值须至少低于节制阈值 10 MiB")
    if cfg["disk_critical_mb"] >= cfg["disk_warn_mb"]:
        raise ValueError("严重磁盘阈值必须小于预警阈值")
    if "require_loopback_for_secrets" in raw:
        cfg["require_loopback_for_secrets"] = bool(raw["require_loopback_for_secrets"])
    return cfg


def read_psi(kind):
    raw = text(f"/proc/pressure/{kind}", 1024)
    if not raw:
        return None
    out = {}
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        scope = parts[0]
        if scope not in ("some", "full"):
            continue
        metrics = {}
        for item in parts[1:]:
            if "=" in item:
                k, v = item.split("=", 1)
                try:
                    metrics[k] = float(v)
                except ValueError:
                    pass
        out[scope] = metrics
    return out


def read_self_rss_bytes():
    raw = text("/proc/self/statm", 128)
    if not raw:
        return None
    parts = raw.split()
    if len(parts) < 2:
        return None
    try:
        pages = int(parts[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        return None


class ResourceGovernor:
    """Three-tier adaptive load shedding with hysteresis."""

    def __init__(self, config_path=None):
        self.config_path = Path(config_path) if config_path else None
        self.lock = threading.RLock()
        self.config = dict(DEFAULT_GOV_CONFIG)
        self._load_config()
        self.level = "normal"  # normal | throttled | conservative
        self.reasons = []
        self.changed_at = timestamp()
        self.changed_mono = time.monotonic()
        self.low_100_since = None
        self.low_60_since = None
        self.psi_high_since = None
        self.swap_high_since = None
        self.healthy_since = None
        self.prev_vmstat = None
        self.skipped_counts = {}
        self.last_sample = {}

    def _load_config(self):
        if not self.config_path or not self.config_path.exists():
            return
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            self.config = validate_gov_config(data, DEFAULT_GOV_CONFIG)
        except (OSError, ValueError):
            pass

    def get_config(self):
        with self.lock:
            return dict(self.config)

    def update_config(self, raw):
        with self.lock:
            updated = validate_gov_config(raw, self.config)
            if self.config_path:
                atomic_json(self.config_path, updated, mode=0o600, compact=True)
            self.config = updated
            return dict(self.config)

    def mark_skipped(self, task_name):
        with self.lock:
            self.skipped_counts[task_name] = self.skipped_counts.get(task_name, 0) + 1

    def sample(self, busy_window=False, high_net_bps=0.0):
        now = time.monotonic()
        info = {}
        for k, v in key_values(text("/proc/meminfo", 8192) or "", ":").items():
            if v.endswith(" kB") and (amt := numeric(v.split()[0])) is not None:
                info[k] = amt * 1024
        mem_total = info.get("MemTotal") or 0
        mem_avail = info.get("MemAvailable")
        mem_avail_mb = round(mem_avail / MiB, 1) if mem_avail is not None else None

        # Swap activity rate
        swap_rate = 0.0
        vm = text("/proc/vmstat", 16384) or ""
        sw_in = sw_out = None
        for line in vm.splitlines():
            if line.startswith("pswpin "):
                sw_in = numeric(line.split()[1])
            elif line.startswith("pswpout "):
                sw_out = numeric(line.split()[1])
        if sw_in is not None and sw_out is not None:
            total_sw = sw_in + sw_out
            if self.prev_vmstat is not None:
                pt, pv = self.prev_vmstat
                dt = now - pt
                if dt > 0.5 and total_sw >= pv:
                    swap_rate = round((total_sw - pv) / dt, 1)
            self.prev_vmstat = (now, total_sw)

        psi_mem = read_psi("memory")
        psi_cpu = read_psi("cpu")
        psi_io = read_psi("io")
        mem_some60 = (psi_mem or {}).get("some", {}).get("avg60", 0.0)
        io_some60 = (psi_io or {}).get("some", {}).get("avg60", 0.0)

        disk_total = disk_avail = 0
        try:
            st = os.statvfs("/")
            disk_total = st.f_blocks * st.f_frsize
            disk_avail = st.f_bavail * st.f_frsize
        except OSError:
            pass
        disk_avail_mb = round(disk_avail / MiB, 1) if disk_total else None
        disk_pct_free = round(100.0 * disk_avail / disk_total, 1) if disk_total else None
        self_rss = read_self_rss_bytes()
        self_rss_mb = round(self_rss / MiB, 1) if self_rss else None

        with self.lock:
            cfg = dict(self.config)
            disk_warn = bool(disk_total and (disk_avail < cfg["disk_warn_mb"] * MiB or disk_avail < disk_total * 0.10))
            disk_critical = bool(disk_total and disk_avail < cfg["disk_critical_mb"] * MiB)

            if mem_avail_mb is not None and mem_avail_mb < cfg["conservative_mem_mb"]:
                if self.low_60_since is None:
                    self.low_60_since = now
            else:
                self.low_60_since = None

            if mem_avail_mb is not None and mem_avail_mb < cfg["throttle_mem_mb"]:
                if self.low_100_since is None:
                    self.low_100_since = now
            else:
                self.low_100_since = None

            if mem_some60 >= 15.0 or io_some60 >= 25.0:
                if self.psi_high_since is None:
                    self.psi_high_since = now
            else:
                self.psi_high_since = None

            if swap_rate >= 256 and (mem_avail_mb is not None and mem_avail_mb < cfg["throttle_mem_mb"]):
                if self.swap_high_since is None:
                    self.swap_high_since = now
            else:
                self.swap_high_since = None

            reasons = []
            want = "normal"
            if self.low_60_since is not None and now - self.low_60_since >= 120:
                want = "conservative"
                reasons.append(f"可用内存连续 ≥2 分钟低于 {cfg['conservative_mem_mb']} MiB")
            if self.swap_high_since is not None and now - self.swap_high_since >= 60:
                want = "conservative"
                reasons.append("检测到持续交换抖动")
            if disk_warn:
                want = "conservative"
                reasons.append("根分区剩余空间不足，暂停非关键历史增长")

            if want != "conservative":
                if self.low_100_since is not None and now - self.low_100_since >= 120:
                    want = "throttled"
                    reasons.append(f"可用内存连续 ≥2 分钟低于 {cfg['throttle_mem_mb']} MiB")
                if self.psi_high_since is not None and now - self.psi_high_since >= 60:
                    want = "throttled"
                    reasons.append("系统内存/IO PSI 压力持续升高")
                if busy_window:
                    want = "throttled"
                    reasons.append("同机业务任务正在执行，主动避让资源")
                if high_net_bps > 2 * MiB:
                    want = "throttled"
                    reasons.append("代理或无线转发流量较高，放缓后台采集")

            rank = {"normal": 0, "throttled": 1, "conservative": 2}
            if rank[want] > rank[self.level]:
                self.level = want
                self.reasons = reasons
                self.changed_at = timestamp()
                self.changed_mono = now
                self.healthy_since = None
            elif rank[want] < rank[self.level]:
                # Require 180s continuous stability before stepping down
                if self.healthy_since is None:
                    self.healthy_since = now
                elif now - self.healthy_since >= 180:
                    self.level = want
                    self.reasons = reasons
                    self.changed_at = timestamp()
                    self.changed_mono = now
                    self.healthy_since = None
            else:
                self.reasons = reasons
                self.healthy_since = None

            intervals = {
                "normal": {"system_sec": 15, "quality_sec": 60, "mesh_sec": 60, "services_sec": 60, "arp_sec": 180, "persist_sec": 60},
                "throttled": {"system_sec": 15, "quality_sec": 120, "mesh_sec": 120, "services_sec": 120, "arp_sec": None, "persist_sec": 120},
                "conservative": {"system_sec": 20, "quality_sec": 300, "mesh_sec": 300, "services_sec": 180, "arp_sec": None, "persist_sec": None},
            }[self.level]

            self.last_sample = {
                "level": self.level,
                "reasons": list(self.reasons),
                "changed_at": self.changed_at,
                "disk_warn": disk_warn,
                "disk_critical": disk_critical,
                "disk_avail_mb": disk_avail_mb,
                "disk_pct_free": disk_pct_free,
                "mem_available_mb": mem_avail_mb,
                "swap_rate_pages_s": swap_rate,
                "self_rss_mb": self_rss_mb,
                "busy_window": bool(busy_window),
                "psi": {"memory": psi_mem, "cpu": psi_cpu, "io": psi_io},
                "intervals": intervals,
                "skipped_counts": dict(self.skipped_counts),
                "config": cfg,
                "observed_at": timestamp(),
            }
            return dict(self.last_sample)

    def snapshot(self):
        with self.lock:
            if self.last_sample:
                return {**self.last_sample, "config": dict(self.config)}
        return self.sample()


class AuthManager:
    """Challenge-response HMAC + session + CSRF token management."""

    def __init__(self, key=None):
        self.key = key
        self.lock = threading.Lock()
        self.challenges = {}  # nonce -> expires_mono
        self.sessions = {}    # session_token -> {"exp": mono, "csrf": hex, "created_at": iso}
        self.last_attempt = -10.0
        self.fail_count = 0
        self.lockout_until = 0.0

    def enabled(self):
        return self.key is not None

    def issue_challenge(self):
        now = time.monotonic()
        with self.lock:
            self.challenges = {k: exp for k, exp in self.challenges.items() if exp > now}
            if len(self.challenges) >= 64:
                del self.challenges[next(iter(self.challenges))]
            nonce = os.urandom(16).hex()
            self.challenges[nonce] = now + 120
            return nonce

    def login(self, payload):
        if self.key is None:
            return 200, None, None
        now = time.monotonic()
        with self.lock:
            if now < self.lockout_until:
                return 429, None, None
            if now - self.last_attempt < 1.0:
                return 429, None, None
            self.last_attempt = now

            ok = False
            if isinstance(payload, dict):
                nonce = payload.get("nonce")
                sig = payload.get("hmac")
                raw_key = payload.get("key")
                if isinstance(nonce, str) and isinstance(sig, str) and nonce in self.challenges:
                    exp = self.challenges.pop(nonce)
                    if exp > now:
                        expected = hmac.new(self.key.encode("ascii"), nonce.encode("ascii"), hashlib.sha256).hexdigest()
                        ok = sig.isascii() and hmac.compare_digest(sig.lower(), expected)
                elif isinstance(raw_key, str) and raw_key.isascii():
                    ok = hmac.compare_digest(raw_key.encode("utf-8"), self.key.encode("ascii"))

            if not ok:
                self.fail_count += 1
                if self.fail_count >= 5:
                    self.lockout_until = now + min(300, 15 * (2 ** min(4, self.fail_count - 5)))
                return 401, None, None

            self.fail_count = 0
            self.lockout_until = 0.0
            self.sessions = {k: v for k, v in self.sessions.items() if v["exp"] > now}
            if len(self.sessions) >= 16:
                del self.sessions[next(iter(self.sessions))]
            token = os.urandom(32).hex()
            csrf = os.urandom(24).hex()
            self.sessions[token] = {"exp": now + 8 * 3600, "csrf": csrf, "created_at": timestamp()}
            return 200, token, csrf

    def logout(self, headers):
        tok = self._cookie_token(headers)
        if tok:
            with self.lock:
                self.sessions.pop(tok, None)

    @staticmethod
    def _cookie_token(headers):
        for part in headers.get("Cookie", "").split(";"):
            name, _, val = part.strip().partition("=")
            if name == "homenode_session":
                return val
        return None

    def session_info(self, headers):
        if self.key is None:
            return {"authenticated": True, "csrf_token": None}
        bearer = headers.get("Authorization", "")
        if bearer.startswith("Bearer ") and hmac.compare_digest(bearer[7:].encode("utf-8"), self.key.encode("ascii")):
            return {"authenticated": True, "csrf_token": None, "via": "bearer"}
        tok = self._cookie_token(headers)
        if not tok:
            return {"authenticated": False, "csrf_token": None}
        now = time.monotonic()
        with self.lock:
            sess = self.sessions.get(tok)
            if sess and sess["exp"] > now:
                return {"authenticated": True, "csrf_token": sess["csrf"], "via": "cookie"}
        return {"authenticated": False, "csrf_token": None}

    def authorize(self, headers, require_csrf=False):
        info = self.session_info(headers)
        if not info["authenticated"]:
            return False
        if require_csrf and info.get("via") == "cookie":
            csrf_hdr = headers.get("X-CSRF-Token", "")
            if not csrf_hdr or not hmac.compare_digest(csrf_hdr.encode("utf-8"), (info["csrf_token"] or "").encode("utf-8")):
                return False
        return True


class AuditLog:
    """Desensitized, bounded JSONL audit trail (max 500 entries)."""

    def __init__(self, path: Path, max_entries=500):
        self.path = Path(path)
        self.max_entries = max_entries
        self.lock = threading.Lock()
        self.items = deque(maxlen=max_entries)
        self._load()

    def _load(self):
        try:
            with self.path.open("r", encoding="utf-8") as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            self.items.append(obj)
                    except ValueError:
                        continue
        except OSError:
            pass

    def record(self, action, target, status, channel="lan", summary="", error=None):
        entry = {
            "at": timestamp(),
            "action": str(action)[:64],
            "target": str(target)[:80],
            "status": str(status)[:24],
            "channel": str(channel)[:24],
            "summary": str(summary)[:160],
            "error": str(error)[:160] if error else None,
        }
        with self.lock:
            self.items.append(entry)
            lines = [json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n" for x in self.items]
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
            except OSError:
                pass
        return entry

    def recent(self, limit=50):
        with self.lock:
            return list(reversed(list(self.items)))[:limit]


class OperationCoordinator:
    """Single-flight coordinator for heavy management actions."""

    def __init__(self):
        self.lock = threading.Lock()
        self.active = None
        self.history = deque(maxlen=30)

    def run(self, name, fn):
        if not self.lock.acquire(blocking=False):
            raise RuntimeError(f"正在执行管理操作 ({self.active})，请稍后重试")
        op_id = f"op-{int(time.time() * 1000)}"
        self.active = name
        started = timestamp()
        try:
            result = fn()
            self.history.appendleft({"id": op_id, "name": name, "status": "ok", "started_at": started, "finished_at": timestamp()})
            return result
        except Exception as exc:
            self.history.appendleft({"id": op_id, "name": name, "status": "error", "error": str(exc)[:120], "started_at": started, "finished_at": timestamp()})
            raise
        finally:
            self.active = None
            self.lock.release()

    def status(self):
        return {"active": self.active, "recent": list(self.history)}


class UnifiedScheduler:
    """Single monotonic staggered loop for periodic collectors, avoiding catch-up storms."""

    def __init__(self, governor, tasks):
        """tasks: list of dicts {'name': str, 'interval_key': str, 'offset': float, 'fn': callable}"""
        self.governor = governor
        self.tasks = tasks
        self.stopping = threading.Event()
        self.thread = None
        self.next_due = {}
        self.last_started = {}
        self.last_finished = {}
        self.last_run = {}
        self.last_success = {}
        self.last_error = {}
        self.running_task = None

    def start(self):
        base = time.monotonic()
        for t in self.tasks:
            self.next_due[t["name"]] = base + t.get("offset", 0)
        self.thread = threading.Thread(target=self._loop, name="homeradar-scheduler", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(2)

    def _loop(self):
        while not self.stopping.is_set():
            now = time.monotonic()
            next_wake = now + 5.0
            for t in self.tasks:
                if self.stopping.is_set():
                    break
                now = time.monotonic()
                gov = self.governor.snapshot()
                name = t["name"]
                due = self.next_due.get(name, now)
                interval = gov.get("intervals", {}).get(t["interval_key"], t.get("default_interval", 60))
                if interval is not None and t.get("resolve_interval"):
                    try:
                        interval = t["resolve_interval"](gov, interval)
                    except Exception as exc:
                        self.last_error[name] = f"{type(exc).__name__}: {str(exc)[:100]}"
                        self.next_due[name] = now + 5.0
                        continue
                if interval is not None and name in self.last_started:
                    start = self.last_started[name]
                    finish = self.last_finished.get(name, start)
                    # After an overrun, leave a full interval of breathing room.
                    due = (finish if finish - start >= interval else start) + interval
                    self.next_due[name] = due
                if interval is None:
                    # Task paused under current pressure level
                    if now >= due:
                        self.governor.mark_skipped(name)
                        self.next_due[name] = now + 30.0
                    next_wake = min(next_wake, self.next_due[name])
                    continue
                if now >= due:
                    # Schedule next from current time (skip missed slots; never catch-up burst)
                    self.last_started[name] = now
                    self.next_due[name] = now + interval
                    self.running_task = name
                    self.last_run[name] = timestamp()
                    try:
                        t["fn"](gov)
                        self.last_success[name] = timestamp()
                        self.last_error[name] = None
                    except Exception as exc:
                        self.last_error[name] = f"{type(exc).__name__}: {str(exc)[:100]}"
                    finally:
                        finish = time.monotonic()
                        self.last_finished[name] = finish
                        if finish - now >= interval:
                            self.next_due[name] = finish + interval
                        self.running_task = None
                next_wake = min(next_wake, self.next_due.get(name, now + 5.0))
            wait_sec = max(0.5, min(5.0, next_wake - time.monotonic()))
            self.stopping.wait(wait_sec)

    def status(self):
        return {
            "running": self.running_task,
            "tasks": {
                t["name"]: {
                    "last_run_at": self.last_run.get(t["name"]),
                    "last_success_at": self.last_success.get(t["name"]),
                    "last_error": self.last_error.get(t["name"]),
                }
                for t in self.tasks
            },
        }


def run_diagnostics(gov, quality, mesh, services, events):
    """Rule-based local diagnostics correlating quality, Mesh, resource pressure, and events."""
    findings = []
    gov_lvl = (gov or {}).get("level", "normal")
    mem_mb = (gov or {}).get("mem_available_mb")
    gw = (quality or {}).get("gateway") or {}
    mesh_node = (quality or {}).get("mesh_node") or {}
    sticky = (mesh or {}).get("sticky_clients") or []
    svc_map = {s.get("id"): s for s in (services or []) if isinstance(s, dict)}

    # 1. Resource competition check
    degraded_svcs = [k for k in ("singbox", "picoclaw") if svc_map.get(k, {}).get("status") in ("error", "stopped")]
    if gov_lvl in ("throttled", "conservative") and degraded_svcs:
        findings.append({
            "severity": "warn",
            "title": "资源压力与服务异常并发",
            "summary": f"当前处于 {gov_lvl} 降级态（可用内存 {mem_mb} MiB），同时 {', '.join(degraded_svcs)} 状态异常，可能存在同机内存/CPU 竞争。",
            "evidence": [f"MemAvailable={mem_mb} MiB", f"降级状态={gov_lvl}", f"异常服务={','.join(degraded_svcs)}"],
            "confidence": "correlated",
        })
    elif gov_lvl != "normal":
        findings.append({
            "severity": "info",
            "title": "本机资源自适应降级中",
            "summary": "；".join((gov or {}).get("reasons") or ["系统资源紧张"]) + "，HomeRadar 已自动拉长轮询间隔保障核心服务。",
            "evidence": [f"MemAvailable={mem_mb} MiB", f"降级状态={gov_lvl}"],
            "confidence": "observed",
        })

    # 2. Gateway / Backhaul quality check
    def window_loss(item):
        return item.get("window_loss_pct", item.get("loss_pct"))

    for link, label in ((gw, "主路由"), (mesh_node, "Mesh 子节点")):
        loss = window_loss(link)
        if loss is None or loss < 5.0:
            continue
        evidence = []
        for key, metric in (("samples", "样本数"), ("window_avg_ms", "平均 RTT (ms)"), ("p95_ms", "P95 (ms)")):
            if link.get(key) is not None:
                evidence.append(f"{metric}={link[key]}")
        findings.append({
            "severity": "warn",
            "title": f"监测节点至{label}链路存在丢包",
            "summary": f"最近窗口至{label} {link.get('target') or ''} 丢包率 {loss}%。",
            "evidence": evidence,
            "confidence": "observed",
        })
    if gw.get("loss_pct") is None:
        findings.append({"severity": "info", "title": "网关连通性待确认",
                         "summary": "暂无本次网关探测结果，请检查网关地址和本机探测工具。",
                         "evidence": [], "confidence": "observed"})
    gateway_state = "缺少样本" if window_loss(gw) is None else ("稳定" if window_loss(gw) < 2 else "有波动")

    # 3. Mesh sticky clients correlation
    for c in sticky[:3]:
        roams = c.get("roam_history") or []
        improved = any(r.get("kind") == "node_roam" and isinstance(r.get("from_signal"), int) and isinstance(r.get("to_signal"), int)
                       and r["to_signal"] - r["from_signal"] >= 15 for r in roams[:3])
        findings.append({
            "severity": "info",
            "title": f"5GHz 持续弱信号: {c.get('name')}",
            "summary": f"终端在 {c.get('node_label')} 信号分值 {c.get('signal_score')} 已持续较长时间，网关链路{gateway_state}，{'历史曾通过漫游显著改善，疑似粘滞倾向' if improved else '可能为覆盖弱区或终端漫游保守'}。",
            "evidence": [f"当前信号分值={c.get('signal_score')}", f"节点={c.get('node_label')}", f"样本类型=路由器官方分值"],
            "confidence": "correlated" if improved else "suspected",
        })

    if not findings:
        findings.append({
            "severity": "ok",
            "title": "未发现明显异常关联",
            "summary": "主机资源、局域网网关连通与后台服务运行平稳。",
            "evidence": [f"MemAvailable={mem_mb} MiB" if mem_mb is not None else "内存正常",
                         f"网关RTT={gw.get('avg_ms')}ms" if gw.get("avg_ms") is not None else "网关未采样"],
            "confidence": "observed",
        })

    return {
        "generated_at": timestamp(),
        "findings": findings,
        "limitations": "观测点位于 linux-node (wlan0)，不能代表其他房间终端实测速率，也不根据局域网正常推断公网或代理可用性。",
    }
