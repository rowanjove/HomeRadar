#!/usr/bin/env python3
"""Least-privilege root helper invoked on demand via sudo by HomeRadar.

All authorization, path validation, unit templates, and field boundaries are
enforced independently inside this script regardless of caller input.
"""

import hashlib
import json
import os
import pwd
import grp
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

if __name__ == "__main__":
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C"
    os.environ["TZ"] = "UTC"

# Root paths (tests running as non-root may patch these module constants)
ETC_DIR = Path("/etc/homeradar")
JOB_ENV_DIR = ETC_DIR / "job-env"
POLICY_PATH = ETC_DIR / "policy.json"
JOBS_BASE = Path("/var/lib/homeradar-jobs")
SCRIPTS_DIR = JOBS_BASE / "scripts"
WORK_DIR = JOBS_BASE / "work"
STATUS_DIR = JOBS_BASE / "status"
META_DIR = JOBS_BASE / "meta"
SKILL_STAGING_DIR = JOBS_BASE / "skill-staging"
SYSTEMD_DIR = Path("/etc/systemd/system")
BACKUP_ROOT = Path("/var/backups/homeradar")

SINGBOX_CONFIG = Path("/etc/sing-box/config.json")
SINGBOX_BIN = Path("/usr/local/bin/sing-box")
SINGBOX_UPDATE_SCRIPT = Path("/usr/local/bin/update-singbox.py")

PICOCLAW_DIR = Path("/root/.picoclaw")
PICOCLAW_CONFIG = PICOCLAW_DIR / "config.json"
PICOCLAW_SECURITY = PICOCLAW_DIR / ".security.yml"
PICOCLAW_ENV = PICOCLAW_DIR / ".env"
PICOCLAW_WORKSPACE = PICOCLAW_DIR / "workspace"
PICOCLAW_BIN = Path("/usr/local/bin/picoclaw")

CHECKIN_DIR = Path("/opt/dailycheckin")
CHECKIN_CONFIG = CHECKIN_DIR / "config.json"
CHECKIN_LOG = CHECKIN_DIR / "last_run.log"
CHECKIN_PUSH = CHECKIN_DIR / "homenode-pushplus.json"
INTEGRATIONS_DIR = Path("/var/lib/homeradar/integrations")

JOB_RUNNER_BIN = Path("/usr/local/libexec/homeradar-job-runner")
LED_CTRL_BIN = Path("/usr/local/bin/led-ctrl")
ARP_SCAN_BIN = Path("/usr/sbin/arp-scan")

TASK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SCRIPT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\.(py|sh)$")
WORKSPACE_MEM_RE = re.compile(r"^memory/[a-zA-Z0-9._-]{1,64}\.(md|txt)$")
SKILL_DRAFT_RE = re.compile(r"^skill-staging/[a-zA-Z0-9._-]{1,64}\.md$")
IFACE_RE = re.compile(r"^[a-z0-9]{2,15}$")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,48}$")
MUTEX_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

MAX_STDIN_BYTES = 384 * 1024
MAX_SCRIPT_BYTES = 256 * 1024
MAX_WORKSPACE_BYTES = 64 * 1024
MAX_BACKUP_COUNT = 5
MAX_BACKUP_TOTAL_BYTES = 8 * 1024 * 1024

ALLOWED_PROXY_PROTOCOLS = {"vless", "hysteria2", "shadowsocks", "trojan", "vmess"}
ALLOWED_CHECKIN_PLATFORMS = {"aliyun", "tieba", "enshan", "pojie52", "v2ex", "glados"}
CHECKIN_SECRET_FIELDS = {
    "aliyun": "refresh_token",
    "tieba": "bduss",
    "enshan": "cookie",
    "pojie52": "cookie",
    "v2ex": "cookie",
    "glados": "cookie",
}

ALLOWED_SERVICES = {
    "sing-box.service": {"actions": {"start", "stop", "restart", "enable", "disable"}, "critical": False},
    "picoclaw.service": {"actions": {"start", "stop", "restart", "enable", "disable"}, "critical": False},
    "dailycheckin.timer": {"actions": {"start", "stop", "restart", "enable", "disable"}, "critical": False},
    "dailycheckin.service": {"actions": {"start", "stop"}, "critical": False},
    "sing-box-update.timer": {"actions": {"start", "stop", "restart", "enable", "disable"}, "critical": False},
    "sing-box-update.service": {"actions": {"start", "stop"}, "critical": False},
    "led-ctrl.timer": {"actions": {"start", "stop", "restart", "enable", "disable"}, "critical": False},
    "led-ctrl.service": {"actions": {"start"}, "critical": False},
    "homeradar.service": {"actions": {"restart"}, "critical": True},
}

LOG_ALLOWED_UNITS = set(ALLOWED_SERVICES.keys()) | {"ssh.service", "NetworkManager.service", "dnsmasq.service"}


class HelperError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def run_cmd(args, timeout=8, env=None):
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env or dict(os.environ),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise HelperError(504, "系统命令执行超时")
    except OSError as exc:
        raise HelperError(500, f"系统命令无法执行: {exc.strerror or type(exc).__name__}")


def ensure_safe_path(target: Path, base: Path, must_exist=False):
    """Reject '..' traversal and any symlinks along path or target."""
    if ".." in target.parts:
        raise HelperError(400, "路径不允许包含上级目录跳转")
    cur = Path("/")
    for part in target.parts:
        if part in ("/", ""):
            continue
        cur = cur / part
        if cur.exists() or cur.is_symlink():
            st = cur.lstat()
            if stat.S_ISLNK(st.st_mode):
                raise HelperError(403, "拒绝访问符号链接路径")
    base_res = base.resolve()
    target_parent = target.parent.resolve() if target.parent.exists() else target.parent
    try:
        target_parent.relative_to(base_res)
    except ValueError:
        raise HelperError(403, "目标路径超出允许目录边界")
    if must_exist and not target.exists():
        raise HelperError(404, "目标文件不存在")
    return target


def read_text_safe(path: Path, limit=262144):
    if path.is_symlink():
        raise HelperError(403, "拒绝读取符号链接")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HelperError(500, f"读取文件失败: {exc.strerror or 'IO 错误'}")


def config_snapshot(path, limit):
    """Hash exactly the bytes parsed, including CRLF, without a second file open."""
    ensure_safe_path(path, path.parent)
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except FileNotFoundError:
        return None, None
    if len(data) > limit:
        raise HelperError(413, "配置文件超出支持大小，已停止操作")
    try:
        return data.decode("utf-8"), hashlib.sha256(data).hexdigest()
    except UnicodeError:
        raise HelperError(422, "配置文件不是有效的 UTF-8 文本") from None


def file_sha256(path: Path):
    if not path.exists() or path.is_symlink():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def resolve_ids(user_name=None, group_name=None):
    uid = pwd.getpwnam(user_name).pw_uid if user_name else None
    gid = grp.getgrnam(group_name).gr_gid if group_name else None
    return uid, gid


def atomic_write_text(path: Path, content: str, mode=0o600, uid=None, gid=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            os.fchmod(f.fileno(), mode)
            if uid is not None or gid is not None:
                os.fchown(f.fileno(), uid if uid is not None else -1, gid if gid is not None else -1)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def atomic_write_json(path: Path, payload, mode=0o600, compact=False, uid=None, gid=None):
    text = json.dumps(payload, ensure_ascii=False, indent=None if compact else 2,
                      separators=(",", ":") if compact else None) + "\n"
    atomic_write_text(path, text, mode=mode, uid=uid, gid=gid)


def desensitize_text(raw: str):
    if not raw:
        return ""
    s = re.sub(r"https?://[^\s\"'<>]+", lambda m: m.group(0).split("/")[0] + "//" + m.group(0).split("/")[2] + "/<REDACTED>", raw)
    s = re.sub(r"(?i)((?:cookie|token|secret|password|api[_-]?key|bduss|refresh_token|authorization|uuid)\s*[:=]\s*)([^\s,;\"'\n]+)", r"\1<REDACTED>", s)
    return s


def make_backup(app: str, src: Path, label="auto"):
    if not src.exists() or src.is_symlink():
        return None
    app_dir = BACKUP_ROOT / app
    app_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(BACKUP_ROOT, 0o700)
        os.chmod(app_dir, 0o700)
    except OSError:
        pass
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "", label)[:20] or "auto"
    dst = app_dir / f"{stamp}-{safe_label}-{src.name}.bak"
    data = src.read_bytes()
    fd, tmp = tempfile.mkstemp(prefix=".bak-", dir=str(app_dir))
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    # Prune per-app count > MAX_BACKUP_COUNT
    items = sorted(app_dir.glob("*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in items[MAX_BACKUP_COUNT:]:
        try:
            old.unlink()
        except OSError:
            pass

    # Prune total backup storage > MAX_BACKUP_TOTAL_BYTES
    all_baks = sorted(BACKUP_ROOT.glob("*/*.bak"), key=lambda p: p.stat().st_mtime)
    total = sum(p.stat().st_size for p in all_baks)
    while total > MAX_BACKUP_TOTAL_BYTES and len(all_baks) > 1:
        victim = all_baks.pop(0)
        sz = victim.stat().st_size
        try:
            victim.unlink()
            total -= sz
        except OSError:
            break

    return {"id": f"{app}/{dst.name}", "app": app, "file": dst.name, "size_bytes": len(data), "created_at": now_iso()}


def load_policy():
    default = {"custom_scripts_enabled": False}
    raw = read_text_safe(POLICY_PATH, 8192)
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {"custom_scripts_enabled": bool(parsed.get("custom_scripts_enabled", False))}
    except ValueError:
        pass
    return default


def parse_env_keys(path: Path):
    raw = read_text_safe(path, 32768) or ""
    keys = set()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if v.strip().strip("\"'"):
            keys.add(k.strip())
    return keys


def render_env_file(raw, updates):
    lines = raw.splitlines()
    seen = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                val = updates[k]
                seen.add(k)
                if val is not None and val != "":
                    new_lines.append(f"{k}={val}")
                continue
        new_lines.append(line)
    for k, val in updates.items():
        if k not in seen and val is not None and val != "":
            new_lines.append(f"{k}={val}")
    return "\n".join(new_lines) + ("\n" if new_lines else "")


def update_env_file(path: Path, updates: dict):
    raw, _ = config_snapshot(path, 32768)
    atomic_write_text(path, render_env_file(raw or "", updates), mode=0o600)


# -------------------- Wireless & ARP helpers --------------------

def wpa_query(iface: str, requests_list):
    import socket
    import time
    sock_path = f"/run/wpa_supplicant/{iface}"
    if not os.path.exists(sock_path):
        return None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.bind(f"\0homeradar-helper-{os.getpid()}-{time.monotonic_ns()}")
        sock.settimeout(0.8)
        sock.connect(sock_path)
        out = {}
        for req in requests_list:
            sock.send(req.encode("ascii"))
            deadline = time.monotonic() + 0.8
            while time.monotonic() < deadline:
                resp = sock.recv(65536).decode("utf-8", errors="replace")
                if not resp.startswith("<"):
                    out[req] = resp
                    break
        return out
    except OSError:
        return None
    finally:
        sock.close()


def handle_net_arp_scan(payload):
    iface = payload.get("interface", "wlan0")
    if not isinstance(iface, str) or not IFACE_RE.fullmatch(iface):
        raise HelperError(400, "网卡名称无效")
    res = run_cmd([str(ARP_SCAN_BIN), "-I", iface, "-l", "-r", "1", "-t", "300"], timeout=14)
    if res.returncode != 0:
        raise HelperError(502, "ARP 扫描返回非零状态")
    return {"stdout": res.stdout}


def handle_net_wifi_scan(payload):
    import socket
    import time
    iface = payload.get("interface", "wlan0")
    if not isinstance(iface, str) or not IFACE_RE.fullmatch(iface):
        raise HelperError(400, "网卡名称无效")
    sock_path = f"/run/wpa_supplicant/{iface}"
    if not os.path.exists(sock_path):
        raise HelperError(503, "未找到无线控制接口")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.bind(f"\0homeradar-wscan-{os.getpid()}-{time.monotonic_ns()}")
        sock.settimeout(1.0)
        sock.connect(sock_path)

        def q(msg):
            sock.send(msg.encode("ascii"))
            dl = time.monotonic() + 1.0
            while time.monotonic() < dl:
                r = sock.recv(65536).decode("utf-8", errors="replace")
                if not r.startswith("<"):
                    return r
            raise HelperError(504, "无线接口响应超时")

        if q("ATTACH").strip() != "OK":
            raise HelperError(502, "无法附加无线扫描事件")
        try:
            if q("SCAN").strip() != "OK":
                raise HelperError(502, "无线驱动拒绝扫描")
            dl = time.monotonic() + 14.0
            while time.monotonic() < dl:
                try:
                    ev = sock.recv(4096).decode("utf-8", errors="replace")
                except socket.timeout:
                    continue
                if "CTRL-EVENT-SCAN-RESULTS" in ev:
                    return {"scan_results": q("SCAN_RESULTS")}
                if "CTRL-EVENT-SCAN-FAILED" in ev:
                    raise HelperError(502, "无线驱动报告扫描失败")
            raise HelperError(504, "等待无线扫描结果超时")
        finally:
            try:
                q("DETACH")
            except Exception:
                pass
    except OSError:
        raise HelperError(502, "无线控制接口通信失败")
    finally:
        sock.close()


# -------------------- Protected polling --------------------

def desensitize_singbox_view():
    raw, source_sha = config_snapshot(SINGBOX_CONFIG, 524288)
    if not raw:
        return {"present": False}
    try:
        sb = json.loads(raw)
    except ValueError:
        return {"present": True, "error": "配置 JSON 解析失败"}
    sha = source_sha
    mtime = datetime.fromtimestamp(SINGBOX_CONFIG.stat().st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds")
    inbounds = [
        {"type": ib.get("type"), "tag": ib.get("tag"), "listen": ib.get("listen"), "listen_port": ib.get("listen_port")}
        for ib in (sb.get("inbounds") or []) if isinstance(ib, dict)
    ]
    groups = []
    nodes = []
    for ob in (sb.get("outbounds") or []):
        if not isinstance(ob, dict):
            continue
        otype = ob.get("type", "")
        tag = ob.get("tag", "")
        if otype in ("selector", "urltest"):
            groups.append({
                "tag": tag,
                "type": otype,
                "outbounds": list(ob.get("outbounds") or []),
                "default": ob.get("default"),
                "url": bool(ob.get("url")),
                "interval": ob.get("interval"),
            })
        elif otype in ALLOWED_PROXY_PROTOCOLS:
            tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
            nodes.append({
                "tag": tag,
                "type": otype,
                "server": ob.get("server"),
                "server_port": ob.get("server_port"),
                "tls_enabled": bool(tls.get("enabled")),
                "reality_enabled": bool(isinstance(tls.get("reality"), dict) and tls["reality"].get("enabled")),
                "sni": tls.get("server_name"),
                "flow": ob.get("flow"),
                "method": ob.get("method"),
                "has_secret": bool(ob.get("uuid") or ob.get("password")),
            })
    exp = sb.get("experimental") if isinstance(sb.get("experimental"), dict) else {}
    clash_api = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
    cache_file = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}

    sub_host = None
    sub_raw = read_text_safe(SINGBOX_UPDATE_SCRIPT, 32768) or ""
    m_sub = re.search(r'SUB_URL\s*=\s*["\']([^"\']+)["\']', sub_raw)
    if m_sub:
        try:
            sub_host = urlsplit(m_sub.group(1)).hostname
        except ValueError:
            sub_host = None

    return {
        "present": True,
        "sha256": sha,
        "mtime": mtime,
        "inbounds": inbounds,
        "clash_api": {
            "external_controller": clash_api.get("external_controller"),
            "has_secret": bool(clash_api.get("secret")),
        },
        "cache_file": {
            "enabled": bool(cache_file.get("enabled")),
            "store_selected": bool(cache_file.get("store_selected")),
        },
        "groups": groups,
        "nodes": nodes,
        "total_nodes": len(nodes),
        "subscription": {
            "script_present": SINGBOX_UPDATE_SCRIPT.exists(),
            "source_host": sub_host,
        },
    }


def desensitize_picoclaw_view():
    raw, source_sha = config_snapshot(PICOCLAW_CONFIG, 262144)
    if not raw:
        return {"present": False}
    try:
        pc = json.loads(raw)
    except ValueError:
        return {"present": True, "error": "配置 JSON 解析失败"}
    sha = source_sha
    defaults = (pc.get("agents") or {}).get("defaults") or {}
    env_keys = parse_env_keys(PICOCLAW_ENV)
    sec_raw = read_text_safe(PICOCLAW_SECURITY, 65536) or ""

    def has_sec_key(model_name):
        # Heuristic check without exposing values
        if re.search(rf"^\s*{re.escape(model_name)}:\d+:\s*\n\s+api_keys:\s*\n\s+-\s+\S+", sec_raw, re.M):
            return True
        return False

    models = []
    for m in (pc.get("model_list") or []):
        if not isinstance(m, dict):
            continue
        mname = m.get("model_name", "")
        prov = m.get("provider", "")
        has_key = bool(m.get("api_key")) or has_sec_key(mname) or (
            prov in {"gemini", "google"} and bool(env_keys & {"GEMINI_API_KEY", "GOOGLE_API_KEY"})
        )
        models.append({
            "model_name": mname,
            "provider": prov,
            "model": m.get("model"),
            "api_base_configured": bool(m.get("api_base")),
            "enabled": bool(m.get("enabled", False)),
            "auth_method": m.get("auth_method"),
            "api_key_set": has_key,
        })

    tg = (pc.get("channel_list") or {}).get("telegram") or {}
    tg_settings = tg.get("settings") or {}
    tg_token_set = bool(tg_settings.get("token")) or bool(re.search(r"^\s*telegram:\s*\n(?:\s+.*\n)*?\s+token:\s*\S+", sec_raw, re.M))

    # Workspace files whitelist
    ws_files = []
    for fn in ("AGENTS.md", "HEARTBEAT.md"):
        p = PICOCLAW_WORKSPACE / fn
        if p.exists() and not p.is_symlink():
            st = p.stat()
            ws_files.append({"path": fn, "size_bytes": st.st_size, "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds")})
    mem_dir = PICOCLAW_WORKSPACE / "memory"
    if mem_dir.is_dir() and not mem_dir.is_symlink():
        for p in sorted(mem_dir.iterdir()):
            if p.is_file() and not p.is_symlink() and p.suffix in {".md", ".txt"}:
                st = p.stat()
                ws_files.append({"path": f"memory/{p.name}", "size_bytes": st.st_size, "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds")})
    if SKILL_STAGING_DIR.is_dir():
        for p in sorted(SKILL_STAGING_DIR.glob("*.md")):
            if p.is_file() and not p.is_symlink():
                st = p.stat()
                ws_files.append({"path": f"skill-staging/{p.name}", "size_bytes": st.st_size, "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds"), "staged": True})

    # Cron jobs
    cron_jobs = []
    cron_raw = read_text_safe(PICOCLAW_WORKSPACE / "cron" / "jobs.json", 65536)
    if cron_raw:
        try:
            cj = json.loads(cron_raw)
            if isinstance(cj, dict) and isinstance(cj.get("jobs"), list):
                for job in cj["jobs"]:
                    if not isinstance(job, dict) or not isinstance(job.get("id"), str):
                        continue
                    schedule = job.get("schedule")
                    if isinstance(schedule, dict):
                        schedule = schedule.get("expr") or schedule.get("kind")
                    cron_jobs.append({"id": job["id"], "name": job.get("name") if isinstance(job.get("name"), str) else "",
                                      "enabled": job.get("enabled") is not False,
                                      "schedule": schedule if isinstance(schedule, str) else ""})
        except ValueError:
            pass

    tools = pc.get("tools") or {}
    return {
        "present": True,
        "sha256": sha,
        "build_info": {"version": (pc.get("build_info") or {}).get("version")},
        "gateway": {"port": (pc.get("gateway") or {}).get("port")},
        "defaults": {
            "provider": defaults.get("provider"),
            "model_name": defaults.get("model_name"),
            "max_tokens": defaults.get("max_tokens"),
            "max_tool_iterations": defaults.get("max_tool_iterations"),
            "context_window": defaults.get("context_window"),
            "restrict_to_workspace": bool(defaults.get("restrict_to_workspace", False)),
            "heartbeat_interval": (pc.get("heartbeat") or {}).get("interval"),
            "heartbeat_enabled": bool((pc.get("heartbeat") or {}).get("enabled", False)),
        },
        "models": models,
        "telegram": {
            "enabled": bool(tg.get("enabled", False)),
            "token_set": tg_token_set,
            "allow_from_count": len(tg.get("allow_from") or []),
            "proxy_configured": bool(tg_settings.get("proxy")),
            "typing": bool((tg.get("typing") or {}).get("enabled", False)),
        },
        "tools_summary": {
            "exec_enabled": bool((tools.get("exec") or {}).get("enabled", False)),
            "web_enabled": bool((tools.get("web") or {}).get("enabled", False)),
            "cron_enabled": bool((tools.get("cron") or {}).get("enabled", False)),
            "skills_enabled": bool((tools.get("skills") or {}).get("enabled", False)),
        },
        "workspace_files": ws_files,
        "cron_jobs": cron_jobs,
    }


def desensitize_checkin_view():
    raw = read_text_safe(CHECKIN_CONFIG, 65536)
    cfg = {}
    if raw:
        try:
            cfg = json.loads(raw)
        except ValueError:
            cfg = {}
    platforms = {}
    for key, secret_field in CHECKIN_SECRET_FIELDS.items():
        sec = cfg.get(key) if isinstance(cfg.get(key), dict) else {}
        val = sec.get(secret_field, "")
        configured = bool(val and not str(val).startswith("YOUR_"))
        platforms[key] = {
            "enable": bool(sec.get("enable", True)) if cfg else None,
            "configured": configured,
            "proxy_set": bool(sec.get("proxy")) if key == "v2ex" else None,
        }
    notify = cfg.get("notify") if isinstance(cfg.get("notify"), dict) else {}
    push_raw = read_text_safe(CHECKIN_PUSH, 4096)
    try:
        push_ev = json.loads(push_raw) if push_raw else {}
    except ValueError:
        push_ev = {}
    contract_raw = read_text_safe(INTEGRATIONS_DIR / "dailycheckin.json", 16384)
    try:
        contract = json.loads(contract_raw) if contract_raw else None
    except ValueError:
        contract = None
    last_log = read_text_safe(CHECKIN_LOG, 32768) or ""
    return {
        "present": bool(cfg),
        "platforms": platforms,
        "notify": {
            "pushplus_configured": bool(notify.get("pushplus_token")),
            "serverchan_configured": bool(notify.get("serverchan_key")),
        },
        "pushplus_evidence": push_ev,
        "contract": contract,
        "last_log_lines": last_log.splitlines()[:40],
    }


def collect_systemd_jobs():
    managed = []
    if META_DIR.is_dir():
        for mp in sorted(META_DIR.glob("*.json")):
            if mp.is_symlink():
                continue
            try:
                meta = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(meta, dict) and TASK_ID_RE.fullmatch(str(meta.get("task_id", ""))):
                    managed.append(meta)
            except (OSError, ValueError):
                continue

    units_to_query = [
        "dailycheckin.timer", "dailycheckin.service",
        "sing-box-update.timer", "sing-box-update.service",
        "led-ctrl.timer", "led-ctrl.service",
        "sing-box.service", "picoclaw.service", "homeradar.service",
        "ssh.service", "NetworkManager.service", "dnsmasq.service",
    ]
    for m in managed:
        tid = m["task_id"]
        units_to_query.append(f"homeradar-job-{tid}.timer")
        units_to_query.append(f"homeradar-job-{tid}.service")

    unit_props = {}
    if units_to_query:
        res = run_cmd([
            "systemctl", "show", *units_to_query,
            "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
            "-p", "UnitFileState", "-p", "NextElapseUSecRealtime", "-p", "LastTriggerUSec",
            "-p", "ExecMainStartTimestamp", "-p", "ExecMainExitTimestamp",
            "-p", "ExecMainStatus", "-p", "MainPID", "-p", "MemoryCurrent", "-p", "NRestarts",
        ], timeout=4, env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
        if res.returncode == 0:
            cur = {}
            for line in res.stdout.splitlines():
                if not line.strip():
                    if cur.get("Id"):
                        unit_props[cur["Id"]] = cur
                    cur = {}
                elif "=" in line:
                    k, v = line.split("=", 1)
                    cur[k] = v
            if cur.get("Id"):
                unit_props[cur["Id"]] = cur

    statuses = {}
    if STATUS_DIR.is_dir():
        for sp in STATUS_DIR.glob("*.json"):
            if sp.is_symlink():
                continue
            try:
                if sp.stat().st_size <= 16384:
                    statuses[sp.stem] = json.loads(sp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue

    cron_items = []
    for cdir in (Path("/etc/cron.d"), Path("/etc/cron.daily")):
        if cdir.is_dir():
            for entry in sorted(cdir.iterdir()):
                if entry.name.startswith("."):
                    continue
                cron_items.append({"source": str(cdir), "name": entry.name, "readonly": True})

    return {"managed_jobs": managed, "unit_props": unit_props, "job_statuses": statuses, "system_cron": cron_items}


def handle_poll_protected(payload):
    iface = payload.get("interface", "wlan0")
    if not isinstance(iface, str) or not IFACE_RE.fullmatch(iface):
        iface = "wlan0"
    wpa_raw = wpa_query(iface, ["STATUS", "SIGNAL_POLL"])
    return {
        "policy": load_policy(),
        "wpa": wpa_raw,
        "singbox": desensitize_singbox_view(),
        "picoclaw": desensitize_picoclaw_view(),
        "checkin": desensitize_checkin_view(),
        "systemd": collect_systemd_jobs(),
    }


# -------------------- Scripts & Managed Jobs --------------------

def handle_script_list(_payload):
    policy = load_policy()
    items = []
    if SCRIPTS_DIR.is_dir():
        for p in sorted(SCRIPTS_DIR.iterdir()):
            if p.is_file() and not p.is_symlink() and SCRIPT_NAME_RE.fullmatch(p.name):
                st = p.stat()
                items.append({
                    "name": p.name,
                    "type": "python" if p.suffix == ".py" else "shell",
                    "size_bytes": st.st_size,
                    "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds"),
                })
    return {"policy": policy, "scripts": items}


def handle_script_read(payload):
    name = payload.get("name", "")
    if not isinstance(name, str) or not SCRIPT_NAME_RE.fullmatch(name):
        raise HelperError(400, "脚本文件名无效")
    target = ensure_safe_path(SCRIPTS_DIR / name, SCRIPTS_DIR, must_exist=True)
    content = read_text_safe(target, MAX_SCRIPT_BYTES + 1)
    if content is None or len(content.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise HelperError(413, "脚本超出大小限制")
    return {"name": name, "content": content, "sha256": file_sha256(target)}


def handle_script_save(payload):
    policy = load_policy()
    if not policy.get("custom_scripts_enabled"):
        raise HelperError(403, "自定义脚本上传与编辑当前已关闭，请先在受信通道开启策略")
    name = payload.get("name", "")
    content = payload.get("content", "")
    if not isinstance(name, str) or not SCRIPT_NAME_RE.fullmatch(name):
        raise HelperError(400, "脚本文件名须为字母/数字/._-，并以 .py 或 .sh 结尾")
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise HelperError(413, "脚本内容不可超过 256 KiB")
    SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    target = ensure_safe_path(SCRIPTS_DIR / name, SCRIPTS_DIR)
    expected = payload.get("expected_sha256")
    if expected and target.exists() and file_sha256(target) != expected:
        raise HelperError(409, "脚本已被其他会话修改，请刷新后重试")
    if target.exists():
        make_backup("jobs", target, label="script")
    uid, gid = resolve_ids("root", "hrjob") if os.geteuid() == 0 else (None, None)
    atomic_write_text(target, content.replace("\r\n", "\n"), mode=0o640, uid=uid, gid=gid)
    return {"name": name, "sha256": file_sha256(target), "size_bytes": target.stat().st_size}


def handle_script_delete(payload):
    name = payload.get("name", "")
    if not isinstance(name, str) or not SCRIPT_NAME_RE.fullmatch(name):
        raise HelperError(400, "脚本文件名无效")
    target = ensure_safe_path(SCRIPTS_DIR / name, SCRIPTS_DIR, must_exist=True)
    if META_DIR.is_dir():
        for mp in META_DIR.glob("*.json"):
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                if m.get("script_name") == name:
                    raise HelperError(409, f"脚本正被任务 {m.get('task_id')} 引用，请先删除或修改任务")
            except (OSError, ValueError):
                continue
    make_backup("jobs", target, label="delscript")
    target.unlink()
    return {"deleted": name}


def validate_calendar(expr: str):
    if not isinstance(expr, str) or not 3 <= len(expr.strip()) <= 120 or "\n" in expr or "\0" in expr:
        raise HelperError(400, "OnCalendar 表达式格式无效")
    expr = expr.strip()
    res = run_cmd(["systemd-analyze", "calendar", "--iterations=3", "--", expr], timeout=4)
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[:2]
        raise HelperError(400, f"日历表达式无效: {' '.join(err)}")
    normalized = None
    next_runs = []
    for line in res.stdout.splitlines():
        s = line.strip()
        if s.startswith("Normalized form:"):
            normalized = s.split(":", 1)[1].strip()
        elif s.startswith("Next elapse:") or re.match(r"^Iter(?:\.|ation)\s*#\d+:", s):
            next_runs.append(s.split(":", 1)[1].strip())
    return {"expression": expr, "normalized": normalized or expr, "next_runs": next_runs}


def handle_calendar_preview(payload):
    return validate_calendar(payload.get("on_calendar", ""))


def checked_control(args, timeout=6):
    result = run_cmd(args, timeout=timeout)
    if result.returncode != 0:
        raise HelperError(502, "系统未接受操作，请刷新并检查服务状态")
    return result


def handle_job_save(payload):
    policy = load_policy()
    task_id = payload.get("task_id", "")
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise HelperError(400, "任务 ID 须为 2-32 位小写字母、数字、- 或 _")
    display_name = str(payload.get("display_name", "")).strip()
    if not 1 <= len(display_name) <= 60 or any(ord(c) < 32 for c in display_name):
        raise HelperError(400, "任务名称需为 1-60 个可见字符")

    script_name = payload.get("script_name", "")
    if not isinstance(script_name, str) or not SCRIPT_NAME_RE.fullmatch(script_name):
        raise HelperError(400, "请选择有效的受控脚本")
    script_path = ensure_safe_path(SCRIPTS_DIR / script_name, SCRIPTS_DIR, must_exist=True)
    if not policy.get("custom_scripts_enabled"):
        # Only allow updating existing tasks when custom scripts are disabled if script is already bound to a meta
        existing_meta = META_DIR / f"{task_id}.json"
        if not existing_meta.exists():
            raise HelperError(403, "自定义脚本任务创建已关闭，请先在系统策略中开启")

    interp = "/usr/bin/python3" if script_path.suffix == ".py" else "/bin/sh"
    raw_args = payload.get("args") or []
    if not isinstance(raw_args, list) or len(raw_args) > 10:
        raise HelperError(400, "参数数量过多")
    args = []
    for a in raw_args:
        if not isinstance(a, str) or len(a) > 120 or any(ord(c) < 32 for c in a):
            raise HelperError(400, "任务参数包含非法字符或超长")
        args.append(a)

    cal = validate_calendar(payload.get("on_calendar", ""))
    timeout_sec = int(payload.get("timeout_sec", 90))
    if not 10 <= timeout_sec <= 600:
        raise HelperError(400, "超时需在 10 至 600 秒之间")
    memory_max = int(payload.get("memory_max_mb", 32))
    if not 16 <= memory_max <= 64:
        raise HelperError(400, "任务内存上限需在 16 至 64 MiB 之间")
    cpu_weight = int(payload.get("cpu_weight", 30))
    io_weight = int(payload.get("io_weight", 30))
    if not (10 <= cpu_weight <= 100 and 10 <= io_weight <= 100):
        raise HelperError(400, "CPU/IO 权重需在 10 至 100 之间")
    delay_sec = int(payload.get("randomized_delay_sec", 0))
    if not 0 <= delay_sec <= 1800:
        raise HelperError(400, "随机延迟需在 0 至 1800 秒之间")
    persistent = bool(payload.get("persistent", False))
    enabled = bool(payload.get("enabled", True))
    mutex = str(payload.get("mutex") or "").strip()
    if mutex and not MUTEX_RE.fullmatch(mutex):
        raise HelperError(400, "互斥组名称无效")
    net_scope = payload.get("network_scope", "local")
    if net_scope not in {"local", "approved_external", "unknown"}:
        raise HelperError(400, "联网行为分类无效")

    env_updates = payload.get("env_vars")
    ETC_DIR.mkdir(parents=True, exist_ok=True)
    JOB_ENV_DIR.mkdir(parents=True, exist_ok=True)
    env_file = JOB_ENV_DIR / f"{task_id}.env"
    if isinstance(env_updates, dict):
        clean_env = {}
        for k, v in env_updates.items():
            if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k):
                raise HelperError(400, f"环境变量名 {k!r} 无效")
            if not isinstance(v, str) or "\n" in v or "\0" in v or len(v) > 2048:
                raise HelperError(400, f"环境变量 {k} 值无效")
            clean_env[k] = v

    work_dir = WORK_DIR / task_id
    work_dir.mkdir(parents=True, exist_ok=True)
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    META_DIR.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        hr_uid, hr_gid = resolve_ids("hrjob", "hrjob")
        hm_gid = grp.getgrnam("homeradar").gr_gid
        os.chown(work_dir, hr_uid, hr_gid)
        os.chmod(work_dir, 0o750)
        os.chown(STATUS_DIR, hr_uid, hm_gid)
        os.chmod(STATUS_DIR, 0o1775)

    # ExecStart quotes do not suppress systemd specifiers or environment expansion.
    def quote_systemd(val):
        val = val.replace("%", "%%")
        return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'

    exec_parts = [str(JOB_RUNNER_BIN), "--task-id", task_id, "--name", display_name]
    if mutex:
        exec_parts += ["--mutex", mutex]
    exec_parts += ["--", interp, str(script_path), *args]
    exec_line = " ".join(quote_systemd(p) for p in exec_parts)

    service_unit = f"""[Unit]
Description=HomeRadar Managed Task ({task_id})
After=network-online.target

[Service]
Type=oneshot
User=hrjob
Group=hrjob
WorkingDirectory={work_dir}
EnvironmentFile=-{env_file}
ExecStart=:{exec_line}
TimeoutStartSec={timeout_sec}s
MemoryMax={memory_max}M
CPUWeight={cpu_weight}
IOWeight={io_weight}
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={work_dir} {STATUS_DIR}
"""

    timer_unit = f"""[Unit]
Description=Schedule for HomeRadar Task ({task_id})

[Timer]
OnCalendar={cal['normalized']}
Persistent={'true' if persistent else 'false'}
RandomizedDelaySec={delay_sec}s
Unit=homeradar-job-{task_id}.service

[Install]
WantedBy=timers.target
"""

    svc_name = f"homeradar-job-{task_id}.service"
    tmr_name = f"homeradar-job-{task_id}.timer"

    meta = {
        "task_id": task_id,
        "display_name": display_name,
        "script_name": script_name,
        "args": args,
        "on_calendar": cal["normalized"],
        "timeout_sec": timeout_sec,
        "memory_max_mb": memory_max,
        "cpu_weight": cpu_weight,
        "io_weight": io_weight,
        "persistent": persistent,
        "randomized_delay_sec": delay_sec,
        "mutex": mutex,
        "network_scope": net_scope,
        "enabled": enabled,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
    }
    meta_path = META_DIR / f"{task_id}.json"
    service_path, timer_path = SYSTEMD_DIR / svc_name, SYSTEMD_DIR / tmr_name
    previous = {}
    for path in (service_path, timer_path, meta_path, env_file):
        if path.is_symlink():
            raise HelperError(403, "拒绝覆盖符号链接")
        previous[path] = path.read_text(encoding="utf-8") if path.exists() else None
    old_meta = json.loads(previous[meta_path]) if previous[meta_path] else {}
    if payload.get("create_only") and any(previous[p] is not None for p in (meta_path, service_path, timer_path)):
        raise HelperError(409, "任务 ID 已存在，请更换 ID 或编辑已有任务")
    if payload.get("expected_updated_at") and payload["expected_updated_at"] != old_meta.get("updated_at"):
        raise HelperError(409, "任务已改变，请刷新后重试")
    changed_timer = False
    try:
        if isinstance(env_updates, dict):
            update_env_file(env_file, clean_env)
        elif previous[env_file] is None:
            atomic_write_text(env_file, "", mode=0o600)
        meta["env_keys"] = sorted(parse_env_keys(env_file))
        atomic_write_text(service_path, service_unit, mode=0o644)
        atomic_write_text(timer_path, timer_unit, mode=0o644)
        atomic_write_json(meta_path, meta, mode=0o600)
        checked_control(["systemctl", "daemon-reload"])
        changed_timer = True
        checked_control(["systemctl", "enable" if enabled else "disable", "--now", tmr_name])
    except (OSError, HelperError):
        try:
            if changed_timer and not old_meta:
                checked_control(["systemctl", "disable", "--now", tmr_name])
            for path, original in previous.items():
                if original is None:
                    path.unlink(missing_ok=True)
                else:
                    atomic_write_text(path, original, mode=0o644 if path in (service_path, timer_path) else 0o600)
            checked_control(["systemctl", "daemon-reload"])
            if changed_timer and old_meta:
                checked_control(["systemctl", "enable" if old_meta.get("enabled") else "disable", "--now", tmr_name])
        except (OSError, HelperError):
            raise HelperError(500, "任务保存与回滚未完成，请核对定时器状态") from None
        raise HelperError(502, "任务保存失败，已恢复原配置") from None
    return {"job": meta, "calendar": cal}


def handle_job_action(payload):
    task_id = payload.get("task_id", "")
    action = payload.get("action", "")
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise HelperError(400, "任务 ID 无效")
    if action not in {"enable", "disable", "run", "stop"}:
        raise HelperError(400, "不支持的任务动作")
    meta_path = META_DIR / f"{task_id}.json"
    if not meta_path.exists():
        raise HelperError(404, "受管任务不存在")
    tmr_name = f"homeradar-job-{task_id}.timer"
    svc_name = f"homeradar-job-{task_id}.service"
    if action == "enable":
        checked_control(["systemctl", "enable", "--now", tmr_name], timeout=6)
    elif action == "disable":
        checked_control(["systemctl", "disable", "--now", tmr_name], timeout=6)
    elif action == "run":
        checked_control(["systemctl", "start", "--no-block", svc_name], timeout=6)
    elif action == "stop":
        checked_control(["systemctl", "stop", svc_name], timeout=6)
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if action in {"enable", "disable"}:
        meta["enabled"] = (action == "enable")
        meta["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        atomic_write_json(meta_path, meta, mode=0o600)
    return {"task_id": task_id, "action": action}


def handle_job_delete(payload):
    task_id = payload.get("task_id", "")
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise HelperError(400, "任务 ID 无效")
    tmr_name = f"homeradar-job-{task_id}.timer"
    svc_name = f"homeradar-job-{task_id}.service"
    checked_control(["systemctl", "disable", "--now", tmr_name], timeout=6)
    checked_control(["systemctl", "stop", svc_name], timeout=6)
    for p in (SYSTEMD_DIR / tmr_name, SYSTEMD_DIR / svc_name, META_DIR / f"{task_id}.json", JOB_ENV_DIR / f"{task_id}.env", STATUS_DIR / f"{task_id}.json"):
        if p.exists() and not p.is_symlink():
            p.unlink()
    checked_control(["systemctl", "daemon-reload"], timeout=6)
    return {"deleted": task_id}


def handle_job_logs(payload):
    task_id = payload.get("task_id", "")
    limit = max(10, min(200, int(payload.get("limit", 60))))
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise HelperError(400, "任务 ID 无效")
    res = run_cmd(["journalctl", "-u", f"homeradar-job-{task_id}.service", "-n", str(limit), "--no-pager", "-o", "short-iso"], timeout=4)
    lines = [desensitize_text(line) for line in res.stdout.splitlines()] if res.returncode == 0 else []
    return {"task_id": task_id, "lines": lines}


# -------------------- Checkin Management --------------------

def handle_checkin_update(payload):
    raw = read_text_safe(CHECKIN_CONFIG, 65536)
    if not raw:
        raise HelperError(404, "未找到每日签到配置文件")
    cfg = json.loads(raw)
    make_backup("dailycheckin", CHECKIN_CONFIG, label="config")

    platforms = payload.get("platforms")
    if isinstance(platforms, dict):
        for key, item in platforms.items():
            if key not in ALLOWED_CHECKIN_PLATFORMS or not isinstance(item, dict):
                raise HelperError(400, f"不支持的签到平台: {key}")
            sec = cfg.setdefault(key, {})
            if "enable" in item:
                sec["enable"] = bool(item["enable"])
            secret_field = CHECKIN_SECRET_FIELDS[key]
            if item.get("clear_secret"):
                sec[secret_field] = ""
            elif isinstance(item.get("secret"), str) and item["secret"].strip():
                val = item["secret"].strip()
                if len(val) > 4096 or "\n" in val or "\0" in val:
                    raise HelperError(400, f"{key} 凭据格式无效")
                sec[secret_field] = val
            if key == "v2ex" and "proxy" in item and isinstance(item["proxy"], str):
                px = item["proxy"].strip()
                if px and px not in {"http://127.0.0.1:2080", "socks5://127.0.0.1:2080"}:
                    raise HelperError(400, "V2EX 代理仅允许受控本地地址")
                sec["proxy"] = px

    notify = payload.get("notify")
    if isinstance(notify, dict):
        ncfg = cfg.setdefault("notify", {})
        if notify.get("clear_pushplus"):
            ncfg["pushplus_token"] = ""
        elif isinstance(notify.get("pushplus_token"), str) and notify["pushplus_token"].strip():
            ncfg["pushplus_token"] = notify["pushplus_token"].strip()[:128]
        if notify.get("clear_serverchan"):
            ncfg["serverchan_key"] = ""
        elif isinstance(notify.get("serverchan_key"), str) and notify["serverchan_key"].strip():
            ncfg["serverchan_key"] = notify["serverchan_key"].strip()[:128]

    atomic_write_json(CHECKIN_CONFIG, cfg, mode=0o600)
    return desensitize_checkin_view()


def handle_checkin_run(_payload):
    checked_control(["systemctl", "start", "--no-block", "dailycheckin.service"], timeout=6)
    return {"started": True}


# -------------------- sing-box Management --------------------

def build_singbox_candidate(payload):
    raw, source_sha = config_snapshot(SINGBOX_CONFIG, 524288)
    if not raw:
        raise HelperError(404, "未找到 sing-box 配置文件")
    current_sha = source_sha
    expected_sha = payload.get("expected_sha256")
    if expected_sha and expected_sha != current_sha:
        raise HelperError(409, "sing-box 配置已被其他会话或订阅脚本修改，请刷新后重试")

    base = json.loads(raw)
    outbounds = list(base.get("outbounds") or [])
    by_tag = {o.get("tag"): o for o in outbounds if isinstance(o, dict) and o.get("tag")}
    diff = []

    if "store_selected" in payload:
        exp = base.setdefault("experimental", {})
        cf = exp.setdefault("cache_file", {})
        new_ss = bool(payload["store_selected"])
        if bool(cf.get("store_selected")) != new_ss:
            cf["store_selected"] = new_ss
            diff.append(f"cache_file.store_selected: {new_ss}")

    # Upsert or delete proxy outbound nodes
    for op in (payload.get("operations") or []):
        if not isinstance(op, dict):
            raise HelperError(400, "操作指令格式无效")
        action = op.get("action")
        if action == "delete_node":
            tag = op.get("tag", "")
            existing = by_tag.get(tag)
            if not existing or existing.get("type") not in ALLOWED_PROXY_PROTOCOLS:
                raise HelperError(400, f"无法删除不存在或受保护的节点: {tag}")
            outbounds = [o for o in outbounds if o.get("tag") != tag]
            by_tag.pop(tag, None)
            # Clean references in selector/urltest groups
            for g in outbounds:
                if g.get("type") in ("selector", "urltest") and isinstance(g.get("outbounds"), list):
                    if tag in g["outbounds"]:
                        g["outbounds"] = [x for x in g["outbounds"] if x != tag]
                        if g.get("default") == tag:
                            g["default"] = g["outbounds"][0] if g["outbounds"] else None
            diff.append(f"删除节点: {tag}")
        elif action == "upsert_node":
            node = op.get("node")
            if not isinstance(node, dict):
                raise HelperError(400, "节点数据无效")
            tag = str(node.get("tag", "")).strip()
            orig_tag = str(op.get("original_tag") or tag).strip()
            otype = node.get("type", "")
            if not 1 <= len(tag) <= 80 or any(ord(c) < 32 for c in tag):
                raise HelperError(400, "节点标签无效")
            if otype not in ALLOWED_PROXY_PROTOCOLS:
                raise HelperError(400, f"当前不允许编辑或创建的协议: {otype}")
            server = str(node.get("server", "")).strip()
            if not server or len(server) > 128 or any(c.isspace() for c in server):
                raise HelperError(400, "服务器地址无效")
            port = int(node.get("server_port", 0))
            if not 1 <= port <= 65535:
                raise HelperError(400, "端口须在 1 至 65535 之间")
            if op.get("create_only") and tag in by_tag:
                raise HelperError(409, "已有同名节点，请使用编辑操作")
            if tag != orig_tag and tag in by_tag:
                raise HelperError(409, f"节点标签 {tag} 已存在")

            existing = dict(by_tag.get(orig_tag, {}))
            if existing and existing.get("type") not in ALLOWED_PROXY_PROTOCOLS:
                raise HelperError(403, "禁止覆盖内置或策略组出站")
            updated = dict(existing) if existing else {}
            updated["type"] = otype
            updated["tag"] = tag
            updated["server"] = server
            updated["server_port"] = port

            if otype == "vless":
                secret = node.get("uuid")
                if isinstance(secret, str) and secret.strip():
                    updated["uuid"] = secret.strip()
                elif not updated.get("uuid"):
                    raise HelperError(400, "新建 VLESS 节点必须填写 UUID")
                if node.get("flow"):
                    updated["flow"] = str(node["flow"]).strip()
            elif otype in {"hysteria2", "trojan", "shadowsocks"}:
                secret = node.get("password")
                if isinstance(secret, str) and secret.strip():
                    updated["password"] = secret.strip()
                elif not updated.get("password"):
                    raise HelperError(400, f"新建 {otype} 节点必须填写密码")
                if otype == "shadowsocks" and node.get("method"):
                    updated["method"] = str(node["method"]).strip()
            elif otype == "vmess":
                secret = node.get("uuid")
                if isinstance(secret, str) and secret.strip():
                    updated["uuid"] = secret.strip()
                elif not updated.get("uuid"):
                    raise HelperError(400, "新建 VMess 节点必须填写 UUID")

            if "sni" in node and isinstance(node["sni"], str) and node["sni"].strip():
                tls = dict(updated.get("tls") or {})
                tls["enabled"] = True
                tls["server_name"] = node["sni"].strip()
                updated["tls"] = tls

            if orig_tag in by_tag:
                idx = next(i for i, o in enumerate(outbounds) if o.get("tag") == orig_tag)
                outbounds[idx] = updated
                if tag != orig_tag:
                    by_tag.pop(orig_tag, None)
                    for g in outbounds:
                        if g.get("type") in ("selector", "urltest") and isinstance(g.get("outbounds"), list):
                            g["outbounds"] = [tag if x == orig_tag else x for x in g["outbounds"]]
                            if g.get("default") == orig_tag:
                                g["default"] = tag
                diff.append(f"修改节点: {orig_tag}" + (f" -> {tag}" if tag != orig_tag else ""))
            else:
                outbounds.append(updated)
                # Optionally add to Default Proxy / GLOBAL if requested
                if op.get("add_to_default"):
                    for g in outbounds:
                        if g.get("tag") in {"Default Proxy", "GLOBAL"} and isinstance(g.get("outbounds"), list):
                            if tag not in g["outbounds"]:
                                g["outbounds"].append(tag)
                diff.append(f"新增节点: {tag} ({otype})")
            by_tag[tag] = updated
        elif action == "update_group":
            gtag = op.get("tag", "")
            g = by_tag.get(gtag)
            if not g or g.get("type") not in ("selector", "urltest"):
                raise HelperError(400, f"策略组不存在或不可编辑: {gtag}")
            new_members = op.get("outbounds")
            if isinstance(new_members, list):
                if not new_members:
                    raise HelperError(400, f"策略组 {gtag} 成员不能为空")
                for m in new_members:
                    if m not in by_tag:
                        raise HelperError(400, f"策略组引用了不存在的出站: {m}")
                g["outbounds"] = list(dict.fromkeys(new_members))
            if "default" in op and g.get("type") == "selector":
                d = op["default"]
                if d is not None and d not in g.get("outbounds", []):
                    raise HelperError(400, f"默认节点 {d} 不在策略组 {gtag} 成员中")
                if d:
                    g["default"] = d
                else:
                    g.pop("default", None)
            diff.append(f"更新策略组: {gtag}")
        else:
            raise HelperError(400, f"未知操作类型: {action}")

    base["outbounds"] = outbounds

    # Check using sing-box binary in same directory
    fd, name = tempfile.mkstemp(prefix=".homeradar-check-", suffix=".json", dir=SINGBOX_CONFIG.parent)
    os.close(fd)
    check_tmp = Path(name)
    try:
        atomic_write_json(check_tmp, base, mode=0o600)
        res = run_cmd([str(SINGBOX_BIN), "check", "-c", str(check_tmp)], timeout=10)
        if res.returncode != 0:
            err = desensitize_text((res.stderr or res.stdout).strip())[:500]
            raise HelperError(422, f"sing-box 配置校验失败: {err}")
    finally:
        if check_tmp.exists():
            try:
                check_tmp.unlink()
            except OSError:
                pass

    return base, diff, current_sha


def handle_singbox_preview(payload):
    _, diff, sha = build_singbox_candidate(payload)
    return {"valid": True, "sha256": sha, "diff": diff}


def restart_and_verify_singbox():
    checked_control(["systemctl", "restart", "sing-box.service"], timeout=12)
    state = checked_control(["systemctl", "is-active", "sing-box.service"], timeout=4)
    if state.stdout.strip() != "active":
        raise HelperError(502, "sing-box 未处于运行状态")


def handle_singbox_apply(payload):
    candidate, diff, expected = build_singbox_candidate(payload)
    if not diff:
        return {"applied": False, "diff": [], "message": "配置未发生变化"}
    info = SINGBOX_CONFIG.stat()
    attrs = {"mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid}
    if file_sha256(SINGBOX_CONFIG) != expected:
        raise HelperError(409, "校验期间配置已变化，请重新预览")
    bak = make_backup("sing-box", SINGBOX_CONFIG, label="apply")
    if not bak or file_sha256(BACKUP_ROOT / bak["id"]) != expected:
        raise HelperError(409, "原配置备份未通过校验，已停止写入")
    atomic_write_json(SINGBOX_CONFIG, candidate, **attrs)
    restarted = False
    if payload.get("restart", True):
        applied_sha = file_sha256(SINGBOX_CONFIG)
        try:
            restart_and_verify_singbox()
        except HelperError:
            if file_sha256(SINGBOX_CONFIG) != applied_sha:
                raise HelperError(500, "验证失败且配置已被其他进程更新，请核对状态") from None
            try:
                original = (BACKUP_ROOT / bak["id"]).read_bytes().decode("utf-8")
                atomic_write_text(SINGBOX_CONFIG, original, **attrs)
            except (OSError, UnicodeError):
                raise HelperError(500, "重启失败，原配置恢复失败，请检查备份") from None
            try:
                restart_and_verify_singbox()
            except HelperError:
                raise HelperError(500, "原配置已恢复，但服务未确认恢复运行") from None
            raise HelperError(500, "新配置验证失败，已恢复原配置和服务") from None
        restarted = True
    return {"applied": True, "restarted": restarted, "diff": diff, "backup": bak, "view": desensitize_singbox_view()}


def handle_singbox_sub_run(_payload):
    checked_control(["systemctl", "start", "--no-block", "sing-box-update.service"], timeout=6)
    return {"started": True}


# -------------------- PicoClaw Management --------------------

def handle_picoclaw_apply(payload):
    raw, source_sha = config_snapshot(PICOCLAW_CONFIG, 262144)
    if not raw:
        raise HelperError(404, "未找到 PicoClaw 配置文件")
    current_sha = source_sha
    if payload.get("expected_sha256") and payload["expected_sha256"] != current_sha:
        raise HelperError(409, "PicoClaw 配置已被修改，请刷新后重试")

    pc = json.loads(raw)
    defaults = pc.setdefault("agents", {}).setdefault("defaults", {})
    diff = []

    if isinstance(payload.get("defaults"), dict):
        d = payload["defaults"]
        if "model_name" in d:
            mn = str(d["model_name"]).strip()
            known = {m.get("model_name"): m.get("provider") for m in (pc.get("model_list") or []) if isinstance(m, dict)}
            if mn not in known:
                raise HelperError(400, f"未知模型名称: {mn}")
            defaults["model_name"] = mn
            if known[mn]:
                defaults["provider"] = known[mn]
            diff.append(f"默认模型: {mn}")
        for int_key, lo, hi in (("max_tokens", 256, 32768), ("max_tool_iterations", 1, 30), ("context_window", 4096, 262144)):
            if int_key in d and d[int_key] is not None:
                val = int(d[int_key])
                if not lo <= val <= hi:
                    raise HelperError(400, f"{int_key} 需在 {lo} 至 {hi} 之间")
                defaults[int_key] = val
                diff.append(f"{int_key}: {val}")
        if "heartbeat_enabled" in d:
            pc.setdefault("heartbeat", {})["enabled"] = bool(d["heartbeat_enabled"])
            diff.append(f"heartbeat.enabled: {bool(d['heartbeat_enabled'])}")
        if "heartbeat_interval" in d and d["heartbeat_interval"] is not None:
            iv = int(d["heartbeat_interval"])
            if not 5 <= iv <= 1440:
                raise HelperError(400, "心跳间隔需在 5 至 1440 分钟之间")
            pc.setdefault("heartbeat", {})["interval"] = iv
            diff.append(f"heartbeat.interval: {iv}m")

    if isinstance(payload.get("model_toggle"), dict):
        mt = payload["model_toggle"]
        mname = str(mt.get("model_name", "")).strip()
        for m in (pc.get("model_list") or []):
            if isinstance(m, dict) and m.get("model_name") == mname:
                if "enabled" in mt:
                    m["enabled"] = bool(mt["enabled"])
                if isinstance(mt.get("api_base"), str) and mt["api_base"].strip():
                    ab = mt["api_base"].strip()
                    u = urlsplit(ab)
                    if u.scheme not in {"https", "http"} or (u.scheme == "http" and u.hostname not in {"127.0.0.1", "localhost"}):
                        raise HelperError(400, "非本机 API 地址必须使用 HTTPS")
                    m["api_base"] = ab
                diff.append(f"模型配置: {mname}")
                break

    if isinstance(payload.get("telegram"), dict):
        tg_in = payload["telegram"]
        tg = pc.setdefault("channel_list", {}).setdefault("telegram", {})
        if "enabled" in tg_in:
            tg["enabled"] = bool(tg_in["enabled"])
            diff.append(f"Telegram 开关: {tg['enabled']}")
        if "allow_from" in tg_in and isinstance(tg_in["allow_from"], list):
            clean = [str(x).strip()[:32] for x in tg_in["allow_from"] if str(x).strip()]
            tg["allow_from"] = clean
            diff.append("Telegram allow_from 已更新")
        if "typing" in tg_in:
            tg.setdefault("typing", {})["enabled"] = bool(tg_in["typing"])
            diff.append(f"Telegram typing: {bool(tg_in['typing'])}")

    # Write-only secret update for gemini env keys if provided
    allowed_env = {}
    if isinstance(payload.get("env_secrets"), dict):
        for k, v in payload["env_secrets"].items():
            if k in {"GEMINI_API_KEY", "GOOGLE_API_KEY"} and isinstance(v, str) and v.strip():
                if len(v.strip()) > 512 or any(ord(c) < 32 for c in v):
                    raise HelperError(400, "API Key 格式无效")
                allowed_env[k] = v.strip()
        if allowed_env:
            diff.append("更新模型环境密钥")

    if not diff:
        return {"applied": False, "diff": [], "view": desensitize_picoclaw_view()}

    restart = payload.get("restart") is True
    if restart:
        check = run_cmd(["systemctl", "is-active", "picoclaw.service"], timeout=4)
        if check.returncode or check.stdout.strip() != "active":
            raise HelperError(409, "PicoClaw 未运行，请取消重启选项后再保存")
    changes = [(PICOCLAW_CONFIG, raw, current_sha, json.dumps(pc, ensure_ascii=False, indent=2) + "\n", "config")]
    if allowed_env:
        old, digest = config_snapshot(PICOCLAW_ENV, 32768)
        changes.append((PICOCLAW_ENV, old, digest, render_env_file(old or "", allowed_env), "env"))
    backups, attrs = {}, {}
    for path, original, expected, content, label in changes:
        if len(content.encode()) > (32768 if label == "env" else 262144):
            raise HelperError(413, "新配置超出支持大小，未保存")
        if expected is not None:
            info = path.stat()
            attrs[path] = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
            entry = make_backup("picoclaw", path, label=label)
            if not entry or file_sha256(BACKUP_ROOT / entry["id"]) != expected:
                raise HelperError(409, "配置已变化或备份校验失败，未保存")
            backups[path] = entry

    def reload_service():
        checked_control(["systemctl", "restart", "picoclaw.service"], timeout=12)
        state = checked_control(["systemctl", "is-active", "picoclaw.service"], timeout=4)
        if state.stdout.strip() != "active":
            raise HelperError(502, "PicoClaw 未恢复运行")

    written = []
    attempted_restart = False
    try:
        for path, original, expected, content, label in changes:
            if path.is_symlink() or file_sha256(path) != expected:
                raise HelperError(409, "配置已被其他操作修改，请刷新重试")
            atomic_write_text(path, content, **{**attrs.get(path, {}), "mode": 0o600})
            written.append((path, original, hashlib.sha256(content.encode()).hexdigest()))
        if restart:
            attempted_restart = True
            reload_service()
    except (OSError, HelperError) as exc:
        if not written:
            raise
        incomplete = False
        for path, original, digest in reversed(written):
            try:
                if file_sha256(path) != digest:
                    incomplete = True
                elif original is None:
                    path.unlink()
                else:
                    atomic_write_text(path, original, **attrs[path])
            except OSError:
                incomplete = True
        if incomplete:
            raise HelperError(500, "部分文件已变化或恢复失败，请核对配置和备份") from None
        if attempted_restart:
            try:
                reload_service()
            except HelperError:
                raise HelperError(500, "已恢复原配置和密钥，但服务未确认恢复运行") from None
            raise HelperError(500, "重启验证失败，已恢复原配置、密钥和服务") from None
        raise HelperError(getattr(exc, "code", 500), "保存失败，已撤销本次文件修改") from None
    return {"applied": True, "restarted": restart, "diff": diff, "backup": backups[PICOCLAW_CONFIG],
            "view": desensitize_picoclaw_view()}


def resolve_picoclaw_ws_target(rel_path: str):
    if not isinstance(rel_path, str):
        raise HelperError(400, "路径无效")
    if rel_path in {"AGENTS.md", "HEARTBEAT.md"}:
        return ensure_safe_path(PICOCLAW_WORKSPACE / rel_path, PICOCLAW_WORKSPACE)
    if WORKSPACE_MEM_RE.fullmatch(rel_path):
        (PICOCLAW_WORKSPACE / "memory").mkdir(parents=True, exist_ok=True)
        return ensure_safe_path(PICOCLAW_WORKSPACE / rel_path, PICOCLAW_WORKSPACE)
    if SKILL_DRAFT_RE.fullmatch(rel_path):
        SKILL_STAGING_DIR.mkdir(parents=True, exist_ok=True)
        return ensure_safe_path(SKILL_STAGING_DIR / rel_path.split("/", 1)[1], SKILL_STAGING_DIR)
    raise HelperError(403, "只允许读写白名单工作区文件或技能审核暂存区")


def handle_picoclaw_ws_read(payload):
    rel = payload.get("path", "")
    target = resolve_picoclaw_ws_target(rel)
    if not target.exists():
        raise HelperError(404, "工作区文件不存在")
    content = read_text_safe(target, MAX_WORKSPACE_BYTES + 1)
    if content is None or len(content.encode("utf-8")) > MAX_WORKSPACE_BYTES:
        raise HelperError(413, "文件大小超出 64 KiB 限制")
    return {"path": rel, "content": content, "sha256": file_sha256(target)}


def handle_picoclaw_ws_write(payload):
    rel = payload.get("path", "")
    content = payload.get("content", "")
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_WORKSPACE_BYTES:
        raise HelperError(413, "文件内容超出 64 KiB 限制")
    target = resolve_picoclaw_ws_target(rel)
    if payload.get("expected_sha256") and target.exists() and file_sha256(target) != payload["expected_sha256"]:
        raise HelperError(409, "文件已被修改，请刷新后再保存")
    if target.exists():
        make_backup("picoclaw", target, label="ws")
    atomic_write_text(target, content.replace("\r\n", "\n"), mode=0o644)
    return {"path": rel, "sha256": file_sha256(target), "size_bytes": target.stat().st_size}


def handle_picoclaw_cron_action(payload):
    action = payload.get("action", "")
    env = {**os.environ, "HOME": "/root"}
    if action == "add":
        name = str(payload.get("name", "")).strip()
        cron_expr = str(payload.get("cron", "")).strip()
        message = str(payload.get("message", "")).strip()
        if not 1 <= len(name) <= 48 or not 1 <= len(message) <= 300 or not cron_expr:
            raise HelperError(400, "Agent 任务名称、Cron 或指令无效")
        args = [str(PICOCLAW_BIN), "--no-color", "cron", "add", "-n", name, "-c", cron_expr, "-m", message]
        if payload.get("channel"):
            args += ["--channel", str(payload["channel"]).strip()[:32]]
        if payload.get("to"):
            args += ["--to", str(payload["to"]).strip()[:64]]
        res = run_cmd(args, timeout=8, env=env)
    elif action in {"enable", "disable", "remove"}:
        job_id = str(payload.get("job_id", "")).strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", job_id):
            raise HelperError(400, "Agent 任务 ID 无效")
        res = run_cmd([str(PICOCLAW_BIN), "--no-color", "cron", action, job_id], timeout=8, env=env)
    else:
        raise HelperError(400, "不支持的 Agent 任务动作")
    if res.returncode != 0:
        raise HelperError(502, f"PicoClaw CLI 执行失败: {desensitize_text(res.stderr or res.stdout)[:200]}")
    return {"action": action, "view": desensitize_picoclaw_view()}


# -------------------- Services, LED, Backups, Policy --------------------

def handle_service_action(payload):
    unit = payload.get("unit", "")
    action = payload.get("action", "")
    spec = ALLOWED_SERVICES.get(unit)
    if not spec:
        raise HelperError(403, f"服务 {unit} 不在受控白名单或仅允许只读")
    if action not in spec["actions"]:
        raise HelperError(403, f"服务 {unit} 不允许执行 {action}")
    if unit == "homeradar.service" and action == "restart":
        # Detach restart slightly so HTTP response completes before restart
        checked_control(["systemd-run", "--on-active=1s", "--unit=homeradar-self-restart", "systemctl", "restart", "homeradar.service"], timeout=6)
        return {"unit": unit, "action": action, "scheduled": True}
    if action == "start" and unit.endswith(".service") and unit in {"dailycheckin.service", "sing-box-update.service", "led-ctrl.service"}:
        checked_control(["systemctl", "start", "--no-block", unit], timeout=8)
    else:
        res = run_cmd(["systemctl", action, unit], timeout=15)
        if res.returncode != 0:
            raise HelperError(502, f"服务操作失败: {desensitize_text(res.stderr or res.stdout)[:200]}")
    return {"unit": unit, "action": action}


def handle_service_logs(payload):
    unit = payload.get("unit", "")
    limit = max(10, min(200, int(payload.get("limit", 80))))
    if unit not in LOG_ALLOWED_UNITS:
        raise HelperError(403, "该单元日志未开放读取")
    res = run_cmd(["journalctl", "-u", unit, "-n", str(limit), "--no-pager", "-o", "short-iso"], timeout=5)
    lines = [desensitize_text(l) for l in res.stdout.splitlines()] if res.returncode == 0 else []
    return {"unit": unit, "lines": lines}


def handle_led_action(payload):
    mode = payload.get("mode", "")
    if mode not in {"auto", "day", "off", "full"}:
        raise HelperError(400, "不支持的 LED 模式")
    res = run_cmd([str(LED_CTRL_BIN), mode], timeout=5)
    if res.returncode != 0:
        raise HelperError(502, "LED 控制执行失败")
    return {"mode": mode, "message": res.stdout.strip()[:120]}


def restorable_backup(app, name):
    return app in {"sing-box", "picoclaw", "dailycheckin"} and bool(re.fullmatch(
        r"[0-9]{8}-[0-9]{6}-[0-9]{6}-(?:config|apply|prerestore|manual|auto)-config\.json\.bak", name))


def handle_backup_list(_payload):
    items = []
    total = 0
    if BACKUP_ROOT.is_dir():
        for p in sorted(BACKUP_ROOT.glob("*/*.bak"), key=lambda x: x.stat().st_mtime, reverse=True):
            if p.is_symlink():
                continue
            st = p.stat()
            total += st.st_size
            items.append({
                "id": f"{p.parent.name}/{p.name}",
                "app": p.parent.name,
                "file": p.name,
                "restorable": restorable_backup(p.parent.name, p.name),
                "size_bytes": st.st_size,
                "created_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).astimezone().isoformat(timespec="seconds"),
            })
    return {"backups": items, "total_bytes": total, "budget_bytes": MAX_BACKUP_TOTAL_BYTES}


def handle_backup_create(payload):
    app = payload.get("app", "")
    targets = {
        "sing-box": SINGBOX_CONFIG,
        "picoclaw": PICOCLAW_CONFIG,
        "dailycheckin": CHECKIN_CONFIG,
        "homenetwork": Path("/var/lib/homeradar/devices.json"),
    }
    src = targets.get(app)
    if not src or not src.exists():
        raise HelperError(400, "未知或不存在的备份目标")
    ensure_safe_path(src, src.parent, must_exist=True)
    if not src.is_file():
        raise HelperError(400, "只能备份常规文件")
    entry = make_backup(app, src, label="manual")
    if not entry or file_sha256(BACKUP_ROOT / entry["id"]) != file_sha256(src):
        raise HelperError(409, "备份未通过校验，请检查配置后重试")
    return {"created": entry}


def handle_backup_restore(payload):
    bid = payload.get("id", "")
    if not isinstance(bid, str) or not re.fullmatch(r"(sing-box|picoclaw|dailycheckin)/[a-zA-Z0-9._-]+\.bak", bid):
        raise HelperError(400, "备份 ID 无效")
    bak_path = ensure_safe_path(BACKUP_ROOT / bid, BACKUP_ROOT, must_exist=True)
    app = bid.split("/", 1)[0]
    if not restorable_backup(app, bak_path.name):
        raise HelperError(400, "只有应用配置快照可以恢复")
    target = {"sing-box": SINGBOX_CONFIG, "picoclaw": PICOCLAW_CONFIG, "dailycheckin": CHECKIN_CONFIG}[app]
    ensure_safe_path(target, target.parent, must_exist=True)
    if not target.is_file() or not bak_path.is_file():
        raise HelperError(400, "仅可恢复常规配置文件")
    info = target.stat()
    expected = file_sha256(target)
    try:
        raw = bak_path.read_bytes().decode("utf-8")
        if not isinstance(json.loads(raw), dict):
            raise ValueError
    except ValueError:
        raise HelperError(422, "备份不是有效的 UTF-8 JSON 配置，拒绝恢复") from None

    if app == "sing-box":
        with tempfile.NamedTemporaryFile(mode="wb", dir=target.parent, prefix=".homeradar-restore-", suffix=".json") as tmp:
            tmp.write(raw.encode("utf-8"))
            tmp.flush()
            res = run_cmd([str(SINGBOX_BIN), "check", "-c", tmp.name], timeout=10)
            if res.returncode != 0:
                raise HelperError(422, "备份配置未通过 sing-box check，拒绝恢复")
    if file_sha256(target) != expected:
        raise HelperError(409, "校验期间配置已变化，请重新确认")
    saved = make_backup(app, target, label="prerestore")
    if not saved or file_sha256(BACKUP_ROOT / saved["id"]) != expected:
        raise HelperError(409, "当前配置备份未通过校验，已停止恢复")
    current = target.stat()
    if (current.st_ino, current.st_ctime_ns) != (info.st_ino, info.st_ctime_ns) or file_sha256(target) != expected:
        raise HelperError(409, "备份期间配置已变化，请重新确认")
    atomic_write_text(target, raw, mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
    return {"restored": bid, "app": app, "restart_recommended": app != "dailycheckin", "backup": saved}


def handle_policy_set(payload):
    cur = load_policy()
    if "custom_scripts_enabled" in payload:
        cur["custom_scripts_enabled"] = bool(payload["custom_scripts_enabled"])
    ETC_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(POLICY_PATH, cur, mode=0o640, uid=0 if os.geteuid() == 0 else None,
                      gid=grp.getgrnam("homeradar").gr_gid if os.geteuid() == 0 else None)
    return cur


COMMANDS = {
    "poll-protected": handle_poll_protected,
    "net-arp-scan": handle_net_arp_scan,
    "net-wifi-scan": handle_net_wifi_scan,
    "calendar-preview": handle_calendar_preview,
    "script-list": handle_script_list,
    "script-read": handle_script_read,
    "script-save": handle_script_save,
    "script-delete": handle_script_delete,
    "job-save": handle_job_save,
    "job-action": handle_job_action,
    "job-delete": handle_job_delete,
    "job-logs": handle_job_logs,
    "checkin-update": handle_checkin_update,
    "checkin-run": handle_checkin_run,
    "singbox-preview": handle_singbox_preview,
    "singbox-apply": handle_singbox_apply,
    "singbox-sub-run": handle_singbox_sub_run,
    "picoclaw-apply": handle_picoclaw_apply,
    "picoclaw-ws-read": handle_picoclaw_ws_read,
    "picoclaw-ws-write": handle_picoclaw_ws_write,
    "picoclaw-cron-action": handle_picoclaw_cron_action,
    "service-action": handle_service_action,
    "service-logs": handle_service_logs,
    "led-action": handle_led_action,
    "backup-list": handle_backup_list,
    "backup-create": handle_backup_create,
    "backup-restore": handle_backup_restore,
    "policy-set": handle_policy_set,
}


def _write_json(obj):
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        _write_json({"ok": False, "code": 400, "error": "未知的 helper 子命令"})
        return 2
    cmd = sys.argv[1]
    try:
        raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw) > MAX_STDIN_BYTES:
            raise HelperError(413, "输入数据超出大小限制")
        payload = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise HelperError(400, "输入必须为 JSON 对象")
        data = COMMANDS[cmd](payload)
        _write_json({"ok": True, "data": data})
        return 0
    except HelperError as exc:
        _write_json({"ok": False, "code": exc.code, "error": exc.message})
        return 1
    except ValueError as exc:
        _write_json({"ok": False, "code": 400, "error": f"参数格式错误: {exc}"})
        return 1
    except Exception as exc:
        _write_json({"ok": False, "code": 500, "error": f"helper 执行异常: {type(exc).__name__}"})
        return 1


if __name__ == "__main__":
    sys.exit(main())
