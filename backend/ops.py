"""Management adapters, helper IPC, Clash/PicoClaw local loopback clients."""

import json
import os
import subprocess
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from collectors import timestamp
from storage import BUDGET_PATHS
import homeradar_helper as helper_mod
from services import PLATFORMS, service_busy, timer_time, unit_status

HELPER_BIN = Path(os.environ.get("HOMENODE_HELPER_BIN", "/usr/local/libexec/homeradar-helper"))


class LocalOnly(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


NO_PROXY_OPENER = build_opener(ProxyHandler({}), LocalOnly())
ALLOWED_DELAY_URLS = {
    "http://cp.cloudflare.com/generate_204",
    "http://www.gstatic.com/generate_204",
}


class OpsError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class HelperClient:
    """Calls privileged helper via sudo -n when non-root, or direct module when root/in-test."""

    def __init__(self, helper_bin=HELPER_BIN):
        self.helper_bin = Path(helper_bin)

    def available(self):
        return os.environ.get("HOMENODE_ENABLE_HELPER") == "1" and (os.geteuid() == 0 or self.helper_bin.exists())

    def call(self, command, payload=None, timeout=15):
        if not self.available():
            raise OpsError(403, "特权助手未启用")
        payload = payload or {}
        if os.geteuid() == 0 and command in helper_mod.COMMANDS and not os.environ.get("HOMENODE_FORCE_SUBPROCESS_HELPER"):
            try:
                return helper_mod.COMMANDS[command](payload)
            except helper_mod.HelperError as exc:
                raise OpsError(exc.code, str(exc)) from None
            except ValueError as exc:
                raise OpsError(400, f"参数格式错误: {exc}") from None
            except OSError:
                raise OpsError(500, "本地文件操作失败，请检查磁盘和权限") from None

        if not self.helper_bin.exists():
            raise OpsError(503, "受限运维 helper 未部署")
        cmd = [str(self.helper_bin), command] if os.geteuid() == 0 else ["sudo", "-n", str(self.helper_bin), command]
        try:
            res = subprocess.run(
                cmd,
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise OpsError(504, f"运维操作 {command} 执行超时")
        except OSError as exc:
            raise OpsError(503, f"无法调用 helper: {exc.strerror or type(exc).__name__}")

        raw = (res.stdout or "").strip()
        if not raw:
            err = (res.stderr or "").strip()
            if "a password is required" in err.lower() or "sudo" in err.lower():
                raise OpsError(503, "受限提权策略未授权，请检查 /etc/sudoers.d/homeradar")
            raise OpsError(502, f"helper 无返回 ({res.returncode})")
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise OpsError(502, "helper 返回格式无效")
        if not parsed.get("ok"):
            raise OpsError(int(parsed.get("code") or 500), str(parsed.get("error") or "helper 操作失败"))
        return parsed.get("data") or {}


def loopback_json(url, method="GET", body=None, timeout=3):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(524288)
            result = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(result, dict):
                raise OpsError(502, "本地服务返回格式异常")
            return resp.status, result
    except HTTPError as err:
        err.close()
        raise OpsError(502, f"本地控制接口返回 {err.code}，请刷新核对服务状态") from None
    except (URLError, OSError, TimeoutError, ValueError):
        raise OpsError(502, "本地服务控制接口不可达")


class OpsCenter:
    def __init__(self, helper: HelperClient, coordinator, audit, governor, storage, services, events):
        self.helper = helper
        self.coordinator = coordinator
        self.audit = audit
        self.governor = governor
        self.storage = storage
        self.services = services
        self.events = events

    def _protected(self, force=False):
        if not force and self.services.protected_cache:
            return self.services.protected_cache
        try:
            data = self.helper.call("poll-protected", {"interface": "wlan0"}, timeout=8)
            self.services.protected_cache = data
            return data
        except OpsError:
            return self.services.protected_cache or {}

    def capabilities(self, secure_channel):
        prot = self.services.protected_cache or {}
        gov = self.governor.snapshot()
        policy = prot.get("policy") or {"custom_scripts_enabled": False}
        require_loopback = gov.get("config", {}).get("require_loopback_for_secrets", True)
        return {
            "helper_available": self.helper.available(),
            "secure_channel": secure_channel,
            "secrets_writable": secure_channel or not require_loopback,
            "custom_scripts_enabled": bool(policy.get("custom_scripts_enabled", False)),
            "resource_level": gov.get("level", "normal"),
            "disk_warn": gov.get("disk_warn", False),
            "disk_critical": gov.get("disk_critical", False),
            "singbox_present": bool((prot.get("singbox") or {}).get("present")),
            "picoclaw_present": bool((prot.get("picoclaw") or {}).get("present")),
            "checkin_present": bool((prot.get("checkin") or {}).get("present")),
        }

    def _require_secret_channel(self, secure_channel):
        gov = self.governor.snapshot()
        if gov.get("config", {}).get("require_loopback_for_secrets", True) and not secure_channel:
            raise OpsError(403, "敏感凭据、密钥或自定义脚本上传仅限通过 SSH 本地端口转发 (127.0.0.1) 操作")

    def _require_disk_safe(self):
        gov = self.governor.snapshot()
        if gov.get("disk_critical"):
            raise OpsError(507, "根分区剩余空间严重不足 (<128 MiB)，已拒绝需写配置的操作以保护设备数据")

    # ---------------- Automation & Check-in ----------------

    def automation_overview(self, refresh=False):
        prot = self._protected(force=refresh)
        sysd = prot.get("systemd") or {}
        unit_props = sysd.get("unit_props") or {}
        statuses = sysd.get("job_statuses") or {}
        managed = []
        for meta in (sysd.get("managed_jobs") or []):
            tid = meta["task_id"]
            tmr = unit_props.get(f"homeradar-job-{tid}.timer") or {}
            svc = unit_props.get(f"homeradar-job-{tid}.service") or {}
            st = statuses.get(tid) or {}
            running = service_busy(svc)
            result = st.get("status") or "never"
            if running:
                result = "running"
            elif svc.get("ActiveState") == "failed" or result == "running":
                result = "failed" if svc.get("ActiveState") == "failed" else "unknown"
            next_run = timer_time(tmr.get("NextElapseUSecRealtime")) if tmr.get("ActiveState") == "active" else None
            managed.append({
                **meta,
                "source": "homeradar",
                "readonly": False,
                "timer_active": tmr.get("ActiveState") == "active",
                "running": running,
                "last_status": result,
                "last_run_at": st.get("finished_at") or st.get("started_at"),
                "duration_ms": st.get("duration_ms"),
                "exit_code": st.get("exit_code"),
                "message_code": st.get("message_code"),
                "next_run_at": next_run,
            })

        # Read-only native systemd timers
        native_timers = []
        for tname, label, scope in (
            ("dailycheckin.timer", "每日自动签到", "approved_external"),
            ("sing-box-update.timer", "sing-box 订阅周更", "approved_external"),
            ("led-ctrl.timer", "LED 防光污染调度", "local"),
        ):
            prop = unit_props.get(tname) or {}
            if prop.get("LoadState") == "loaded":
                native_timers.append({
                    "task_id": tname,
                    "display_name": label,
                    "source": "systemd",
                    "readonly": True,
                    "enabled": prop.get("UnitFileState") == "enabled",
                    "timer_active": prop.get("ActiveState") == "active",
                    "next_run_at": timer_time(prop.get("NextElapseUSecRealtime")),
                    "last_trigger_at": timer_time(prop.get("LastTriggerUSec")),
                    "network_scope": scope,
                })

        checkin_prot = prot.get("checkin") or {}
        platforms = []
        for key, (label, _) in PLATFORMS.items():
            pcfg = (checkin_prot.get("platforms") or {}).get(key) or {}
            t_row = next((t for t in self.services.tasks if t["id"] == key), {})
            platforms.append({
                "id": key,
                "label": label,
                "enable": pcfg.get("enable"),
                "configured": pcfg.get("configured"),
                "proxy_set": pcfg.get("proxy_set"),
                "status": t_row.get("status", "unknown"),
                "last_run_at": t_row.get("last_run_at"),
                "next_run_at": t_row.get("next_run_at"),
            })

        return {
            "policy": prot.get("policy") or {"custom_scripts_enabled": False},
            "managed_jobs": managed,
            "native_timers": native_timers,
            "system_cron": sysd.get("system_cron") or [],
            "picoclaw_cron": (prot.get("picoclaw") or {}).get("cron_jobs") or [],
            "checkin": {
                "platforms": platforms,
                "notify": checkin_prot.get("notify") or {},
                "history": self.services.history[:30],
                "service_status": next((s for s in self.services.services if s["id"] == "dailycheckin"), None),
            },
            "runs": self.storage.recent_task_runs(30),
        }

    def save_job(self, body, secure_channel):
        self._require_disk_safe()
        if body.get("env_vars"):
            self._require_secret_channel(secure_channel)
        res = self.coordinator.run("job-save", lambda: self.helper.call("job-save", body, timeout=34))
        self.audit.record("job.save", body.get("task_id", ""), "ok", "loopback" if secure_channel else "lan",
                          f"schedule={res.get('job', {}).get('on_calendar')}")
        self.events.record("automation", "保存定时任务", f"{res.get('job', {}).get('display_name')} ({body.get('task_id')})")
        self._protected(force=True)
        return res

    def job_action(self, body, secure_channel):
        tid = body.get("task_id", "")
        act = body.get("action", "")
        res = self.coordinator.run(f"job-{act}", lambda: self.helper.call("job-action", body, timeout=12))
        self.audit.record(f"job.{act}", tid, "ok", "loopback" if secure_channel else "lan")
        self._protected(force=True)
        return res

    def job_delete(self, body, secure_channel):
        tid = body.get("task_id", "")
        res = self.coordinator.run("job-delete", lambda: self.helper.call("job-delete", body, timeout=20))
        self.audit.record("job.delete", tid, "ok", "loopback" if secure_channel else "lan")
        self._protected(force=True)
        return res

    def save_script(self, body, secure_channel):
        self._require_secret_channel(secure_channel)
        self._require_disk_safe()
        res = self.coordinator.run("script-save", lambda: self.helper.call("script-save", body, timeout=10))
        self.audit.record("script.save", body.get("name", ""), "ok", "loopback")
        return res

    def delete_script(self, body, secure_channel):
        self._require_secret_channel(secure_channel)
        res = self.coordinator.run("script-delete", lambda: self.helper.call("script-delete", body, timeout=10))
        self.audit.record("script.delete", body.get("name", ""), "ok", "loopback")
        return res

    def update_checkin(self, body, secure_channel):
        self._require_disk_safe()
        has_secrets = any(
            isinstance(v, dict) and (v.get("secret") or v.get("clear_secret"))
            for v in (body.get("platforms") or {}).values()
        ) or any(
            (body.get("notify") or {}).get(k)
            for k in ("pushplus_token", "serverchan_key", "clear_pushplus", "clear_serverchan")
        )
        if has_secrets:
            self._require_secret_channel(secure_channel)
        res = self.coordinator.run("checkin-update", lambda: self.helper.call("checkin-update", body, timeout=10))
        self.audit.record("checkin.config", "dailycheckin", "ok", "loopback" if secure_channel else "lan",
                          "updated secrets" if has_secrets else "updated toggles")
        self._protected(force=True)
        return res

    def run_checkin(self, secure_channel):
        res = self.coordinator.run("checkin-run", lambda: self.helper.call("checkin-run", {}, timeout=10))
        self.audit.record("checkin.run", "dailycheckin.service", "ok", "loopback" if secure_channel else "lan")
        self.events.record("automation", "手动触发每日签到", "已提交 dailycheckin.service 异步执行")
        return res

    # ---------------- sing-box Proxy Center ----------------

    def proxy_overview(self, refresh=False):
        prot = self._protected(force=refresh)
        sb = prot.get("singbox") or {}
        sysd = prot.get("systemd") or {}
        unit_props = sysd.get("unit_props") or {}
        sb_prop = unit_props.get("sing-box.service") or {}
        sub_prop = unit_props.get("sing-box-update.timer") or {}

        live_proxies = {}
        clash_reachable = False
        if self.helper.available() and (sb_prop.get("ActiveState") == "active" or not unit_props):
            try:
                _, data = loopback_json("http://127.0.0.1:9990/proxies", timeout=2)
                if isinstance(data.get("proxies"), dict):
                    live_proxies = {k:v for k,v in data["proxies"].items() if isinstance(v, dict)}
                    clash_reachable = True
            except OpsError:
                pass

        groups = []
        for g in (sb.get("groups") or []):
            tag = g["tag"]
            lp = live_proxies.get(tag) or {}
            members = lp.get("all") if isinstance(lp.get("all"), list) else []
            choices = [tag for tag in g.get("outbounds", []) if tag in members]
            selectable = (g.get("type") == "selector" and str(lp.get("type")).lower() == "selector"
                          and bool(lp.get("now")) and lp.get("now") in choices)
            groups.append({
                **g,
                "selectable": selectable,
                "choices": choices if selectable else [],
                "runtime_now": lp.get("now"),
                "persistence": "persisted_cache" if (sb.get("cache_file") or {}).get("enabled") and (sb.get("cache_file") or {}).get("store_selected") else "runtime_only",
            })

        nodes = []
        for n in (sb.get("nodes") or []):
            lp = live_proxies.get(n["tag"]) or {}
            hist = lp.get("history") or []
            last = hist[-1] if hist else None
            nodes.append({
                **n,
                "last_delay_ms": last.get("delay") if last else None,
                "last_tested_at": last.get("time") if last else None,
            })

        sb_svc = next((s for s in self.services.services if s["id"] == "singbox"), {})
        return {
            "service": {
                "status": unit_status(sb_prop) if sb_prop else sb_svc.get("status", "unknown"),
                "pid": sb_svc.get("pid"),
                "rss_mb": sb_svc.get("rss_mb"),
                "restarts": sb_svc.get("restarts"),
                "ports": sb_svc.get("ports") or [],
                "started_at": sb_prop.get("ExecMainStartTimestamp"),
            },
            "clash_reachable": clash_reachable,
            "sha256": sb.get("sha256"),
            "mtime": sb.get("mtime"),
            "inbounds": sb.get("inbounds") or [],
            "cache_file": sb.get("cache_file") or {},
            "groups": groups,
            "nodes": nodes,
            "subscription": {
                **(sb.get("subscription") or {}),
                "timer_active": sub_prop.get("ActiveState") == "active",
                "next_run_at": timer_time(sub_prop.get("NextElapseUSecRealtime")),
                "last_trigger_at": timer_time(sub_prop.get("LastTriggerUSec")),
            },
        }

    def proxy_select(self, body, secure_channel):
        if not self.helper.available():
            raise OpsError(403, "特权助手未启用")
        group, node = body.get("group"), body.get("node")
        if not all(isinstance(v, str) and v.strip() for v in (group, node)):
            raise OpsError(400, "请指定策略组和目标节点")

        def switch():
            before = self.proxy_overview(refresh=True)
            current = next((g for g in before["groups"] if g["tag"] == group), None)
            if not current or not current["selectable"] or node not in current["choices"]:
                raise OpsError(409, "策略组不可手动切换或成员已变化，请刷新")
            if current["runtime_now"] == node:
                return before
            if body.get("expected_now") is not None and body["expected_now"] != current["runtime_now"]:
                raise OpsError(409, "当前节点已变化，请刷新再选择")
            loopback_json(f"http://127.0.0.1:9990/proxies/{quote(group, safe='')}", method="PUT", body={"name": node}, timeout=4)
            after = self.proxy_overview(refresh=False)
            active = next((g.get("runtime_now") for g in after["groups"] if g["tag"] == group), None)
            confirmed = active == node
            self.audit.record("proxy.select", group, "ok" if confirmed else "unconfirmed",
                              "loopback" if secure_channel else "lan", f"-> {node}")
            if confirmed:
                self.events.record("service", "sing-box 切换节点", f"{group} → {node}")
            return after

        return self.coordinator.run("proxy-select", switch)

    def proxy_delay(self, body, secure_channel):
        if not self.helper.available():
            raise OpsError(403, "特权助手未启用")
        target = str(body.get("target", "")).strip()
        url = str(body.get("url") or "http://cp.cloudflare.com/generate_204").strip()
        timeout_ms = max(1000, min(8000, int(body.get("timeout_ms", 4000))))
        if not target:
            raise OpsError(400, "请指定待测速节点")
        if url not in ALLOWED_DELAY_URLS:
            raise OpsError(400, "测速目标 URL 不在受控白名单中")
        qs = urlencode({"timeout": timeout_ms, "url": url})
        _, data = loopback_json(f"http://127.0.0.1:9990/proxies/{quote(target, safe='')}/delay?{qs}", timeout=timeout_ms / 1000 + 2)
        self.audit.record("proxy.delay", target, "ok", "loopback" if secure_channel else "lan", f"delay={data.get('delay')}ms")
        return {"target": target, "delay_ms": data.get("delay"), "tested_at": timestamp()}

    def _check_node_channel(self, body, secure_channel):
        has_secrets = any(
            isinstance(op, dict) and isinstance(op.get("node"), dict) and (op["node"].get("uuid") or op["node"].get("password"))
            for op in (body.get("operations") or [])
        )
        if has_secrets:
            self._require_secret_channel(secure_channel)

    def proxy_preview(self, body, secure_channel=False):
        self._check_node_channel(body, secure_channel)
        return self.helper.call("singbox-preview", body, timeout=15)

    def proxy_apply(self, body, secure_channel):
        self._require_disk_safe()
        self._check_node_channel(body, secure_channel)
        res = self.coordinator.run("singbox-apply", lambda: self.helper.call("singbox-apply", body, timeout=50))
        self.audit.record("proxy.apply", "sing-box", "ok", "loopback" if secure_channel else "lan", "; ".join(res.get("diff") or [])[:150])
        self.events.record("service", "更新 sing-box 配置", "; ".join(res.get("diff") or ["配置已应用"]))
        self._protected(force=True)
        return res

    def proxy_subscription_run(self, secure_channel):
        res = self.coordinator.run("singbox-sub-run", lambda: self.helper.call("singbox-sub-run", {}, timeout=10))
        self.audit.record("proxy.subscription", "sing-box-update.service", "ok", "loopback" if secure_channel else "lan")
        self.events.record("service", "手动触发订阅更新", "已提交 sing-box-update.service 异步执行")
        return res

    # ---------------- PicoClaw Agent ----------------

    def agent_overview(self, refresh=False):
        prot = self._protected(force=refresh)
        pc = prot.get("picoclaw") or {}
        sysd = prot.get("systemd") or {}
        prop = (sysd.get("unit_props") or {}).get("picoclaw.service") or {}
        svc_row = next((s for s in self.services.services if s["id"] == "picoclaw"), {})
        gw_health = None
        if prop.get("ActiveState") == "active" or not prop:
            try:
                _, health = loopback_json("http://127.0.0.1:18790/health", timeout=2)
                gw_health = {"status": health.get("status") if health.get("status") in ("ok", "healthy", "error") else "unknown"}
            except OpsError:
                pass
        return {
            "service": {
                "status": unit_status(prop) if prop else svc_row.get("status", "unknown"),
                "pid": svc_row.get("pid"),
                "rss_mb": svc_row.get("rss_mb"),
                "restarts": svc_row.get("restarts"),
                "telegram_status": svc_row.get("telegram_status"),
                "telegram_success_at": svc_row.get("telegram_success_at"),
                "telegram_error_at": svc_row.get("telegram_error_at"),
                "gateway_health": gw_health,
            },
            **pc,
        }

    def agent_apply(self, body, secure_channel):
        self._require_disk_safe()
        if body.get("env_secrets"):
            self._require_secret_channel(secure_channel)
        res = self.coordinator.run("picoclaw-apply", lambda: self.helper.call("picoclaw-apply", body, timeout=45))
        self.audit.record("agent.config", "picoclaw", "ok", "loopback" if secure_channel else "lan", "; ".join(res.get("diff") or [])[:150])
        self.events.record("service", "更新 PicoClaw 配置", "; ".join(res.get("diff") or ["配置已更新"]))
        self._protected(force=True)
        return res

    def agent_ws_write(self, body, secure_channel):
        self._require_disk_safe()
        if str(body.get("path", "")).startswith("skill-staging/"):
            self._require_secret_channel(secure_channel)
        res = self.coordinator.run("picoclaw-ws", lambda: self.helper.call("picoclaw-ws-write", body, timeout=10))
        self.audit.record("agent.workspace", body.get("path", ""), "ok", "loopback" if secure_channel else "lan")
        self._protected(force=True)
        return res

    def agent_cron_action(self, body, secure_channel):
        res = self.coordinator.run("picoclaw-cron", lambda: self.helper.call("picoclaw-cron-action", body, timeout=12))
        self.audit.record(f"agent.cron.{body.get('action')}", body.get("name") or body.get("job_id") or "", "ok", "loopback" if secure_channel else "lan")
        self._protected(force=True)
        return res

    # ---------------- Services, LED, System ----------------

    def services_list(self, refresh=False):
        prot = self._protected(force=refresh)
        unit_props = (prot.get("systemd") or {}).get("unit_props") or {}
        specs = [
            ("sing-box.service", "sing-box 代理内核", ["start", "stop", "restart", "enable", "disable"], False),
            ("picoclaw.service", "PicoClaw AI 助手", ["start", "stop", "restart", "enable", "disable"], False),
            ("dailycheckin.timer", "每日签到定时器", ["start", "stop", "restart", "enable", "disable"], False),
            ("sing-box-update.timer", "订阅周更定时器", ["start", "stop", "restart", "enable", "disable"], False),
            ("led-ctrl.timer", "LED 昼夜切换定时器", ["start", "stop", "restart", "enable", "disable"], False),
            ("homeradar.service", "HomeRadar 运维面板", ["restart"], True),
            ("ssh.service", "OpenSSH 远程通道", [], True),
            ("NetworkManager.service", "NetworkManager 网络管理", [], True),
            ("dnsmasq.service", "dnsmasq 本机 DNS/DHCP", [], True),
        ]
        rows = []
        for unit, label, actions, critical in specs:
            p = unit_props.get(unit) or {}
            rss = p.get("MemoryCurrent")
            rss_mb = round(int(rss) / (1024 ** 2), 1) if rss and rss.isdigit() and int(rss) < 2**60 else None
            rows.append({
                "unit": unit,
                "label": label,
                "active_state": "missing" if p.get("LoadState") == "not-found" else p.get("ActiveState", "unknown"),
                "sub_state": p.get("SubState"),
                "enabled_state": p.get("UnitFileState", "unknown"),
                "pid": int(p["MainPID"]) if (p.get("MainPID") or "").isdigit() and int(p["MainPID"]) > 0 else None,
                "rss_mb": rss_mb,
                "restarts": int(p["NRestarts"]) if (p.get("NRestarts") or "").isdigit() else None,
                "started_at": p.get("ExecMainStartTimestamp"),
                "next_run_at": timer_time(p.get("NextElapseUSecRealtime")),
                "allowed_actions": actions if p.get("LoadState") == "loaded" and p.get("ActiveState") in {"active", "inactive", "failed"} else [],
                "critical": critical,
            })
        return {"services": rows, "checked_at": timestamp()}

    def service_action(self, body, secure_channel):
        unit = body.get("unit", "")
        action = body.get("action", "")
        res = self.coordinator.run(f"svc-{action}", lambda: self.helper.call("service-action", body, timeout=18))
        self.audit.record(f"service.{action}", unit, "ok", "loopback" if secure_channel else "lan")
        self.events.record("service", f"服务操作: {unit}", f"管理员执行 {action}")
        self._protected(force=True)
        return res

    def led_action(self, body, secure_channel):
        res = self.coordinator.run("led-action", lambda: self.helper.call("led-action", body, timeout=8))
        self.audit.record("led.mode", body.get("mode", ""), "ok", "loopback" if secure_channel else "lan")
        return res

    def system_overview(self):
        gov = self.governor.snapshot()
        budget_mb = gov.get("config", {}).get("storage_budget_mb", 64)
        usage = self.storage.storage_usage(
            budget_mb=budget_mb,
            extra_paths=BUDGET_PATHS,
        )
        try:
            backups = self.helper.call("backup-list", {}, timeout=6)
        except OpsError:
            backups = {"backups": [], "total_bytes": 0, "budget_bytes": 8 * 1024 * 1024}
        return {
            "governor": gov,
            "storage": usage,
            "backups": backups,
            "audit": self.audit.recent(60),
            "operations": self.coordinator.status(),
            "policy": (self.services.protected_cache or {}).get("policy") or {"custom_scripts_enabled": False},
        }
