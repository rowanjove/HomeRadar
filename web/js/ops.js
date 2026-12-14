import { request, setCsrfToken, unpack } from './api.js?v=2.1.0-rc.3';
import { badge, bytes, empty, escape, icon, measure, panel, shown, time } from './ui.js?v=2.1.0-rc.3';

// Pure-JS SHA-256 & HMAC-SHA256 so LAN HTTP sessions work without crypto.subtle
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const rotr = (n, x) => (x >>> n) | (x << (32 - n));

function sha256Bytes(bytesArr) {
  const len = bytesArr.length;
  const withOne = len + 1;
  const padLen = Math.ceil((withOne + 8) / 64) * 64;
  const buf = new Uint8Array(padLen);
  buf.set(bytesArr);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 4, (len * 8) >>> 0, false);
  dv.setUint32(padLen - 8, Math.floor((len * 8) / 0x100000000), false);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64);
  for (let i = 0; i < padLen; i += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(7, W[t - 15]) ^ rotr(18, W[t - 15]) ^ (W[t - 15] >>> 3);
      const s1 = rotr(17, W[t - 2]) ^ rotr(19, W[t - 2]) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[t] + W[t]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i], false);
  return out;
}

export function hmacSha256Hex(keyStr, msgStr) {
  const enc = new TextEncoder();
  let key = enc.encode(keyStr);
  if (key.length > 64) key = sha256Bytes(key);
  const ipad = new Uint8Array(64).fill(0x36);
  const opad = new Uint8Array(64).fill(0x5c);
  for (let i = 0; i < key.length; i++) { ipad[i] ^= key[i]; opad[i] ^= key[i]; }
  const msg = enc.encode(msgStr);
  const inner = new Uint8Array(64 + msg.length);
  inner.set(ipad); inner.set(msg, 64);
  const ih = sha256Bytes(inner);
  const outer = new Uint8Array(96);
  outer.set(opad); outer.set(ih, 64);
  return Array.from(sha256Bytes(outer), b => b.toString(16).padStart(2, '0')).join('');
}

export async function unlockManagement(key) {
  const ch = unpack(await request('/api/auth/challenge'));
  if (!ch.nonce) throw new Error('未取得登录挑战，请刷新后重试');
  const body = { nonce: ch.nonce, hmac: hmacSha256Hex(key, ch.nonce) };
  const res = await request('/api/auth', { method: 'POST', body });
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

const opsCache = {};
const previews = new WeakMap();
function resetPreview(form) {
  previews.delete(form);
  form.querySelector('#node-preview-box').replaceChildren();
  form.querySelector('[type=submit]').textContent = '校验并预览差异';
}
const scopeLabel = { local: '仅本机', approved_external: '已授权联网', unknown: '未知联网' };

function lockNotice(ctx) {
  return `<section class="panel"><div class="panel-body"><div class="empty">
    <strong>需要解锁管理会话</strong>
    <span>当前管理接口受密钥保护。请先在右上角或设置中通过 HMAC 挑战验证解锁。</span>
    <div class="button-row mesh-center"><button type="button" class="button primary" data-settings>${icon('lock')}前往解锁</button></div>
  </div></div></section>`;
}

function channelBanner(caps) {
  if (!caps || caps.secrets_writable) return '';
  return `<div class="notice"><span class="notice-icon">${icon('lock')}</span>
    <span>当前通过局域网 HTTP 访问：可执行节点切换、任务启停与服务控制；提交密钥、Cookie 或上传自定义脚本需使用 SSH 本地转发 (<code class="mono">127.0.0.1</code>)。</span></div>`;
}

// ---------------- Automation View ----------------

async function renderAutomation(root, ctx, force = false) {
  if (!ctx.bootstrap?.authenticated) { root.innerHTML = lockNotice(ctx); return; }
  const snapshot = unpack(await request('/api/v2/automation/overview' + (force ? '?refresh=1' : '')));
  if (!ctx.current()) return;
  opsCache.automation = snapshot;
  const d = opsCache.automation;
  const caps = ctx.bootstrap?.capabilities || {};
  const managed = d.managed_jobs || [];
  const nativeTimers = d.native_timers || [];
  const platforms = d.checkin?.platforms || [];

  root.innerHTML = `${channelBanner(caps)}
    <div class="ops-stack">
      ${panel('ops-jobs', '定时任务',
        '任务由 systemd 独立调度，面板停止后仍可运行。',
        `<div class="panel-body">
          ${managed.length ? `<div class="ops-table">
            <div class="ops-head jobs"><span>任务</span><span>计划 / 下次执行</span><span>上次结果</span><span>策略</span><span>操作</span></div>
            ${managed.map(j => `<div class="ops-row jobs">
              <div><strong>${escape(j.display_name)}</strong><small class="mono">${escape(j.task_id)} · ${escape(j.script_name)}</small></div>
              <div><code class="mono">${escape(j.on_calendar)}</code><small class="mono">下次: ${time(j.next_run_at, true)}</small></div>
              <div>${badge(j.running ? 'running' : j.last_status)}<small class="mono">${j.last_run_at ? time(j.last_run_at, true) : '暂无'} ${Number.isFinite(j.duration_ms) ? `· ${j.duration_ms}ms` : ''}</small></div>
              <div><small>${scopeLabel[j.network_scope] || '未知'} · ${j.memory_max_mb}M</small><small class="mono">hrjob · ${j.timer_active ? '已启用' : '已暂停'}</small></div>
              <div class="ops-actions">
                <button type="button" class="button" data-job-act="run" data-id="${escape(j.task_id)}" ${j.running ? 'disabled' : ''}>${j.running ? '运行中' : '运行'}</button>
                <button type="button" class="button" data-job-act="${j.timer_active ? 'disable' : 'enable'}" data-id="${escape(j.task_id)}">${j.timer_active ? '暂停' : '启用'}</button>
                <button type="button" class="button" data-job-edit="${escape(j.task_id)}">编辑</button>
                <button type="button" class="button" data-job-logs="${escape(j.task_id)}">日志</button>
                <button type="button" class="button danger" data-job-del="${escape(j.task_id)}">删除</button>
              </div>
            </div>`).join('')}
          </div>` : empty('尚无受管定时任务', caps.custom_scripts_enabled ? '点击「新建任务」创建低权限 systemd 定时任务。' : '请先在系统设置中开启自定义脚本策略，或点击「脚本库」查看已有脚本。')}
        </div>`,
        `<div class="head-actions">
          <button type="button" class="button" data-ops-scripts>脚本库</button>
          <button type="button" class="button primary" data-job-new ${d.policy?.custom_scripts_enabled ? '' : 'disabled title="请先在系统设置中允许创建任务"'}>${icon('plus')}新建任务</button>
        </div>`)}

      ${panel('ops-checkin', '每日多平台自动签到',
        '按平台管理签到开关和凭据，已保存的凭据不会回显。',
        `<div class="panel-body">
          <div class="ops-table">
            <div class="ops-head checkin"><span>平台</span><span>启用状态</span><span>凭据状态</span><span>最近结果</span><span>操作</span></div>
            ${platforms.map(p => `<div class="ops-row checkin">
              <strong>${escape(p.label)}</strong>
              <span>${badge(p.enable ? 'online' : 'stopped', p.enable ? '已启用' : '已停用')}</span>
              <span>${p.configured ? '<span class="mesh-pill ok">已配置</span>' : '<span class="mesh-pill warn">未配置</span>'}</span>
              <div>${badge(p.status)}<small class="mono">${p.last_run_at ? time(p.last_run_at, true) : '—'}</small></div>
              <div class="ops-actions">
                <button type="button" class="button" data-checkin-toggle="${escape(p.id)}" data-enable="${p.enable ? '0' : '1'}">${p.enable ? '停用' : '启用'}</button>
                <button type="button" class="button" data-checkin-secret="${escape(p.id)}" ${caps.secrets_writable ? '' : 'disabled title="需通过 SSH 转发 127.0.0.1 修改凭据"'}>更新凭据</button>
              </div>
            </div>`).join('')}
          </div>
          <p class="resource-note">PushPlus 微信推送：${d.checkin?.notify?.pushplus_configured ? '已配置' : '未配置'} · 下次计划：${time(d.checkin?.service_status?.next_run_at, true)}</p>
        </div>`,
        `<div class="head-actions">
          <button type="button" class="button" data-history>执行历史</button>
          <button type="button" class="button primary" data-checkin-run>${icon('play')}立即签到</button>
        </div>`)}

      ${panel('ops-native-timers', '系统计划任务',
        '仅查看 systemd、Cron 和 PicoClaw 的现有计划。',
        `<div class="panel-body">
          <div class="ops-table">
            ${!nativeTimers.length && !d.system_cron?.length && !d.picoclaw_cron?.length ? empty('尚未发现系统计划任务') : ''}
            <div class="ops-head native" ${!nativeTimers.length && !d.system_cron?.length && !d.picoclaw_cron?.length ? 'hidden' : ''}><span>来源 / 名称</span><span>状态</span><span>上次触发</span><span>下次计划</span></div>
            ${nativeTimers.map(t => `<div class="ops-row native">
              <div><strong>${escape(t.display_name)}</strong><small class="mono">${escape(t.task_id)} · systemd</small></div>
              <span>${badge(t.timer_active ? 'running' : 'stopped', t.timer_active ? '活跃' : '未激活')}</span>
              <span class="mono">${time(t.last_trigger_at, true)}</span>
              <span class="mono">${time(t.next_run_at, true)}</span>
            </div>`).join('')}
            ${(d.system_cron || []).map(c => `<div class="ops-row native">
              <div><strong>${escape(c.name)}</strong><small class="mono">${escape(c.source)} · 只读</small></div>
              <span><span class="mesh-pill observe">系统 Cron</span></span><span>—</span><span>—</span>
            </div>`).join('')}
            ${(d.picoclaw_cron || []).map(c => `<div class="ops-row native">
              <div><strong>${escape(c.name || c.id)}</strong><small class="mono">PicoClaw Agent</small></div>
              <span>${badge(c.enabled === false ? 'stopped' : 'running')}</span><span>—</span><span class="mono">${escape(c.schedule || '')}</span>
            </div>`).join('')}
          </div>
        </div>`)}
    </div>`;
}

// ---------------- Proxy (sing-box) View ----------------

async function renderProxy(root, ctx, force = false) {
  if (!ctx.bootstrap?.authenticated) { root.innerHTML = lockNotice(ctx); return; }
  const snapshot = unpack(await request('/api/v2/proxy/overview' + (force ? '?refresh=1' : '')));
  if (!ctx.current()) return;
  opsCache.proxy = snapshot;
  const d = opsCache.proxy;
  const caps = ctx.bootstrap?.capabilities || {};
  const svc = d.service || {};
  const groups = (d.groups || []).filter(g => g.tag !== 'GLOBAL');
  const nodes = d.nodes || [];

  root.innerHTML = `${channelBanner(caps)}
    <div class="ops-stack">
      ${panel('ops-proxy-status', '运行状态与策略组',
        `Clash API ${d.clash_reachable ? '已连通 (127.0.0.1:9990)' : '不可达'} · ${d.cache_file?.enabled && d.cache_file?.store_selected ? '配置已启用选中项缓存' : '未确认重启后保留选择'}`,
        `<div class="panel-body">
          <div class="ops-kv-bar">
            <span>服务状态：${badge(svc.status)}</span>
            <span>内存：<strong class="mono">${svc.rss_mb ?? '—'} MiB</strong></span>
            <span>节点数：<strong class="mono">${nodes.length}</strong></span>
            <span>周更计划：<strong class="mono">${time(d.subscription?.next_run_at, true)}</strong></span>
          </div>
          <div class="mesh-nodes">
            ${groups.map(g => `<div class="mesh-node-card">
              <div class="mesh-node-head">
                <div><strong>${escape(g.tag)}</strong><small>${g.type === 'selector' ? '手动策略组' : '自动测速组'}</small></div>
                <span class="mesh-pill ${g.persistence === 'persisted_cache' ? 'ok' : 'observe'}">${g.persistence === 'persisted_cache' ? '已配置缓存' : '运行时'}</span>
              </div>
              <div class="mesh-node-meta">
                <span>当前生效：<strong class="mono">${shown(g.runtime_now)}</strong></span>
                <span>配置默认：<strong class="mono">${shown(g.default)}</strong></span>
                ${g.type === 'selector' && !g.selectable ? '<small>无法确认运行中的策略组或成员，暂不可切换</small>' : ''}
                ${g.type === 'selector' && g.selectable ? `<div class="ops-inline-select">
                  <select data-proxy-select="${escape(g.tag)}" data-current="${escape(g.runtime_now)}" aria-label="选择 ${escape(g.tag)} 节点" ${d.clash_reachable ? '' : 'disabled'}>
                    ${(g.choices || []).map(o => `<option value="${escape(o)}"${o === g.runtime_now ? ' selected' : ''}>${escape(o)}</option>`).join('')}
                  </select>
                </div>` : ''}
              </div>
            </div>`).join('')}
          </div>
        </div>`,
        `<div class="head-actions">
          <button type="button" class="button" data-proxy-logs>查看日志</button>
          <button type="button" class="button" data-proxy-sub-run>更新订阅</button>
          <button type="button" class="button primary" data-proxy-add-node ${caps.secrets_writable ? '' : 'disabled title="需使用 SSH 本地转发新增节点"'}>${icon('plus')}新增节点</button>
        </div>`)}

      ${panel('ops-proxy-nodes', '出站节点',
        '保存前校验配置并自动备份，凭据不回显。',
        `<div class="panel-body">
          ${nodes.length ? `<div class="ops-table">
            <div class="ops-head nodes"><span>节点标签</span><span>协议 / 地址</span><span>TLS / Reality</span><span>最近延迟</span><span>操作</span></div>
            ${nodes.map(n => `<div class="ops-row nodes">
              <strong>${escape(n.tag)}</strong>
              <div><span class="mesh-pill observe">${escape(n.type)}</span> <code class="mono">${escape(n.server)}:${n.server_port}</code></div>
              <span>${n.reality_enabled ? 'Reality' : n.tls_enabled ? 'TLS' : '明文'}${n.sni ? ` · ${escape(n.sni)}` : ''}</span>
              <span class="mono">${n.last_delay_ms ? `${n.last_delay_ms} ms` : '—'}</span>
              <div class="ops-actions">
                <button type="button" class="button" data-proxy-delay="${escape(n.tag)}" ${d.clash_reachable ? '' : 'disabled'}>测延迟</button>
                <button type="button" class="button" data-proxy-edit="${escape(n.tag)}">编辑</button>
                <button type="button" class="button danger" data-proxy-del="${escape(n.tag)}">删除</button>
              </div>
            </div>`).join('')}
          </div>` : empty('未发现受支持出站节点')}
        </div>`)}
    </div>`;
}

// ---------------- Agent (PicoClaw) View ----------------

async function renderAgent(root, ctx, force = false) {
  if (!ctx.bootstrap?.authenticated) { root.innerHTML = lockNotice(ctx); return; }
  const snapshot = unpack(await request('/api/v2/agent/overview' + (force ? '?refresh=1' : '')));
  if (!ctx.current()) return;
  opsCache.agent = snapshot;
  const d = opsCache.agent;
  const caps = ctx.bootstrap?.capabilities || {};
  const svc = d.service || {};
  const def = d.defaults || {};
  const tg = d.telegram || {};

  root.innerHTML = `${channelBanner(caps)}
    <div class="ops-stack">
      ${panel('ops-agent-cfg', 'PicoClaw 智能体与模型参数',
        `版本 ${shown(d.build_info?.version)} · 网关端口 ${shown(d.gateway?.port)}`,
        `<div class="panel-body">
          <div class="ops-kv-bar">
            <span>服务状态：${badge(svc.status)}</span>
            <span>Telegram：${badge(tg.enabled ? (svc.telegram_status || 'unknown') : 'stopped')}</span>
            <span>内存：<strong class="mono">${svc.rss_mb ?? '—'} MiB</strong></span>
            <span>沙箱：<strong class="mono">${def.restrict_to_workspace ? '仅工作区' : '未确认工作区限制'}</strong></span>
          </div>
          <form method="post" data-ops-form id="agent-cfg-form" class="edit-form" data-sha="${escape(d.sha256 || '')}">
            <div class="mesh-config-grid">
              <label>默认模型<select name="model_name">${(d.models || []).map(m =>
                `<option value="${escape(m.model_name)}"${m.model_name === def.model_name ? ' selected' : ''}>${escape(m.model_name)} (${escape(m.provider)})${m.api_key_set ? ' ✓' : ''}</option>`).join('')}</select></label>
              <label>最大输出 Tokens<input type="number" name="max_tokens" min="256" max="32768" value="${def.max_tokens ?? 3072}"></label>
              <label>工具调用轮次上限<input type="number" name="max_tool_iterations" min="1" max="30" value="${def.max_tool_iterations ?? 15}"></label>
              <label>上下文窗口<input type="number" name="context_window" min="4096" max="262144" value="${def.context_window ?? 65536}"></label>
              <label>心跳周期 (分钟)<input type="number" name="heartbeat_interval" min="5" max="1440" value="${def.heartbeat_interval ?? 30}"></label>
              <label>Telegram 开关<select name="tg_enabled"><option value="1"${tg.enabled ? ' selected' : ''}>启用</option><option value="0"${!tg.enabled ? ' selected' : ''}>停用</option></select></label>
            </div>
            ${caps.secrets_writable ? `<label>更新 Gemini API Key（留空保持不变，仅写不回显）<input type="password" name="gemini_key" autocomplete="off" placeholder="留空不修改"></label>` : ''}
            <label class="ops-check"><input type="checkbox" name="restart" ${svc.status === 'running' ? '' : 'disabled'}> ${svc.status === 'running' ? '保存后重启 PicoClaw 服务生效' : '未确认服务运行，仅保存配置'}</label>
            <div class="button-row"><button type="submit" class="button primary">保存配置</button></div>
          </form>
        </div>`,
        '<div class="head-actions"><button type="button" class="button" data-agent-logs>查看日志</button></div>')}

      ${panel('ops-agent-ws', '受限工作区文件与 Agent 定时任务',
        '仅允许读写 AGENTS.md、HEARTBEAT.md、memory/* 及技能审核暂存区，严禁修改系统或执行提权。',
        `<div class="panel-body">
          <div class="ops-table">
            <div class="ops-head ws"><span>文件</span><span>大小</span><span>更新时间</span><span>操作</span></div>
            ${(d.workspace_files || []).map(f => `<div class="ops-row ws">
              <strong class="mono">${escape(f.path)}</strong>
              <span class="mono">${bytes(f.size_bytes)}</span>
              <span class="mono">${time(f.mtime, true)}</span>
              <div class="ops-actions"><button type="button" class="button" data-ws-edit="${escape(f.path)}">编辑</button></div>
            </div>`).join('')}
          </div>
          <div class="ops-subblock">
            <div class="nearby-toolbar"><strong>PicoClaw 原生定时任务 (${(d.cron_jobs || []).length})</strong>
              <button type="button" class="button" data-agent-cron-add>${icon('plus')}新增 Agent 任务</button></div>
            ${(d.cron_jobs || []).length ? `<div class="ops-table">${d.cron_jobs.map(c => `<div class="ops-row ws">
              <div><strong>${escape(c.name || c.id)}</strong><small class="mono">${escape(c.schedule || '')}</small></div>
              <span>${badge(c.enabled === false ? 'stopped' : 'running')}</span>
              <span></span>
              <div class="ops-actions">
                <button type="button" class="button" data-agent-cron-act="${c.enabled === false ? 'enable' : 'disable'}" data-id="${escape(c.id)}">${c.enabled === false ? '启用' : '停用'}</button>
                <button type="button" class="button danger" data-agent-cron-act="remove" data-id="${escape(c.id)}">删除</button>
              </div>
            </div>`).join('')}</div>` : '<p class="hint">暂无 PicoClaw 原生定时任务。</p>'}
          </div>
        </div>`)}
    </div>`;
}

// ---------------- Services Control Panel ----------------

async function renderServicesOps(root, ctx, force = false) {
  if (!ctx.bootstrap?.authenticated) return '';
  const snapshot = unpack(await request('/api/v2/services/list' + (force ? '?refresh=1' : '')));
  if (!ctx.current()) return;
  opsCache.services = snapshot;
  const rows = opsCache.services?.services || [];
  return panel('ops-services-ctrl', '受控系统服务与 LED 管理',
    '关键通信服务 (SSH / NetworkManager / dnsmasq) 强制只读；面板重启采用异步延迟执行。',
    `<div class="panel-body">
      <div class="ops-table">
        <div class="ops-head svcs"><span>服务单元</span><span>状态 / 自启</span><span>资源</span><span>操作</span></div>
        ${rows.map(s => `<div class="ops-row svcs">
          <div><strong>${escape(s.label)}</strong><small class="mono">${escape(s.unit)} ${s.pid ? `· PID ${s.pid}` : ''}</small></div>
          <div>${badge(({active:'running',failed:'error',inactive:'stopped',activating:'slow',deactivating:'slow'})[s.active_state] || 'unknown',
            ({active:'运行中',failed:'失败',inactive:'已停止',activating:'启动中',deactivating:'停止中',missing:'未安装',reloading:'重新加载中'})[s.active_state] || '未知')}
            <small>${({enabled:'开机自启',disabled:'未自启',static:'由依赖启动',masked:'已屏蔽'})[s.enabled_state] || '自启状态未知'}</small></div>
          <div><span class="mono">${s.rss_mb != null ? `${s.rss_mb} MiB` : '—'}</span>
            ${s.restarts ? `<small class="mono">重启 ${s.restarts} 次</small>` : ''}</div>
          <div class="ops-actions">
            ${s.allowed_actions.includes('start') && s.active_state !== 'active' ? `<button type="button" class="button" data-svc-act="start" data-unit="${escape(s.unit)}">启动</button>` : ''}
            ${s.allowed_actions.includes('restart') ? `<button type="button" class="button" data-svc-act="restart" data-unit="${escape(s.unit)}">重启</button>` : ''}
            ${s.allowed_actions.includes('stop') && s.active_state === 'active' ? `<button type="button" class="button danger" data-svc-act="stop" data-unit="${escape(s.unit)}">停止</button>` : ''}
            <button type="button" class="button" data-svc-logs="${escape(s.unit)}">日志</button>
          </div>
        </div>`).join('')}
      </div>
      <div class="ops-subblock">
        <div class="nearby-toolbar"><strong>兼容设备三色 LED 模式切换</strong>
          <div class="head-actions">
            <button type="button" class="button" data-led="auto">自动(昼夜)</button>
            <button type="button" class="button" data-led="day">日间温和</button>
            <button type="button" class="button" data-led="off">全黑静默</button>
            <button type="button" class="button" data-led="full">出厂闪烁</button>
          </div></div>
      </div>
    </div>`);
}

// ---------------- System Governance & Backups View ----------------

async function renderSystemOps(root, ctx, force = false) {
  if (!ctx.bootstrap?.authenticated) { root.innerHTML = lockNotice(ctx); return; }
  const snapshot = unpack(await request('/api/v2/system/overview'));
  if (!ctx.current()) return;
  opsCache.system = snapshot;
  const d = opsCache.system;
  const gov = d.governor || {};
  const gcfg = gov.config || {};
  const st = d.storage || {};
  const caps = ctx.bootstrap?.capabilities || {};
  const baks = d.backups?.backups || [];
  const audit = d.audit || [];

  root.innerHTML = `${channelBanner(caps)}
    <div class="ops-stack">
      ${panel('ops-gov', '三级资源自适应降级与安全策略',
        `当前状态：${gov.level === 'normal' ? '正常' : gov.level === 'throttled' ? '节制降级' : '保守降级'} · 本机可用内存 ${gov.mem_available_mb ?? '—'} MiB · 磁盘可用 ${gov.disk_avail_mb ?? '—'} MiB`,
        `<div class="panel-body">
          ${(gov.reasons || []).length ? `<p class="hint">触发原因：${gov.reasons.map(escape).join('；')}</p>` : ''}
          ${gov.level !== 'normal' ? `<p class="hint">已暂停设备扫描${gov.level === 'conservative' ? '与时序写入' : ''}，资源恢复稳定后自动继续。</p>` : ''}
          ${Object.keys(gov.skipped_counts || {}).length ? `<p class="resource-note">本次运行已跳过 · ${Object.entries(gov.skipped_counts).map(([key, n]) =>
            `${({manual_scan:'手动扫描',arp:'自动扫描',persist:'时序写入',history_budget:'历史超预算'})[key] || escape(key)} ${shown(n)} 次`).join(' · ')}</p>` : ''}
          <form method="post" data-ops-form id="gov-form" class="edit-form">
            <div class="mesh-config-grid">
              <label>节制内存阈值 (MiB)<input type="number" name="throttle_mem_mb" min="64" max="220" value="${gcfg.throttle_mem_mb ?? 100}"></label>
              <label>保守内存阈值 (MiB)<input type="number" name="conservative_mem_mb" min="32" max="140" value="${gcfg.conservative_mem_mb ?? 60}"></label>
              <label>存储预警阈值 (MiB)<input type="number" name="disk_warn_mb" min="128" max="1024" value="${gcfg.disk_warn_mb ?? 256}"></label>
              <label>存储软预算 (MiB)<input type="number" name="storage_budget_mb" min="16" max="256" value="${gcfg.storage_budget_mb ?? 64}"></label>
            </div>
            ${caps.secure_channel ? `<div class="check-list">
              <label class="ops-check"><input type="checkbox" name="custom_scripts_enabled"${d.policy?.custom_scripts_enabled ? ' checked' : ''}> 开启自定义脚本上传与任务创建 (hrjob)</label>
              <label class="ops-check"><input type="checkbox" name="require_loopback_for_secrets"${gcfg.require_loopback_for_secrets !== false ? ' checked' : ''}> 仅允许通过 SSH 转发写入凭据和脚本</label>
            </div>` : '<p class="hint">策略开关（如开启自定义脚本）仅限在 SSH 本地转发窗口操作。</p>'}
            <div class="button-row"><button type="submit" class="button primary">保存治理策略</button></div>
          </form>
        </div>`)}

      ${panel('ops-storage', '存储预算与配置备份恢复',
        `当前总占用 ${bytes(st.total_bytes)} / 软预算 ${bytes(st.budget_bytes)} ${st.over_budget ? '（超出软预算，暂停新增时序数据，每 5 分钟复查）' : ''}`,
        `<div class="panel-body">
          <div class="ops-kv-bar">
            <span>SQLite (含 WAL)：<strong class="mono">${bytes(st.breakdown?.sqlite_bytes)}</strong></span>
            <span>活动事件：<strong class="mono">${bytes(st.breakdown?.events_bytes)}</strong></span>
            <span>设备库：<strong class="mono">${bytes(st.breakdown?.devices_bytes)}</strong></span>
            <span>配置备份：<strong class="mono">${bytes(d.backups?.total_bytes)}</strong></span>
          </div>
          <div class="ops-subblock">
            <div class="nearby-toolbar"><strong>配置文件快照备份 (${baks.length})</strong>
              <div class="head-actions">
                <button type="button" class="button" data-bak-create="sing-box">备份 sing-box</button>
                <button type="button" class="button" data-bak-create="picoclaw">备份 PicoClaw</button>
                <button type="button" class="button" data-bak-create="dailycheckin">备份签到配置</button>
              </div></div>
            ${baks.length ? `<div class="ops-table">${baks.slice(0, 12).map(b => `<div class="ops-row ws">
              <div><strong>${escape(b.app)}</strong><small class="mono">${escape(b.file)}</small></div>
              <span class="mono">${bytes(b.size_bytes)}</span>
              <span class="mono">${time(b.created_at, true)}</span>
              <div class="ops-actions">${b.restorable ? `<button type="button" class="button" data-bak-restore="${escape(b.id)}">校验并恢复</button>` : ''}</div>
            </div>`).join('')}</div>` : '<p class="hint">暂无历史备份。</p>'}
          </div>
        </div>`)}

      ${panel('ops-audit', '脱敏运维审计日志',
        '记录操作时间、动作、目标、通道与结果（不包含任何密钥或 Cookie）。',
        `<div class="panel-body">
          ${audit.length ? `<ol class="history-list">${audit.slice(0, 20).map(a => `<li>
            <div><strong>${escape(a.action)} · ${escape(a.target)}</strong>${badge(a.status === 'ok' ? 'success' : 'failed')}</div>
            <time class="mono">${time(a.at, true)} · ${escape(a.channel)}</time>
            ${a.summary || a.error ? `<p>${escape(a.error || a.summary)}</p>` : ''}
          </li>`).join('')}</ol>` : empty('暂无审计记录')}
        </div>`)}
    </div>`;
}

// ---------------- Interactive Drawers & Actions ----------------

export async function renderRoute(route, root, ctx, force = false) {
  if (route === 'automation') return renderAutomation(root, ctx, force);
  if (route === 'proxy') return renderProxy(root, ctx, force);
  if (route === 'agent') return renderAgent(root, ctx, force);
  if (route === 'system') return renderSystemOps(root, ctx, force);
}

export async function renderServicesExtension(container, ctx, force = false) {
  if (!container) return;
  const content = await renderServicesOps(container, ctx, force);
  if (ctx.current()) container.innerHTML = content;
}

export async function handleOpsClick(target, ctx) {
  const actBtn = target.closest('[data-job-act]');
  if (actBtn) {
    const { jobAct: action, id: task_id } = actBtn.dataset;
    actBtn.disabled = true;
    try {
      await request('/api/v2/automation/jobs/action', { method: 'POST', body: { task_id, action } });
      ctx.notify(`任务 ${task_id} · ${({run:'运行请求已提交',enable:'已启用',disable:'已暂停',stop:'已停止'})[action]}`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    finally { actBtn.disabled = false; }
    return true;
  }

  const delBtn = target.closest('[data-job-del]');
  if (delBtn) {
    const tid = delBtn.dataset.jobDel;
    ctx.showDialog('删除受管任务', `<p class="confirm-text">确定停止并删除任务 <strong class="mono">${escape(tid)}</strong> 及其 systemd timer/service？</p>
      <div class="button-row"><button class="button" data-close>取消</button><button class="button danger strong" data-confirm-job-del="${escape(tid)}">确认删除</button></div>`, 'popover', delBtn);
    return true;
  }
  const cdel = target.closest('[data-confirm-job-del]');
  if (cdel) {
    try {
      await request('/api/v2/automation/jobs/delete', { method: 'POST', body: { task_id: cdel.dataset.confirmJobDel } });
      ctx.closeDialog();
      ctx.notify('任务已删除');
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  const jobLogs = target.closest('[data-job-logs]');
  if (jobLogs) {
    const tid = jobLogs.dataset.jobLogs;
    ctx.showDialog(`任务日志 · ${escape(tid)}`, '<div id="ops-log-box">' + empty('读取中') + '</div>', 'drawer', jobLogs);
    const logBox = document.getElementById('ops-log-box');
    if (!logBox) return true;
    try {
      const d = unpack(await request('/api/v2/automation/jobs/logs?task_id=' + encodeURIComponent(tid)));
      logBox.innerHTML = d.lines?.length ? `<pre class="ops-pre">${escape(d.lines.join('\n'))}</pre>` : empty('暂无日志');
    } catch (e) { logBox.innerHTML = empty('读取失败', escape(e.message)); }
    return true;
  }

  if (target.closest('[data-job-new]') || target.closest('[data-job-edit]')) {
    const editId = target.closest('[data-job-edit]')?.dataset.jobEdit;
    const job = editId ? (opsCache.automation?.managed_jobs || []).find(x => x.task_id === editId) : null;
    const scriptsData = unpack(await request('/api/v2/automation/scripts')).scripts || [];
    if (job && !scriptsData.some(s => s.name === job.script_name)) {
      ctx.notify('原关联脚本不可用，请先恢复脚本', true);
      return true;
    }
    if (!scriptsData.length) {
      ctx.showDialog('新建定时任务', `<p class="hint">请先在脚本库中添加可运行的脚本。</p><button type="button" class="button primary" data-ops-scripts>打开脚本库</button>`, 'popover', target);
      return true;
    }
    ctx.showDialog(job ? `编辑任务 · ${escape(job.display_name)}` : '新建定时任务', `
      <form method="post" data-ops-form id="ops-job-form" class="edit-form" data-updated="${escape(job?.updated_at || '')}">
        <label>任务 ID (2-32位小写字母/数字/-/_)<input name="task_id" value="${escape(job?.task_id || '')}" ${job ? 'readonly' : 'required'} pattern="[a-z0-9][a-z0-9_\\-]{1,31}" placeholder="例如 clean-tmp"></label>
        <label>显示名称<input name="display_name" value="${escape(job?.display_name || '')}" required maxlength="60"></label>
        <label>关联脚本<select name="script_name" required>${scriptsData.map(s => `<option value="${escape(s.name)}"${s.name === job?.script_name ? ' selected' : ''}>${escape(s.name)}</option>`).join('')}</select></label>
        <label>OnCalendar 表达式<div class="ops-cal-row"><input name="on_calendar" value="${escape(job?.on_calendar || '*-*-* 03:30:00')}" required><button type="button" class="button" data-cal-preview>预览</button></div><small id="cal-preview-out" class="muted"></small></label>
        <div class="mesh-config-grid">
          <label>超时 (秒)<input type="number" name="timeout_sec" min="10" max="600" value="${job?.timeout_sec ?? 90}"></label>
          <label>内存上限 (MiB)<input type="number" name="memory_max_mb" min="16" max="64" value="${job?.memory_max_mb ?? 32}"></label>
          <label>联网分类<select name="network_scope"><option value="local"${job?.network_scope === 'local' ? ' selected' : ''}>仅本机</option><option value="approved_external"${job?.network_scope === 'approved_external' ? ' selected' : ''}>已授权联网</option><option value="unknown"${job?.network_scope === 'unknown' ? ' selected' : ''}>未知</option></select></label>
          <label>互斥组 (可选)<input name="mutex" value="${escape(job?.mutex || '')}" placeholder="例如 checkin"></label>
        </div>
        <details class="job-advanced"><summary>高级参数</summary>
          <div class="edit-form">
            <label>脚本参数（每行一个）<textarea name="job_args" rows="3">${escape((job?.args || []).join('\n'))}</textarea></label>
            <label>随机延迟（秒）<input type="number" name="randomized_delay_sec" min="0" max="1800" required value="${job?.randomized_delay_sec ?? 0}"></label>
            <div class="mesh-config-grid">
              <label>CPU 权重<input type="number" name="cpu_weight" min="10" max="100" required value="${job?.cpu_weight ?? 30}"></label>
              <label>IO 权重<input type="number" name="io_weight" min="10" max="100" required value="${job?.io_weight ?? 30}"></label>
            </div>
            <label class="ops-check"><input type="checkbox" name="persistent"${job?.persistent ? ' checked' : ''}> 补执行错过的计划</label>
          </div>
        </details>
        <label class="ops-check"><input type="checkbox" name="enabled"${job?.enabled !== false ? ' checked' : ''}> 保存后立即启用定时器</label>
        <div class="button-row"><button type="submit" class="button primary">保存任务</button></div>
      </form>`, 'drawer', target);
    return true;
  }

  if (target.closest('[data-cal-preview]')) {
    const expr = document.querySelector('#ops-job-form [name=on_calendar]')?.value || '';
    const out = document.getElementById('cal-preview-out');
    try {
      const d = unpack(await request('/api/v2/automation/calendar-preview', { method: 'POST', body: { on_calendar: expr } }));
      if (out) out.textContent = '下次执行: ' + (d.next_runs || []).join(' | ');
    } catch (e) { if (out) out.textContent = e.message; }
    return true;
  }

  if (target.closest('[data-ops-scripts]')) {
    const data = unpack(await request('/api/v2/automation/scripts'));
    const list = data.scripts || [];
    const enabled = data.policy?.custom_scripts_enabled && ctx.bootstrap?.capabilities?.secrets_writable;
    ctx.showDialog('受控脚本库 (/var/lib/homeradar-jobs/scripts)', `
      ${!enabled ? '<p class="hint">自定义脚本上传当前处于关闭状态，请在「系统 → 安全策略」中开启。</p>' : ''}
      <div class="ops-table">${list.map(s => `<div class="ops-row ws"><strong class="mono">${escape(s.name)}</strong><span class="mono">${bytes(s.size_bytes)}</span>
        <span class="mono">${time(s.mtime, true)}</span><div class="ops-actions"><button type="button" class="button" data-script-open="${escape(s.name)}">查看/编辑</button></div></div>`).join('') || empty('暂无脚本')}</div>
      ${enabled ? '<div class="button-row"><button type="button" class="button primary" data-script-open="">新建脚本</button></div>' : ''}`, 'drawer', target);
    return true;
  }

  const scrOpen = target.closest('[data-script-open]');
  if (scrOpen) {
    const name = scrOpen.dataset.scriptOpen;
    let content = '#!/bin/sh\necho "ok"\n';
    let sha = '';
    if (name) {
      const d = unpack(await request('/api/v2/automation/scripts/content?name=' + encodeURIComponent(name)));
      content = d.content || '';
      sha = d.sha256 || '';
    }
    const writable = ctx.bootstrap?.capabilities?.secrets_writable && ctx.bootstrap?.capabilities?.custom_scripts_enabled;
    ctx.showDialog(name ? `脚本 · ${escape(name)}` : '新建脚本', `<form method="post" data-ops-form id="ops-script-form" class="edit-form" data-sha="${escape(sha)}">
      <label>文件名 (.py 或 .sh)<input name="name" value="${escape(name)}" ${name ? 'readonly' : 'required'} placeholder="example.sh"></label>
      <label>脚本内容 (≤ 256 KiB)<textarea name="content" rows="12" class="mono" ${writable ? '' : 'readonly'}>${escape(content)}</textarea></label>
      ${writable ? `<div class="button-row"><button type="submit" class="button primary">保存脚本</button>
      ${name ? `<button type="button" class="button danger" data-script-del="${escape(name)}">删除脚本</button>` : ''}</div>` : '<p class="hint">当前连接仅供查看，修改脚本请使用 SSH 本地转发。</p>'}
    </form>`, 'drawer', scrOpen);
    return true;
  }

  const scrDel = target.closest('[data-script-del]');
  if (scrDel) {
    if (!window.confirm(`确认删除脚本 ${scrDel.dataset.scriptDel}？`)) return true;
    try {
      await request('/api/v2/automation/scripts/delete', { method: 'POST', body: { name: scrDel.dataset.scriptDel } });
      ctx.closeDialog();
      ctx.notify('脚本已删除');
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  const ckTog = target.closest('[data-checkin-toggle]');
  if (ckTog) {
    const id = ckTog.dataset.checkinToggle;
    const enable = ckTog.dataset.enable === '1';
    try {
      await request('/api/v2/automation/checkin/config', { method: 'POST', body: { platforms: { [id]: { enable } } } });
      ctx.notify(`已${enable ? '启用' : '停用'} ${id}`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  const ckSec = target.closest('[data-checkin-secret]');
  if (ckSec) {
    const id = ckSec.dataset.checkinSecret;
    ctx.showDialog(`更新签到凭据 · ${escape(id)}`, `<form method="post" data-ops-form id="ops-checkin-secret-form" class="edit-form" data-id="${escape(id)}">
      <label>新 Cookie / Token（仅写不回显）<textarea name="secret" rows="4" class="mono" placeholder="粘贴新凭据"></textarea></label>
      <label class="ops-check"><input type="checkbox" name="clear_secret"> 清空该平台已保存凭据</label>
      <div class="button-row"><button type="submit" class="button primary">保存凭据</button></div>
    </form>`, 'popover', ckSec);
    return true;
  }

  if (target.closest('[data-checkin-run]')) {
    try {
      await request('/api/v2/automation/checkin/run', { method: 'POST', body: {} });
      ctx.notify('已触发每日签到异步执行');
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  // Proxy actions
  const delayBtn = target.closest('[data-proxy-delay]');
  if (delayBtn) {
    delayBtn.disabled = true;
    try {
      const res = unpack(await request('/api/v2/proxy/delay', { method: 'POST', body: { target: delayBtn.dataset.proxyDelay } }));
      ctx.notify(`${res.target} 延迟 ${res.delay_ms} ms`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    finally { delayBtn.disabled = false; }
    return true;
  }

  if (target.closest('[data-proxy-sub-run]')) {
    try {
      await request('/api/v2/proxy/subscription/run', { method: 'POST', body: {} });
      ctx.notify('已触发 sing-box 订阅更新任务');
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  if (target.closest('[data-proxy-logs]')) {
    ctx.showDialog('sing-box 日志 (已脱敏)', '<div id="ops-log-box">' + empty('读取中') + '</div>', 'drawer', target);
    const logBox = document.getElementById('ops-log-box');
    if (!logBox) return true;
    try {
      const d = unpack(await request('/api/v2/proxy/logs'));
      logBox.innerHTML = d.lines?.length ? `<pre class="ops-pre">${escape(d.lines.join('\n'))}</pre>` : empty('暂无日志');
    } catch (e) { logBox.innerHTML = empty('读取失败', escape(e.message)); }
    return true;
  }

  if (target.closest('[data-proxy-add-node]') || target.closest('[data-proxy-edit]')) {
    const editTag = target.closest('[data-proxy-edit]')?.dataset.proxyEdit;
    const n = editTag ? (opsCache.proxy?.nodes || []).find(x => x.tag === editTag) : null;
    ctx.showDialog(n ? `编辑节点 · ${escape(n.tag)}` : '新增代理节点', `<form method="post" data-ops-form id="ops-node-form" class="edit-form" data-orig="${escape(n?.tag || '')}">
      <label>节点标签<input name="tag" value="${escape(n?.tag || '')}" required maxlength="80"></label>
      <div class="mesh-config-grid">
        <label>协议<select name="type">${['vless', 'hysteria2', 'trojan', 'shadowsocks', 'vmess'].map(t => `<option value="${t}"${n?.type === t ? ' selected' : ''}>${t}</option>`).join('')}</select></label>
        <label>端口<input type="number" name="server_port" min="1" max="65535" value="${n?.server_port ?? 443}" required></label>
      </div>
      <label>服务器地址<input name="server" value="${escape(n?.server || '')}" required></label>
      ${ctx.bootstrap?.capabilities?.secrets_writable ? `<label>UUID / 密码<input type="password" name="secret" autocomplete="off" ${n ? 'placeholder="留空保留原凭据"' : 'required'}></label>` : '<p class="hint">保留原凭据，更新凭据需使用 SSH 本地转发。</p>'}
      <label>TLS SNI (可选)<input name="sni" value="${escape(n?.sni || '')}"></label>
      <div class="button-row"><button type="submit" class="button primary">校验并预览差异</button></div>
      <div id="node-preview-box"></div>
    </form>`, 'drawer', target);
    return true;
  }

  const pDel = target.closest('[data-proxy-del]');
  if (pDel) {
    const tag = pDel.dataset.proxyDel;
    ctx.showDialog('删除节点确认', `<p class="confirm-text">将删除节点 <strong>${escape(tag)}</strong> 并从相关策略组移除，经 sing-box check 校验后重启代理。</p>
      <div class="button-row"><button class="button" data-close>取消</button><button class="button danger strong" data-confirm-node-del="${escape(tag)}">确认删除并应用</button></div>`, 'popover', pDel);
    return true;
  }
  const cpDel = target.closest('[data-confirm-node-del]');
  if (cpDel) {
    try {
      await request('/api/v2/proxy/nodes/apply', {
        method: 'POST',
        body: { expected_sha256: opsCache.proxy?.sha256, operations: [{ action: 'delete_node', tag: cpDel.dataset.confirmNodeDel }], restart: true },
        timeout: 65000,
      });
      ctx.closeDialog();
      ctx.notify('节点已删除并验证生效');
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  // Agent actions
  if (target.closest('[data-agent-logs]')) {
    ctx.showDialog('PicoClaw 日志 (已脱敏)', '<div id="ops-log-box">' + empty('读取中') + '</div>', 'drawer', target);
    const logBox = document.getElementById('ops-log-box');
    if (!logBox) return true;
    try {
      const d = unpack(await request('/api/v2/agent/logs'));
      logBox.innerHTML = d.lines?.length ? `<pre class="ops-pre">${escape(d.lines.join('\n'))}</pre>` : empty('暂无日志');
    } catch (e) { logBox.innerHTML = empty('读取失败', escape(e.message)); }
    return true;
  }

  const wsBtn = target.closest('[data-ws-edit]');
  if (wsBtn) {
    const path = wsBtn.dataset.wsEdit;
    const d = unpack(await request('/api/v2/agent/workspace?path=' + encodeURIComponent(path)));
    ctx.showDialog(`工作区 · ${escape(path)}`, `<form method="post" data-ops-form id="ops-ws-form" class="edit-form" data-path="${escape(path)}" data-sha="${escape(d.sha256 || '')}">
      <label>内容 (≤ 64 KiB)<textarea name="content" rows="14" class="mono">${escape(d.content || '')}</textarea></label>
      <div class="button-row"><button type="submit" class="button primary">保存文件</button></div>
    </form>`, 'drawer', wsBtn);
    return true;
  }

  if (target.closest('[data-agent-cron-add]')) {
    ctx.showDialog('新增 PicoClaw 定时任务', `<form method="post" data-ops-form id="ops-agent-cron-form" class="edit-form">
      <label>任务名称<input name="name" required maxlength="48"></label>
      <label>Cron 表达式<input name="cron" required placeholder="0 9 * * *"></label>
      <label>提示词指令<textarea name="message" rows="3" required maxlength="300"></textarea></label>
      <div class="button-row"><button type="submit" class="button primary">创建任务</button></div>
    </form>`, 'popover', target);
    return true;
  }

  const acAct = target.closest('[data-agent-cron-act]');
  if (acAct) {
    if (acAct.dataset.agentCronAct === 'remove' && !window.confirm('确认删除此智能体任务？')) return true;
    try {
      await request('/api/v2/agent/cron', { method: 'POST', body: { action: acAct.dataset.agentCronAct, job_id: acAct.dataset.id } });
      ctx.notify('Agent 任务已更新');
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  // Services actions
  const svcBtn = target.closest('[data-svc-act]');
  if (svcBtn) {
    const { svcAct: action, unit } = svcBtn.dataset;
    if (action === 'stop' || (unit === 'sing-box.service' && action === 'restart') || unit === 'homeradar.service') {
      ctx.showDialog('服务控制确认', `<p class="confirm-text">确定对 <strong class="mono">${escape(unit)}</strong> 执行 <strong>${escape(action)}</strong>？${unit === 'sing-box.service' ? '可能短暂中断代理连接。' : ''}</p>
        <div class="button-row"><button class="button" data-close>取消</button><button class="button danger strong" data-confirm-svc="${escape(action)}" data-unit="${escape(unit)}">确认执行</button></div>`, 'popover', svcBtn);
      return true;
    }
    try {
      await request('/api/v2/services/action', { method: 'POST', body: { unit, action } });
      ctx.notify(`${unit} · ${action} 请求已提交`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }
  const cSvc = target.closest('[data-confirm-svc]');
  if (cSvc) {
    try {
      await request('/api/v2/services/action', { method: 'POST', body: { unit: cSvc.dataset.unit, action: cSvc.dataset.confirmSvc }, timeout: 32000 });
      ctx.closeDialog();
      ctx.notify(`${cSvc.dataset.unit} 操作请求已提交`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  const svcLogs = target.closest('[data-svc-logs]');
  if (svcLogs) {
    const unit = svcLogs.dataset.svcLogs;
    ctx.showDialog(`服务日志 · ${escape(unit)}`, '<div id="ops-log-box">' + empty('读取中') + '</div>', 'drawer', svcLogs);
    const logBox = document.getElementById('ops-log-box');
    if (!logBox) return true;
    try {
      const d = unpack(await request('/api/v2/services/logs?unit=' + encodeURIComponent(unit)));
      logBox.innerHTML = d.lines?.length ? `<pre class="ops-pre">${escape(d.lines.join('\n'))}</pre>` : empty('暂无日志');
    } catch (e) { logBox.innerHTML = empty('读取失败', escape(e.message)); }
    return true;
  }

  const ledBtn = target.closest('[data-led]');
  if (ledBtn) {
    try {
      const res = unpack(await request('/api/v2/services/led', { method: 'POST', body: { mode: ledBtn.dataset.led } }));
      ctx.notify(res.message || 'LED 模式已更新');
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  // Backup actions
  const bakCreate = target.closest('[data-bak-create]');
  if (bakCreate) {
    try {
      await request('/api/v2/system/backups/create', { method: 'POST', body: { app: bakCreate.dataset.bakCreate } });
      ctx.notify('配置备份已创建');
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  const bakRestore = target.closest('[data-bak-restore]');
  if (bakRestore) {
    const id = bakRestore.dataset.bakRestore;
    ctx.showDialog('配置恢复确认', `<p class="confirm-text">确定将备份 <strong class="mono">${escape(id)}</strong> 校验后恢复？恢复前会自动备份当前运行配置。</p>
      <div class="button-row"><button class="button" data-close>取消</button><button class="button primary" data-confirm-bak="${escape(id)}">确认恢复</button></div>`, 'popover', bakRestore);
    return true;
  }
  const cBak = target.closest('[data-confirm-bak]');
  if (cBak) {
    try {
      const res = unpack(await request('/api/v2/system/backups/restore', { method: 'POST', body: { id: cBak.dataset.confirmBak } }));
      ctx.closeDialog();
      ctx.notify(`已恢复 ${res.app}${res.restart_recommended ? '（请按需重启对应服务）' : ''}`);
      await ctx.refreshView();
    } catch (e) { ctx.notify(e.message, true); }
    return true;
  }

  return false;
}

export async function handleOpsChange(target, ctx) {
  if (target.matches('[data-proxy-select]')) {
    const group = target.dataset.proxySelect;
    const node = target.value;
    target.disabled = true;
    try {
      const updated = unpack(await request('/api/v2/proxy/select', { method: 'POST', body: { group, node, expected_now: target.dataset.current } }));
      if (!target.isConnected) return true;
      opsCache.proxy = updated;
      const active = updated.groups?.find(g => g.tag === group)?.runtime_now;
      target.value = active || '';
      target.dataset.current = active || '';
      ctx.notify(active === node ? `${group} 已切换至 ${node}` : '切换请求已提交，尚未确认生效', active !== node);
      await ctx.refreshView();
    } catch (e) {
      target.value = target.dataset.current || '';
      if (target.isConnected) await ctx.refreshView();
      ctx.notify(e.message, true);
    }
    finally { target.disabled = false; }
    return true;
  }
  return false;
}

export async function handleOpsSubmit(form, ctx) {
  if (form.id === 'ops-job-form') {
    const f = form.elements;
    const body = {
      task_id: f.task_id.value.trim(),
      create_only: !f.task_id.readOnly,
      expected_updated_at: form.dataset.updated || undefined,
      display_name: f.display_name.value.trim(),
      script_name: f.script_name.value,
      on_calendar: f.on_calendar.value.trim(),
      timeout_sec: Number(f.timeout_sec.value),
      memory_max_mb: Number(f.memory_max_mb.value),
      network_scope: f.network_scope.value,
      mutex: f.mutex.value.trim(),
      args: f.job_args.value ? f.job_args.value.split('\n') : [],
      randomized_delay_sec: Number(f.randomized_delay_sec.value),
      cpu_weight: Number(f.cpu_weight.value),
      io_weight: Number(f.io_weight.value),
      persistent: f.persistent.checked,
      enabled: f.enabled.checked,
    };
    await request('/api/v2/automation/jobs', { method: 'POST', body, timeout: 45000 });
    ctx.closeDialog();
    ctx.notify('定时任务已保存');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'ops-script-form') {
    const f = form.elements;
    await request('/api/v2/automation/scripts', {
      method: 'POST',
      body: { name: f.name.value.trim(), content: f.content.value, expected_sha256: form.dataset.sha || undefined },
    });
    ctx.closeDialog();
    ctx.notify('脚本已保存');
    return true;
  }
  if (form.id === 'ops-checkin-secret-form') {
    const id = form.dataset.id;
    const f = form.elements;
    await request('/api/v2/automation/checkin/config', {
      method: 'POST',
      body: { platforms: { [id]: { secret: f.secret.value, clear_secret: f.clear_secret.checked } } },
    });
    ctx.closeDialog();
    ctx.notify('签到凭据已更新');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'ops-node-form') {
    const f = form.elements;
    const orig = form.dataset.orig;
    const otype = f.type.value;
    const node = { tag: f.tag.value.trim(), type: otype, server: f.server.value.trim(), server_port: Number(f.server_port.value) };
    if (f.sni.value.trim()) node.sni = f.sni.value.trim();
    if (f.secret?.value.trim()) node[otype === 'vless' || otype === 'vmess' ? 'uuid' : 'password'] = f.secret.value.trim();
    const payload = {
      expected_sha256: opsCache.proxy?.sha256,
      operations: [{ action: 'upsert_node', create_only: !orig, original_tag: orig || undefined, node, add_to_default: !orig }],
      restart: true,
    };
    const previewBox = document.getElementById('node-preview-box');
    const signature = JSON.stringify(payload);
    if (previews.get(form) !== signature) {
      resetPreview(form);
      const invalidate = () => resetPreview(form);
      form.oninput = form.onchange = invalidate;
      const pending = {};
      previews.set(form, pending);
      const prev = unpack(await request('/api/v2/proxy/nodes/preview', { method: 'POST', body: payload }));
      if (!form.isConnected || previews.get(form) !== pending) return true;
      previews.set(form, signature);
      if (previewBox) {
        previewBox.innerHTML = `<p class="hint">sing-box check 校验通过：${escape((prev.diff || []).join('；'))}</p>`;
      }
      form.querySelector('[type=submit]').textContent = '确认应用并重启 sing-box';
      return true;
    }
    resetPreview(form);
    await request('/api/v2/proxy/nodes/apply', { method: 'POST', body: payload, timeout: 65000 });
    ctx.closeDialog();
    ctx.notify('节点配置已应用并验证通过');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'agent-cfg-form') {
    const f = form.elements;
    const body = {
      expected_sha256: form.dataset.sha,
      defaults: {},
      restart: f.restart.checked,
    };
    for (const key of ['max_tokens', 'max_tool_iterations', 'context_window', 'heartbeat_interval']) {
      if (f[key].value !== f[key].defaultValue) body.defaults[key] = Number(f[key].value);
    }
    const changed = field => field.selectedIndex >= 0 && field.selectedIndex !==
      Math.max(0, Array.from(field.options).findIndex(option => option.defaultSelected));
    if (changed(f.model_name)) body.defaults.model_name = f.model_name.value;
    if (changed(f.tg_enabled)) body.telegram = { enabled: f.tg_enabled.value === '1' };
    if (f.gemini_key?.value.trim()) body.env_secrets = { GEMINI_API_KEY: f.gemini_key.value.trim() };
    if (!Object.keys(body.defaults).length && !body.telegram && !body.env_secrets) {
      ctx.notify('配置没有变化');
      return true;
    }
    await request('/api/v2/agent/config', { method: 'POST', body, timeout: 60000 });
    if (f.gemini_key) f.gemini_key.value = '';
    ctx.notify('PicoClaw 配置已保存');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'ops-ws-form') {
    await request('/api/v2/agent/workspace', {
      method: 'POST',
      body: { path: form.dataset.path, content: form.elements.content.value, expected_sha256: form.dataset.sha || undefined },
    });
    ctx.closeDialog();
    ctx.notify('工作区文件已保存');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'ops-agent-cron-form') {
    const f = form.elements;
    await request('/api/v2/agent/cron', {
      method: 'POST',
      body: { action: 'add', name: f.name.value.trim(), cron: f.cron.value.trim(), message: f.message.value.trim() },
    });
    ctx.closeDialog();
    ctx.notify('Agent 任务已创建');
    await ctx.refreshView();
    return true;
  }
  if (form.id === 'gov-form') {
    const f = form.elements;
    const body = {
      throttle_mem_mb: Number(f.throttle_mem_mb.value),
      conservative_mem_mb: Number(f.conservative_mem_mb.value),
      disk_warn_mb: Number(f.disk_warn_mb.value),
      storage_budget_mb: Number(f.storage_budget_mb.value),
    };
    if (f.custom_scripts_enabled && f.custom_scripts_enabled.checked !== f.custom_scripts_enabled.defaultChecked) body.custom_scripts_enabled = f.custom_scripts_enabled.checked;
    if (f.require_loopback_for_secrets && f.require_loopback_for_secrets.checked !== f.require_loopback_for_secrets.defaultChecked) body.require_loopback_for_secrets = f.require_loopback_for_secrets.checked;
    opsCache.system = unpack(await request('/api/v2/system/governance', { method: 'POST', body, timeout: 25000 }));
    ctx.notify('治理策略已保存');
    await ctx.refreshView();
    return true;
  }
  return false;
}
