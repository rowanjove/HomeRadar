import { badge, bytes, empty, escape, frequencyChannel, icon, link, measure, num, panel, rate, shown, time } from './ui.js?v=2.1.0-rc.3';

const MiB = 1024 ** 2;
const GiB = 1024 ** 3;
const scale = (value, factor) => Number.isFinite(value) ? value * factor : null;
const percentage = (used, total) => Number.isFinite(used) && total > 0 ? 100 * used / total : null;
const finite = value => Number.isFinite(value) ? value : null;

export function normalizeSystem(data) {
  const cpu = data.cpu ?? {};
  const memory = data.memory ?? {};
  const swap = data.swap ?? {};
  const disk = data.disk ?? {};
  const total = memory.total_bytes ?? scale(memory.total_mb, MiB);
  const available = memory.available_bytes ?? scale(memory.available_mb, MiB);
  const used = Number.isFinite(total) && Number.isFinite(available) ? Math.max(0, total - available) : scale(memory.used_mb, MiB);
  return {
    sampledAt: data.sampled_at,
    cpu: { usage: finite(cpu.usage_pct), temp: finite(cpu.temperature_c ?? cpu.temp_c), load: cpu.load ?? cpu.load_avg, cores: cpu.cores_mhz, maxima: cpu.cores_max_mhz },
    memory: { total, available, used, reclaimable: memory.reclaimable_bytes },
    swap: { total: swap.total_bytes ?? scale(swap.total_mb, MiB), used: swap.used_bytes ?? scale(swap.used_mb, MiB) },
    disk: {
      total: disk.total_bytes ?? scale(disk.total_gb, GiB), used: disk.used_bytes ?? scale(disk.used_gb, GiB),
      free: disk.available_bytes ?? scale(disk.free_gb, GiB), pct: disk.percent, mount: disk.mount,
    },
    uptime: data.uptime_seconds ?? data.uptime?.seconds,
    governor: data.governor ?? null,
  };
}

export function normalizeNetwork(data, legacy = false) {
  const wifi = data.wifi;
  return {
    sampledAt: data.sampled_at,
    iface: data.interface, ip: data.ip, cidr: data.cidr,
    rx: legacy ? finite(data.down_kbps) : finite(data.rx_bytes_per_sec),
    tx: legacy ? finite(data.up_kbps) : finite(data.tx_bytes_per_sec),
    rxTotal: data.rx_bytes ?? scale(data.total_rx_mb, MiB),
    txTotal: data.tx_bytes ?? scale(data.total_tx_mb, MiB),
    unit: legacy ? 'KiB/s' : 'B/s',
    tun: data.tun ?? null,
    quality: data.quality ?? null,
    wifi: wifi && {
      connected: wifi.connected ?? (wifi.ssid ? true : null),
      ssid: wifi.ssid, bssid: wifi.bssid, signal: wifi.signal_dbm ?? wifi.rssi, quality: wifi.signal_pct,
      channel: wifi.channel ?? frequencyChannel(wifi.frequency_mhz ?? wifi.freq),
      frequency: wifi.frequency_mhz ?? wifi.freq, bitrate: wifi.bitrate_mbps,
    },
    internet: data.internet,
  };
}

export function pushTraffic(points, network, now = Date.now()) {
  if (!network) return;
  const previous = points.at(-1);
  const timestamp = Date.parse(network.sampledAt) || now;
  const decreased = (current, old) => Number.isFinite(current) && Number.isFinite(old) && current < old;
  if (previous && (previous.iface !== network.iface || previous.unit !== network.unit ||
    decreased(network.rxTotal, previous.rxTotal) || decreased(network.txTotal, previous.txTotal))) points.length = 0;
  if (points.at(-1)?.at === timestamp) return;
  points.push({ at: timestamp, iface: network.iface, unit: network.unit, rxTotal: network.rxTotal,
    txTotal: network.txTotal, rx: network.rx, tx: network.tx });
  if (points.length > 60) points.shift();
}

function bar(pct, label) {
  const value = Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : null;
  return `<div class="bar${value !== null && value >= 90 ? ' warning' : ''}" role="meter" aria-label="${label}" aria-valuemin="0" aria-valuemax="100" ${value === null ? 'aria-valuetext="未采集"' : `aria-valuenow="${Math.round(value)}"`}><span style="width:${value ?? 0}%"></span></div>`;
}

function resource(label, used, total, pct, extra = '') {
  return `<div class="resource"><div class="resource-label"><span>${label}</span><strong class="mono">${bytes(used)} <small>/ ${bytes(total)}</small></strong></div>${bar(pct ?? percentage(used, total), label)}${extra}</div>`;
}

function uptime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '—';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  return `${days ? days + ' 天 ' : ''}${hours ? hours + ' 小时 ' : ''}${minutes} 分钟`;
}

export const systemPanel = () => panel('system-panel', '系统体征', 'HomeRadar · Debian 11', '<div id="system-body" class="panel-body"></div>', '<span class="panel-symbol" aria-hidden="true">' + icon('chip') + '</span>');

export function systemBody(system, received, error) {
  if (!system) return empty(error ? '系统指标暂不可用' : '正在获取系统指标');
  const { cpu, memory, swap, disk, governor } = system;
  const govBadge = governor ? `<div class="load"><span>资源守护策略</span><span>${badge(governor.level === 'normal' ? 'online' : governor.level === 'throttled' ? 'slow' : 'error', governor.level === 'normal' ? '正常' : governor.level === 'throttled' ? '节制降级' : '保守降级')}${governor.self_rss_mb ? ` <small class="mono">RSS ${governor.self_rss_mb} MiB</small>` : ''}</span></div>` : '';
  return `<div class="vitals"><div><span>CPU 使用率</span><strong>${num(cpu.usage)}<small>${cpu.usage === null ? '' : '%'}</small></strong></div>
    <div><span>芯片温度</span><strong>${num(cpu.temp)}<small>${cpu.temp === null ? '' : '°C'}</small></strong></div></div>
    ${govBadge}
    <div class="load"><span>系统负载 <small>1 / 5 / 15 min</small></span><strong class="mono">${Array.isArray(cpu.load) ? cpu.load.map(value => num(value, 2)).join(' / ') : '—'}</strong></div>
    ${Array.isArray(cpu.cores) && cpu.cores.length ? `<div class="cores">${cpu.cores.map((value, index) =>
      `<div><span>核心 ${index + 1}</span><strong class="mono">${measure(value, 'MHz', 0)}</strong>${bar(percentage(value, cpu.maxima?.[index]), '核心频率')}</div>`).join('')}</div>` : '<div class="load"><span>各核心频率</span><span>未采集</span></div>'}
    ${resource('内存', memory.used, memory.total, null, `<div class="resource-note">可用 ${bytes(memory.available)} · 可回收 ${bytes(memory.reclaimable)}</div>`)}
    ${resource('Swap', swap.used, swap.total)}
    ${resource('存储', disk.used, disk.total, disk.pct, `<div class="resource-note">可用 ${bytes(disk.free)} · ${shown(disk.mount || '根文件系统')}</div>`)}
    <div class="uptime">${icon('clock')}<span>连续运行</span><strong>${uptime(system.uptime)}</strong></div>
    <div class="resource-note">${error ? '保留上次采样 · ' : '采样于 '}${time(system.sampledAt ?? received)}</div>`;
}

export const trafficPanel = (wide = false) => panel('traffic-panel', '实时流量', '单网卡接收与发送', '<div class="panel-body" id="traffic-body"></div>',
  `<div class="button-row traffic-actions"><button type="button" class="button" data-toggle-traffic></button>${wide ? '' : link('network', '网络')}</div>`);
const formatRate = (value, unit) => unit === 'B/s' ? rate(value) : measure(value, unit);

function linePath(points, key, maximum, right) {
  let path = '';
  let contiguous = false;
  let previous = null;
  for (const point of points) {
    if (!Number.isFinite(point[key]) || point.at < right - 300_000) {
      contiguous = false;
      continue;
    }
    const x = Math.max(0, Math.min(600, (point.at - right + 300_000) / 500));
    const y = 105 - Math.max(0, point[key]) / maximum * 100;
    path += `${contiguous && point.at - previous <= 50_000 ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`;
    if (!contiguous || point.at - previous > 50_000) path += 'h.1';
    contiguous = true;
    previous = point.at;
  }
  return path;
}

export function trafficBody(network, points, enabled) {
  if (!enabled) return '<p class="hint traffic-paused">实时采样已关闭，开启后每 30 秒刷新。</p>';
  if (!network) return empty('暂未取得网卡数据');
  const right = points.at(-1)?.at ?? Date.now();
  const recent = points.filter(point => point.at >= right - 300_000);
  const hasRates = recent.some(point => Number.isFinite(point.rx) || Number.isFinite(point.tx));
  const maximum = Math.max(1, ...recent.flatMap(point => [point.rx ?? 0, point.tx ?? 0]));
  const series = [
    ['rx', '接收', 'down', network.rx],
    ['tx', '发送', 'up', network.tx],
  ];
  return `<div class="traffic-values">${series.map(([key, label, glyph, value]) =>
    `<div class="${key}"><span>${icon(glyph)}${label}</span><strong class="mono">${formatRate(value, network.unit)}</strong></div>`).join('')}</div>
    <div class="chart" id="traffic-chart" role="img" aria-label="最近五分钟接收与发送速率走势">
      <svg viewBox="0 0 600 110" preserveAspectRatio="none" aria-hidden="true"><path class="gridline" d="M0 5H600M0 55H600M0 105H600"/>
        ${series.map(([key]) => `<path class="line-${key}" d="${linePath(recent, key, maximum, right)}"/>`).join('')}
      </svg>${hasRates ? '' : '<span class="chart-empty">等待网卡速率采样</span>'}<div class="chart-tip" id="chart-tip" hidden></div>
    </div>
    <div class="chart-labels"><span>5 分钟前</span><span>现在</span></div>
    <div class="traffic-total"><div><span>网卡</span><strong class="mono">${shown(network.iface)}</strong></div>
      <div><span>累计接收</span><strong class="mono">${bytes(network.rxTotal)}</strong></div>
      <div><span>累计发送</span><strong class="mono">${bytes(network.txTotal)}</strong></div>
      <div><span>累计总量</span><strong class="mono">${Number.isFinite(network.rxTotal) && Number.isFinite(network.txTotal) ? bytes(network.rxTotal + network.txTotal) : '—'}</strong></div>
    </div>
    ${network.tun ? `<div class="traffic-total"><div><span>TUN 隧道</span><strong class="mono">${shown(network.tun.interface)}</strong></div>
      <div><span>实时收/发</span><strong class="mono">${rate(network.tun.rx_bytes_per_sec)} / ${rate(network.tun.tx_bytes_per_sec)}</strong></div>
      <div><span>累计接收</span><strong class="mono">${bytes(network.tun.rx_bytes)}</strong></div>
      <div><span>累计发送</span><strong class="mono">${bytes(network.tun.tx_bytes)}</strong></div>
    </div>` : ''}
    <div class="resource-note">自本次启动或接口计数器重置以来 · wlan0 与 tun0 独立统计，存在重叠不可直接相加</div>`;
}

export function chartHover(event, points) {
  const chart = event.target.closest('#traffic-chart');
  const tip = chart?.querySelector('#chart-tip');
  if (!tip || !points.length) return;
  const box = chart.getBoundingClientRect();
  const fraction = (event.clientX - box.left) / box.width;
  const end = points.at(-1).at;
  const target = end - (1 - fraction) * 300_000;
  const point = points.reduce((best, value) => Math.abs(value.at - target) < Math.abs(best.at - target) ? value : best);
  tip.hidden = Math.abs(point.at - target) > 16_000;
  if (tip.hidden) return;
  tip.textContent = `${time(point.at)} · 收 ${formatRate(point.rx, point.unit)} · 发 ${formatRate(point.tx, point.unit)}`;
  tip.style.left = `${Math.max(0, Math.min(event.clientX - box.left, box.width - tip.offsetWidth))}px`;
}

export const wifiPanel = () => panel('wifi-panel', '当前 Wi-Fi', '节点无线连接', '<div class="panel-body" id="wifi-body"></div>', '<span class="panel-symbol" aria-hidden="true">' + icon('network') + '</span>');
export function wifiBody(network) {
  const wifi = network?.wifi;
  if (!wifi) return empty('Wi-Fi 状态未采集');
  if (wifi.connected === false) return empty('当前未连接 Wi-Fi');
  return `<div class="wifi-name"><strong>${shown(wifi.ssid)}</strong>${badge(wifi.connected ? 'online' : 'unknown', wifi.connected ? '已连接' : '连接状态未知')}</div>
    ${Number.isFinite(wifi.quality) ? bar(wifi.quality, '驱动报告的信号质量') : ''}
    <dl class="facts compact"><div><dt>BSSID</dt><dd class="mono">${shown(wifi.bssid)}</dd></div>
      <div><dt>信号强度</dt><dd class="mono">${measure(wifi.signal, 'dBm')}</dd></div>
      <div><dt>信道 / 频率</dt><dd class="mono">${shown(wifi.channel)} / ${measure(wifi.frequency, 'MHz', 0)}</dd></div>
      <div><dt>协商速率</dt><dd class="mono">${measure(wifi.bitrate, 'Mbps')}</dd></div></dl>`;
}

export const internetPanel = () => panel('internet-panel', '外网连通性', '默认关闭后台公网探测，仅管理员按需触发单次检测', '<div class="panel-body" id="internet-body"></div>',
  '<button type="button" class="button" data-internet-check>立即授权检测</button>');
export function internetBody(network) {
  const data = network?.internet;
  if (!data) return empty('尚未执行外网探测', '默认不主动发起公网请求；点击右上角「立即授权检测」执行单次探测。');
  return `<dl class="facts compact"><div><dt>检测路径</dt><dd>${shown(data.path)}</dd></div>
    <div><dt>公网 IP</dt><dd class="mono">${shown(data.ip)}</dd></div>
    <div><dt>归属地</dt><dd>${shown(data.region)}</dd></div>
    <div><dt>运营商 / ASN</dt><dd>${shown(data.operator)}${data.asn ? ' · ' + shown(data.asn) : ''}</dd></div>
    <div><dt>检测时间</dt><dd>${time(data.checked_at, true)}</dd></div></dl>
    <div class="probe-list">${(data.probes ?? []).map(probe => `<div><span>${shown(probe.label)} <small>${shown(probe.target)} · ${shown(probe.method)}</small></span>
      <span>${badge(probe.status)} <strong class="mono">${measure(probe.latency_ms, 'ms')}</strong></span></div>`).join('')}</div>`;
}

export const qualityPanel = (win = '1h') => panel('quality-panel', '链路质量、设备流量与诊断',
  '局域网网关/Mesh 节点 RTT 滚动窗口 (P95)、路由器设备流量榜、配置变更与规则诊断',
  '<div class="panel-body" id="quality-body"></div>',
  `<div class="segmented" role="group" aria-label="时间窗">${['1h', '24h', '7d'].map(w => `<button type="button" data-qwin="${w}" aria-pressed="${w === win}">${w}</button>`).join('')}</div>`);

function gatewayHistory(series, win) {
  const [span, step, label] = {
    '1h': [3600, 60, '1 小时'], '24h': [86400, 300, '24 小时'], '7d': [604800, 3600, '7 天'],
  }[win];
  const rows = (series || []).filter(r => Number.isFinite(r.ts));
  const title = `网关延迟 · 近 ${label}`;
  if (!rows.length) return `<div class="ops-subblock"><h3>${title}</h3><p class="hint">暂无可核实的历史样本</p></div>`;
  const end = Math.max(rows.at(-1).ts, Date.now() / 1000);
  const rtt = r => r.gw_rtt_ms ?? r.gw_rtt_avg;
  const values = rows.map(rtt).filter(Number.isFinite);
  const max = Math.max(1, ...values);
  let previous = null, path = '';
  for (const row of rows) {
    const value = rtt(row);
    if (!Number.isFinite(value)) { previous = null; continue; }
    const x = 600 * Math.max(0, 1 - (end - row.ts) / span);
    const y = 88 - value / max * 80;
    const join = previous !== null && row.ts - previous < step * 1.8;
    path += `${join ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}${join ? '' : 'h.2'}`;
    previous = row.ts;
  }
  return `<section class="ops-subblock quality-history" data-window="${win}">
    <div class="nearby-toolbar"><h3>${title}</h3><span>峰值 ${measure(values.length ? Math.max(...values) : null, 'ms', 1)}</span></div>
    ${values.length ? `<svg viewBox="0 0 600 96" preserveAspectRatio="none" role="img" aria-label="${title}，间断表示缺少有效样本"><path d="${path}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" vector-effect="non-scaling-stroke"/></svg>` : '<p class="hint">当前时段没有有效延迟样本</p>'}
    <div class="nearby-toolbar"><span>每 ${step / 60} 分钟 · ${values.length}/${rows.length} 个有效点</span><span>最近记录 ${time(rows.at(-1).ts * 1000, true)}</span></div>
  </section>`;
}

export function qualityBody(qdata, error = null, win = '1h') {
  if (!qdata) return empty(error ? '网络质量数据暂不可用' : '正在加载链路质量与诊断数据');
  const q = qdata.quality || {};
  const gw = q.gateway;
  const mn = q.mesh_node;
  const rt = qdata.router_traffic || {};
  const wan = rt.wan;
  const top = rt.top_devices || [];
  const changes = qdata.router_config_changes || [];
  const diag = qdata.diagnostics || {};

  const qualityCard = (title, item) => item ? `<div class="mesh-node-card">
    <div class="mesh-node-head"><div><strong>${escape(title)}</strong><small class="mono">${shown(item.target)}</small></div>
    ${badge(item.status === 'good' ? 'online' : item.status === 'degraded' ? 'slow' : item.status === 'unreachable' ? 'error' : 'unknown',
      item.status === 'good' ? '良好' : item.status === 'degraded' ? '有波动' : item.status === 'unreachable' ? '不可达' : '未采样')}</div>
    <div class="mesh-node-meta">
      <span>当前 RTT：<strong class="mono">${measure(item.avg_ms, 'ms')}</strong> · 抖动 <strong class="mono">${measure(item.jitter_ms, 'ms')}</strong></span>
      <span>窗口 P95（至少 20 个样本）：<strong class="mono">${measure(item.p95_ms, 'ms')}</strong> · 丢包 <strong class="mono">${(item.window_loss_pct ?? item.loss_pct) != null ? (item.window_loss_pct ?? item.loss_pct) + '%' : '—'}</strong></span>
      <span>有效样本：${shown(item.valid_samples)}/${shown(item.samples)} · 跨度 ${formatDwell(item.window_span_sec)}</span>
    </div></div>` : `<div class="mesh-node-card"><strong>${escape(title)}</strong><p class="hint">尚未采样（或节点未绑定）</p></div>`;

  const topHtml = rt.bound ? (top.length ? `<div class="ops-subblock"><h3>路由器设备实时流量 Top ${top.length}</h3>
    ${wan ? `<p class="resource-note">主路由 WAN：下载 ${rate(wan.rx_bytes_per_sec)} / 上传 ${rate(wan.tx_bytes_per_sec)} · 累计 ${bytes(wan.rx_bytes)} / ${bytes(wan.tx_bytes)}</p>` : '<p class="resource-note">仅统计路由器上报的设备流量，不用监测节点本机计数替代全屋流量。</p>'}
    <div class="task-table"><div class="task-head"><span>设备</span><span>连接</span><span>实时下行 / 上行</span><span>累计下载 / 上传</span></div>
    ${top.slice(0, 8).map(d => `<div class="task-row"><strong>${escape(d.name)}</strong><span>${shown(d.connection)}</span>
      <span class="mono">${rate(d.rx_bytes_per_sec)} / ${rate(d.tx_bytes_per_sec)}</span>
      <span class="mono">${bytes(d.rx_bytes)} / ${bytes(d.tx_bytes)}</span></div>`).join('')}</div></div>`
    : '<p class="hint">已绑定主路由，等待路由器流量快照。</p>') : '<p class="hint">绑定主路由后可显示全屋设备实时与累计流量。</p>';

  const diagHtml = (diag.findings || []).length ? `<div class="ops-subblock"><h3>规则关联诊断</h3>
    <ul class="service-list">${diag.findings.map(f => `<li><div class="service-line">
      <span class="event-icon">${icon('network')}</span>
      <div><strong>${escape(f.title)}</strong><p>${escape(f.summary)}</p>
      <small class="muted">${(f.evidence || []).map(escape).join(' · ')}</small></div>
      <div class="service-status">${badge(f.severity === 'ok' ? 'online' : f.severity === 'warn' ? 'slow' : 'unknown', f.confidence === 'correlated' ? '高度相关' : f.confidence === 'suspected' ? '疑似' : '已观测')}</div>
    </div></li>`).join('')}</ul>
    <p class="resource-note">${escape(diag.limitations || '')}</p></div>` : '';

  const cfgHtml = changes.length ? `<div class="ops-subblock"><h3>路由器无线配置变更记录</h3>
    <ol class="history-list">${changes.slice(0, 6).map(c => `<li><div><strong>${escape(c.node_label || c.node_id)}</strong><time class="mono">${time(c.at, true)}</time></div>
      <p>${(c.changes || []).map(x => `${escape(x.field)}: ${shown(x.old)} → ${shown(x.new)}`).join('；')}</p></li>`).join('')}</ol></div>` : '';

  return `<div class="mesh-nodes">${qualityCard('默认网关质量', gw)}${qualityCard('Mesh 子节点质量', mn)}</div>
    ${error ? '<p class="hint">刷新失败，显示上次取得的数据</p>' : ''}
    ${gatewayHistory(qdata.series, win)}${diagHtml}${topHtml}${cfgHtml}`;
}

export function nearbyPanel() {
  return panel('nearby-panel', '周边 Wi-Fi', '扫描可能短暂影响无线连接，按需执行。', '<div class="panel-body" id="nearby-body"></div>',
    '<button class="button primary" id="wifi-scan">' + icon('scan') + '扫描热点</button>');
}

export function nearbyBody(data, view, error) {
  if (!data) return empty(error?.status === 404 ? '周边扫描接口未部署' : error ? '周边扫描暂不可用' : '尚未扫描周边热点');
  if (!data.supported) return empty('周边扫描不可用', data.reason ? escape(data.reason) : '当前驱动或部署配置未启用扫描。');
  const points = data.access_points ?? [];
  return `<div class="nearby-toolbar"><div class="segmented"><button data-wifi-view="list" aria-pressed="${view === 'list'}">列表</button><button data-wifi-view="channels" aria-pressed="${view === 'channels'}">信道分布</button></div>
    <small>${time(data.scanned_at, true)} · ${points.length} 个热点</small></div>
    ${data.scanning ? '<p class="hint">正在扫描周边热点…</p>' : ''}
    ${data.error ? `<p class="hint">${escape(data.error)}</p>` : ''}
    ${points.length ? view === 'channels' ? channelBars(points) :
      `<div class="wifi-results">${points.map(point => `<div><strong>${escape(point.ssid || '隐藏网络')}<small class="mono">${shown(point.bssid)}</small></strong>
        <span>信道 ${shown(point.channel)}</span><span class="mono">${measure(point.signal_dbm, 'dBm')}</span><span>${shown(point.security)}</span></div>`).join('')}</div>` :
      empty(data.scanned_at ? '未检测到热点' : '尚未扫描周边热点')}`;
}

function channelBars(points) {
  const groups = new Map();
  for (const point of points) {
    if (!Number.isFinite(point.channel)) continue;
    const band = point.frequency_mhz >= 5925 ? '6 GHz' : point.frequency_mhz >= 4900 ? '5 GHz' : '2.4 GHz';
    const key = `${band} / ${point.channel}`;
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  if (!groups.size) return empty('未取得热点信道数据');
  const max = Math.max(...groups.values());
  return `<div class="channels">${[...groups].sort(([a], [b]) => a.localeCompare(b, 'zh-CN', { numeric: true })).map(([key, count]) =>
    `<div><span>${key}</span>${bar(count / max * 100, key)}<strong>${count}</strong></div>`).join('')}</div><p class="resource-note">条形表示各信道观测到的热点数。</p>`;
}

export function formatDwell(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '—';
  const total = Math.floor(seconds);
  if (total < 60) return `${total} 秒`;
  const mins = Math.floor(total / 60);
  if (mins < 60) return `${mins} 分钟`;
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  if (hrs < 24) return remMin ? `${hrs} 小时 ${remMin} 分` : `${hrs} 小时`;
  const days = Math.floor(hrs / 24);
  const remHr = hrs % 24;
  return remHr ? `${days} 天 ${remHr} 小时` : `${days} 天`;
}

function signalBars(trend, weakTh = 35, recoverTh = 45) {
  const items = Array.isArray(trend) ? trend.slice(-12) : [];
  if (!items.length) return '<span class="muted">—</span>';
  const max = Math.max(120, ...items.map(item => Number.isFinite(item.signal) ? item.signal : 0));
  return `<span class="signal-bars" aria-label="信号分值趋势">${items.map(item => {
    const val = Number.isFinite(item.signal) ? item.signal : 0;
    const h = Math.max(16, Math.round(Math.min(1, val / max) * 100));
    const cls = val < weakTh ? 'weak' : val < Math.max(recoverTh, 70) ? 'fair' : 'good';
    return `<i class="${cls}" style="height:${h}%" title="${time(item.at, true)} · 分值 ${shown(item.signal)}"></i>`;
  }).join('')}</span>`;
}

function weakStatusBadge(status, dur) {
  if (status === 'suspected_sticky') {
    return `<span class="mesh-pill warn" title="5GHz 持续弱信号，可能为疑似粘滞或覆盖弱区">疑似粘滞/弱信号${dur ? ' · ' + formatDwell(dur) : ''}</span>`;
  }
  if (status === 'weak_observing') {
    return `<span class="mesh-pill observe">弱信号观察${dur ? ' · ' + formatDwell(dur) : ''}</span>`;
  }
  return '<span class="mesh-pill ok">正常</span>';
}

function roamItemHtml(item) {
  const isNode = item.kind === 'node_roam';
  const tag = isNode ? '<span class="mesh-pill roam">节点漫游</span>' : '<span class="mesh-pill band">频段切换</span>';
  const summary = isNode
    ? `${escape(item.from_label)} (分值 ${shown(item.from_signal)}) → ${escape(item.to_label)} (分值 ${shown(item.to_signal)})`
    : `${escape(item.node_label)} · ${item.from_band === 'wifi5' ? '5 GHz' : '2.4 GHz'} → ${item.to_band === 'wifi5' ? '5 GHz' : '2.4 GHz'} (分值 ${shown(item.to_signal)})`;
  const extra = isNode && Number.isFinite(item.dwell_sec) ? `原节点停留 ${formatDwell(item.dwell_sec)}` : '';
  return `<div class="mesh-roam-row">
    <div><div class="mesh-roam-head">${tag}<strong>${escape(item.name || item.mac)}</strong></div>
      <p>${summary}${extra ? ' · ' + extra : ''}</p></div>
    <time class="mono">${time(item.at, true)}</time>
  </div>`;
}

export function meshPanel() {
  return panel('mesh-panel', 'Mesh 无线监控', '查看设备归属、信号、漫游与持续弱信号',
    '<div class="panel-body" id="mesh-body"></div>',
    '<div class="head-actions"><button type="button" class="button" data-mesh-sync>' + icon('refresh') + '立即同步</button></div>');
}

export function meshBody(data, tab = 'clients', error = null) {
  if (!data) return empty(error ? 'Mesh 监控暂不可用' : '正在读取 Mesh 无线状态');
  if (data.gateway_changed) return empty('网关已变化，旧会话已停用', '请在「设置 → 主路由」重新绑定当前主路由。');
  if (!data.bound) {
    return `<div class="mesh-unbound">${empty('尚未绑定主路由', '在「设置 → 主路由」绑定后，将按配置周期采集 AX5400 与 AX3000 节点状态、无线归属、信号分值及漫游历史。')}
      <div class="button-row mesh-center"><button type="button" class="button primary" data-settings>${icon('settings')}前往设置绑定</button></div></div>`;
  }
  const nodes = data.nodes ?? [];
  const clients = data.clients ?? [];
  const sticky = data.sticky_clients ?? [];
  const roams = data.recent_roams ?? [];
  const cfg = data.config ?? { poll_interval_sec: 60, weak_signal_threshold: 35, recover_signal_threshold: 45, weak_duration_sec: 180 };
  const sum = data.summary ?? {};

  const nodeCards = `<div class="mesh-nodes">${nodes.map(node => {
    const r24 = node.radios?.wifi24;
    const r50 = node.radios?.wifi5;
    const vitals = node.vitals;
    const bwText = bw => bw === '0' ? '自动' : bw ? bw + 'MHz' : '—';
    return `<div class="mesh-node-card">
      <div class="mesh-node-head">
        <div><strong>${escape(node.label || node.name)}</strong><small class="mono">${shown(node.ip)} · ${shown(node.hardware)} · ${node.role === 'main' ? '主节点' : 'Mesh 子节点'}</small></div>
        ${badge(node.online ? 'online' : 'error', node.online ? '在线' : '不可达')}
      </div>
      ${node.error ? `<p class="hint">${escape(node.error)}</p>` : `
      <div class="mesh-node-meta">
        <span>5 GHz：信道 <strong class="mono">${shown(r50?.channel)}</strong> / ${bwText(r50?.bandwidth)} · <strong>${shown(node.sta_counts?.wifi5)}</strong> 台</span>
        <span>2.4 GHz：信道 <strong class="mono">${shown(r24?.channel)}</strong> / ${bwText(r24?.bandwidth)} · <strong>${shown(node.sta_counts?.wifi24)}</strong> 台</span>
        <span>负载 <strong class="mono">${vitals?.cpu_load ?? '—'}</strong> · 内存 <strong class="mono">${vitals?.mem_usage_pct != null ? vitals.mem_usage_pct + '%' : '—'}</strong></span>
      </div>`}
    </div>`;
  }).join('')}</div>`;

  const stickyBanner = sticky.length
    ? `<div class="notice mesh-sticky-notice"><span class="notice-icon">${icon('network')}</span><div><strong>发现 ${sticky.length} 台 5GHz 疑似粘滞 / 持续弱信号终端</strong>（仅监控记录，可能为覆盖弱区或漫游粘滞，不自动踢出）：${sticky.map(item =>
      `${escape(item.name)} @ ${escape(item.node_locale || item.node_name)}（分值 ${shown(item.signal_score)}，持续 ${formatDwell(item.weak_duration_sec)}）`).join('；')}</div></div>`
    : `<p class="resource-note">当前无 5GHz 持续弱信号终端 · 判定条件：信号分值 &lt; ${cfg.weak_signal_threshold} 持续 ≥ ${cfg.weak_duration_sec}s（恢复 ≥ ${cfg.recover_signal_threshold}）· 仅监控不踢出。</p>`;

  const clientRows = clients.length ? `<div class="mesh-client-list">
    <div class="mesh-client-head"><span>终端</span><span>归属节点 / 频段</span><span>信号分值 &amp; 趋势</span><span>节点停留</span><span>状态</span></div>
    ${clients.map(c => `<div class="mesh-client-row">
      <div class="mesh-client-name"><button type="button" class="device-name" data-open="${escape(c.mac)}">${escape(c.name)}</button><small class="mono">${escape(c.mac)}</small></div>
      <div><span class="mesh-node-tag">${escape(c.node_locale || c.node_name)}</span> <small>${escape(c.band_label)}</small></div>
      <div class="mesh-sig-cell"><strong class="mono sig-${escape(c.signal_level)}">${shown(c.signal_score)}</strong>${signalBars(c.signal_trend, cfg.weak_signal_threshold, cfg.recover_signal_threshold)}</div>
      <div class="mono">${formatDwell(c.node_dwell_sec)}</div>
      <div>${weakStatusBadge(c.weak_status, c.weak_duration_sec)}${c.roam_count ? `<small class="mesh-subcount">漫游 ${c.roam_count} 次</small>` : ''}</div>
    </div>`).join('')}
  </div>` : empty('当前未观测到在线无线终端');

  const roamRows = roams.length
    ? `<div class="mesh-roam-list">${roams.map(roamItemHtml).join('')}</div>`
    : empty('暂无节点漫游或频段切换记录', '后台每 ' + cfg.poll_interval_sec + ' 秒单播比对在线终端，轮询失败与设备离线不计为漫游。');

  return `${nodeCards}
    ${data.warning ? `<p class="hint">部分节点采集异常（本次未触发漫游判定）：${escape(data.warning)}</p>` : ''}
    ${stickyBanner}
    <div class="nearby-toolbar mesh-toolbar">
      <div class="segmented">
        <button type="button" data-mesh-tab="clients" aria-pressed="${tab === 'clients'}">无线终端 (${clients.length})</button>
        <button type="button" data-mesh-tab="roams" aria-pressed="${tab === 'roams'}">漫游与切频 (${roams.length})</button>
      </div>
      <small>同步于 ${time(data.sampled_at, true)} · 每 ${shown(data.effective_interval_sec ?? cfg.poll_interval_sec)} 秒采集 · 24h 漫游 ${shown(sum.roams_24h ?? 0)} 次 · 切频 ${shown(sum.band_switches_24h ?? 0)} 次 · 信号值为小米官方分值（非 dBm）</small>
    </div>
    ${tab === 'roams' ? roamRows : clientRows}`;
}

export function routerDeviceMeshHtml(data) {
  const row = data.device;
  const traffic = row?.traffic;
  const w = row?.wireless;
  const cfg = data.config ?? { weak_signal_threshold: 35, recover_signal_threshold: 45 };
  const roams = data.roam_history ?? w?.roam_history ?? [];
  return `<h3>主路由与 Mesh 观测</h3>
    <p class="hint">${data.error ? '上次成功同步' : '同步于'} ${time(data.sampled_at, true)} · 信号值为小米官方分值（非 dBm）</p>
    ${row ? `<dl class="facts compact">
      <div><dt>路由器名称</dt><dd>${shown(row.name)}</dd></div>
      <div><dt>路由器在线状态</dt><dd>${row.online === true ? '在线' : row.online === false ? '离线' : '未采集'}</dd></div>
      ${w ? `
      <div><dt>当前归属节点</dt><dd>${escape(w.node_label)} · ${escape(w.band_label)}</dd></div>
      <div><dt>节点停留时长</dt><dd class="mono">${formatDwell(w.node_dwell_sec)} <small class="muted">(${time(w.node_since, true)} 起)</small></dd></div>
      <div><dt>实时信号分值</dt><dd class="mesh-sig-cell"><strong class="mono sig-${escape(w.signal_level)}">${shown(w.signal_score)}</strong> ${signalBars(w.signal_trend, cfg.weak_signal_threshold, cfg.recover_signal_threshold)}</dd></div>
      <div><dt>5G 弱信号监控</dt><dd>${weakStatusBadge(w.weak_status, w.weak_duration_sec)}</dd></div>` : ''}
      <div><dt>下载 / 上传速率</dt><dd class="mono">${rate(traffic?.rx_bytes_per_sec)} / ${rate(traffic?.tx_bytes_per_sec)}</dd></div>
      <div><dt>累计下载 / 上传</dt><dd class="mono">${bytes(traffic?.rx_bytes)} / ${bytes(traffic?.tx_bytes)}</dd></div>
    </dl>` : '<p class="hint">主路由本次未观测到此设备。</p>'}
    ${roams.length ? `<div class="mesh-drawer-roams"><h4>漫游与频段切换历史</h4>${roams.slice(0, 6).map(roamItemHtml).join('')}</div>` : ''}`;
}
