import { badge, bytes, categories, empty, escape, icon, measure, panel, rate, relative, shown, time } from './ui.js?v=2.1.0-rc.3';

export const deviceName = device => device.name?.trim() || device.detected_name || device.hostname || device.ip || device.mac || '未识别设备';
export const deviceKey = device => String(device.id || device.mac?.toLowerCase() || device.ip || '');
export const deviceType = device => Object.hasOwn(categories, device.category) ? device.category : 'other';
const macPattern = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
export const canEdit = device => macPattern.test(device.mac || '');
const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
export const canPing = device => ipv4Pattern.test(device.ip || '') && device.ip.split('.').every(part => Number(part) < 256);
const numericIP = ip => canPing({ ip }) ? ip.split('.').reduce((a, b) => a * 256 + Number(b), 0) : Infinity;
const searchFields = device => [deviceName(device), device.router_name, device.ip, device.mac, device.vendor].join(' ').toLocaleLowerCase('zh-CN');
const filters = { all: '全部', online: '在线', offline: '离线', new: '新发现' };
const connections = { wired: '网线', wifi24: '2.4 GHz', wifi5: '5 GHz', wifi: '无线', unknown: '未知' };
const wireless = new Set(['wifi24', 'wifi5', 'wifi']);
const connectionOf = device => Object.hasOwn(connections, device.connection) ? device.connection : 'unknown';
const sorters = { lane: '分组', active: '最近活跃', traffic: '实时流量', name: '名称', ip: 'IP 地址', latency: '延迟', first: '首次发现' };
const previewSorters = { active: '最近活跃', name: '名称', ip: 'IP 地址', latency: '延迟', first: '首次发现' };
const tail = ip => {
  const parts = String(ip ?? '').split('.');
  const octet = Number(parts[3]);
  return parts.length === 4 && Number.isInteger(octet) && octet >= 0 && octet <= 255 ? octet : 512;
};
const screenType = device => deviceType(device) === 'computer' || deviceType(device) === 'phone';
const laneOf = device => {
  if (device.is_local) return 0;
  if (device.is_gateway) return 1;
  if (deviceType(device) === 'router') return 2;
  const link = connectionOf(device);
  if (link === 'wired' && !screenType(device)) return 3;
  if (screenType(device)) return 4;
  if (wireless.has(link)) return 5;
  return 6;
};
const byTail = (a, b) => tail(a.ip) - tail(b.ip) || numericIP(a.ip) - numericIP(b.ip);
const orderDevices = (a, b, preview, sort) => {
  if (preview) return (sort === 'lane' ? sorts.active : sorts[sort] || sorts.active)(a, b);
  const laneDiff = laneOf(a) - laneOf(b);
  if (laneDiff) return laneDiff;
  if (sort && sort !== 'lane') {
    const diff = (sorts[sort] || sorts.lane)(a, b);
    if (diff) return diff;
  }
  return byTail(a, b);
};
const ranks = { online: 1, unknown: 2, offline: 3 };
const newest = (a, b) => String(b.last_seen_at ?? b.last_seen ?? '').localeCompare(String(a.last_seen_at ?? a.last_seen ?? ''));
const sorts = {
  active: (a, b) => (a.is_new ? 0 : ranks[a.status] ?? 2) - (b.is_new ? 0 : ranks[b.status] ?? 2) || newest(a, b),
  traffic: (a, b) => ((b.router_traffic?.rx_bytes_per_sec ?? -1) + (b.router_traffic?.tx_bytes_per_sec ?? -1)) - ((a.router_traffic?.rx_bytes_per_sec ?? -1) + (a.router_traffic?.tx_bytes_per_sec ?? -1)),
  name: (a, b) => deviceName(a).localeCompare(deviceName(b), 'zh-CN', { numeric: true }),
  ip: (a, b) => numericIP(a.ip) - numericIP(b.ip),
  latency: (a, b) => (a.latency_ms ?? Infinity) - (b.latency_ms ?? Infinity),
  first: (a, b) => String(b.first_seen_at ?? b.first_seen ?? '').localeCompare(String(a.first_seen_at ?? a.first_seen ?? '')),
};

export function options(values, selected) {
  return Object.entries(values).map(([value, label]) => `<option value="${escape(value)}"${selected === value ? ' selected' : ''}>${escape(label)}</option>`).join('');
}

export function devicePanel(preview, controls) {
  return panel('device-panel', '局域网设备', '', `
    <div class="device-tools">
      <label class="search">${icon('search')}<input id="device-search" type="search" aria-label="搜索设备" placeholder="搜索名称、IP、MAC 或厂商" value="${escape(controls.query)}" autocomplete="off"></label>
      <select id="device-type" aria-label="筛选设备类型">${options({ all: '所有类型', ...categories }, controls.type)}</select>
      ${preview ? '' : `<select id="device-connection" aria-label="筛选连接方式">${options({ all: '所有连接', wired: '网线', wifi: '全部无线', wifi24: '2.4 GHz', wifi5: '5 GHz', unknown: '未知' }, controls.connection)}</select>`}
      <select id="device-sort" aria-label="排序方式">${options(preview ? previewSorters : sorters, preview && controls.sort === 'lane' ? 'active' : controls.sort)}</select>
    </div>
    <div class="device-filter" aria-label="筛选设备状态">
      ${Object.entries(filters).map(([key, title]) => `<button type="button" data-filter="${key}" aria-pressed="${controls.filter === key}">${title}</button>`).join('')}
    </div>
    <div class="device-table" role="table" aria-label="设备列表">
      <div class="device-table-head device-grid" role="row"><span role="columnheader">设备</span><span role="columnheader">IP 地址</span>${preview ? '' : '<span role="columnheader">连接方式</span>'}<span role="columnheader">状态</span><span role="columnheader">延迟</span><span role="columnheader">最近活跃</span><span role="columnheader"><span class="sr-only">操作</span></span></div>
      <div id="device-rows" role="rowgroup"></div>
    </div>
    <div id="device-empty"></div>
    <footer class="panel-foot"><span id="device-count"></span>${preview ? `<a href="#devices" class="text-link">全部设备 ${icon('arrow')}</a>` : '<span id="connection-source"></span><span id="scan-time"></span>'}</footer>`,
  `<div class="head-actions">${preview ? '' : '<button type="button" class="button" id="ack-all" hidden>一键标记已知</button>'}<button type="button" class="button primary" id="scan-button"></button></div>`, preview ? 'device-panel' : 'device-panel full-devices');
}

function rowMarkup(device, ping, preview) {
  const key = escape(deviceKey(device));
  const type = deviceType(device);
  const status = Object.hasOwn(ranks, device.status) ? device.status : 'unknown';
  const connection = connections[connectionOf(device)];
  const meshShort = device.mesh_node_locale || device.mesh_node || '';
  const hasSig = Number.isFinite(device.wifi_signal);
  const tr = device.router_traffic;
  const trNote = !preview && tr && Number.isFinite(tr.rx_bytes_per_sec) && tr.rx_bytes_per_sec >= 1024
    ? ` · ↓${rate(tr.rx_bytes_per_sec)}` : '';
  const linkDetail = !preview && (meshShort || hasSig || trNote)
    ? `${connection}${meshShort ? ' · ' + escape(meshShort) : ''}${hasSig ? ' (' + device.wifi_signal + ')' : ''}${trNote}`
    : connection;
  const stickyMark = !preview && device.weak_status === 'suspected_sticky'
    ? '<span class="mesh-pill warn" title="5GHz 持续弱信号 / 疑似粘滞">弱信号</span>' : '';
  const delay = ping?.state === 'pending' ? '测试中' : ping?.state === 'timeout' ? '超时' :
    ping?.state === 'unreachable' ? '不可达' : measure(ping?.latency ?? device.latency_ms, 'ms');
  return `
    <div role="cell" class="device-identity">
      <span class="device-icon type-${type}">${icon(type)}</span>
      <div class="device-name-block">
        <div class="device-name-line"><button type="button" class="device-name" data-open="${key}" title="${escape(deviceName(device))}">${escape(deviceName(device))}</button>${!preview && device.is_local ? '<span class="local-tag">本机</span>' : device.is_new ? '<span class="new-tag">新发现</span>' : ''}${stickyMark}</div>
        <span class="device-sub" title="${escape(device.vendor || categories[type])}">${escape(device.vendor || categories[type])}</span>
      </div>
    </div>
    <span role="cell" class="device-ip mono" data-ip="${escape(device.ip)}">${shown(device.ip)}${preview ? '' : `<span class="mobile-link"> · ${linkDetail}</span>`}</span>
    ${preview ? '' : `<span role="cell" class="device-link" title="${device.connection_source === 'user' ? '手动指定的连接方式' : device.is_local ? '本机网卡' : hasSig ? '路由器观测节点与官方信号分值（非 dBm）' : '主路由上次同步的连接方式'}">${linkDetail}</span>`}
    <span role="cell" class="device-state">${badge(status)}</span>
    <span role="cell" class="device-delay mono">${delay}</span>
    <span role="cell" class="device-seen" title="${time(device.last_seen_at ?? device.last_seen, true)}">${relative(device.last_seen_at ?? device.last_seen)}</span>
    <span role="cell"><button type="button" class="icon-button row-menu" data-menu="${key}" aria-label="${escape(deviceName(device))}的操作">${icon('more')}</button></span>`;
}

export function renderDeviceRows(root, data, controls, pingResults, { preview, editing, failure, scanning, scanPaused }) {
  const group = root.querySelector('#device-rows');
  if (!group) return;
  const query = controls.query.trim().toLocaleLowerCase('zh-CN');
  const selected = (data?.devices ?? []).filter(device => deviceKey(device) &&
    (controls.filter === 'all' || (controls.filter === 'new' ? device.is_new : device.status === controls.filter)) &&
    (controls.type === 'all' || controls.type === deviceType(device)) &&
    (preview || controls.connection === 'all' || (controls.connection === 'wifi' ? wireless.has(device.connection) : controls.connection === connectionOf(device))) &&
    (!query || searchFields(device).includes(query))).sort((a, b) => orderDevices(a, b, preview, controls.sort));
  const list = preview && !query && controls.filter === 'all' && controls.type === 'all' ? selected.slice(0, 7) : selected;
  const prior = new Map(Array.from(group.children, row => [row.dataset.key, row]));
  for (const [index, device] of list.entries()) {
    const key = deviceKey(device);
    const row = prior.get(key) ?? document.createElement('div');
    prior.delete(key);
    row.dataset.key = key;
    row.className = 'device-row device-grid';
    row.setAttribute('role', 'row');
    const markup = rowMarkup(device, pingResults.get(key), preview);
    if (editing !== key && row._markup !== markup) {
      const focusedAction = row.contains(document.activeElement) ? document.activeElement : null;
      row.innerHTML = markup;
      if (focusedAction?.matches('[data-open], [data-menu]')) row.querySelector(focusedAction.hasAttribute('data-open') ? '[data-open]' : '[data-menu]')?.focus({ preventScroll: true });
      row._markup = markup;
    }
    if (group.children[index] !== row && editing !== key) group.insertBefore(row, group.children[index] ?? null);
  }
  for (const [key, row] of prior) {
    if (editing !== key) row.remove();
  }
  const placeholder = root.querySelector('#device-empty');
  placeholder.innerHTML = group.children.length ? '' : !data ? failure
    ? empty('设备清单暂不可用', '连接恢复后会自动更新。') : empty('正在获取设备清单')
    : data.devices.length ? empty('没有匹配的设备', '试试调整搜索或筛选条件。') : empty('尚未发现设备', '点击重新扫描，获取当前局域网设备。');
  root.querySelector('.device-table').classList.toggle('no-rows', !group.children.length);
  root.querySelector('#device-count').textContent = data ? `显示 ${list.length} / ${selected.length === data.devices.length ? data.devices.length : selected.length} 台设备` : '设备清单';
  const scanTime = root.querySelector('#scan-time');
  if (scanTime) scanTime.textContent = '最近扫描 ' + time(data?.last_scan, true);
  const source = root.querySelector('#connection-source');
  if (source) source.textContent = data?.router_sampled_at ? '主路由同步 ' + time(data.router_sampled_at, true) : '绑定并同步主路由后可识别其他设备的连接方式';
  for (const button of root.querySelectorAll('[data-filter]')) button.setAttribute('aria-pressed', button.dataset.filter === controls.filter);
  const ack = root.querySelector('#ack-all');
  if (ack) {
    const count = (data?.devices ?? []).filter(device => device.is_new && canEdit(device)).length;
    ack.hidden = count === 0;
    ack.disabled = count === 0 || scanning;
    const ackLabel = count ? `一键标记已知 (${count})` : '一键标记已知';
    if (ack.textContent !== ackLabel) ack.textContent = ackLabel;
  }
  const scanButton = root.querySelector('#scan-button');
  const label = scanning ? '扫描中…' : scanPaused ? '已暂停扫描' : '重新扫描';
  if (scanButton.textContent !== label) scanButton.innerHTML = icon('scan') + label;
  scanButton.disabled = scanning || !data || scanPaused;
  scanButton.title = scanPaused ? '设备资源紧张，恢复后可扫描' : '';
}

export function deviceDetails(device, ping, history, routerSection = '') {
  const type = deviceType(device);
  const editable = canEdit(device);
  const id = escape(deviceKey(device));
  return `
    <div class="drawer-identity"><span class="device-icon type-${type}">${icon(type)}</span><div><strong>${escape(deviceName(device))}</strong><div class="muted">${shown(device.vendor)} · ${categories[type]}</div></div></div>
    <dl class="facts">
      <div><dt>IP 地址</dt><dd class="mono">${shown(device.ip)}</dd></div>
      <div><dt>MAC 地址</dt><dd class="mono">${shown(device.mac)}</dd></div>
      <div><dt>连接状态</dt><dd>${badge(device.status)}</dd></div>
      <div><dt>最近 Ping</dt><dd class="mono" id="detail-ping">${ping?.message ? escape(ping.message) : measure(device.latency_ms, 'ms')}</dd></div>
      <div><dt>首次发现</dt><dd>${time(device.first_seen_at ?? device.first_seen, true)}</dd></div>
      <div><dt>最近响应</dt><dd>${time(device.last_seen_at ?? device.last_seen, true)}</dd></div>
    </dl>
    <div class="button-row"><button class="button" data-ping="${id}" ${canPing(device) && ping?.state !== 'pending' ? '' : 'disabled'}>立即 Ping</button>
      <button class="button" data-copy="ip" ${device.ip ? '' : 'disabled'}>复制 IP</button>
      <button class="button" data-copy="mac" ${device.mac ? '' : 'disabled'}>复制 MAC</button></div>
    ${editable ? `<form id="edit-device" class="edit-form" data-initial-name="${escape(device.name ?? '')}" data-initial-category="${escape(device.category ?? '')}" data-initial-vendor="${escape(device.vendor ?? '')}" data-initial-connection="${escape(device.connection_source === 'user' && Object.hasOwn(connections, device.connection) ? device.connection : 'auto')}">
      <label>设备名称<input name="name" maxlength="40" value="${escape(device.name)}" placeholder="${escape(deviceName(device))}"></label>
      <label>设备品牌<input name="vendor" maxlength="40" value="${escape(device.vendor ?? '')}" placeholder="例如 小米、华为"></label>
      <label>设备分类<select name="category">${options(categories, type)}</select></label>
      <label>连接方式<select name="connection">${options({ auto: '跟随主路由', wired: '网线', wifi24: '2.4 GHz', wifi5: '5 GHz', wifi: '无线' }, device.connection_source === 'user' && Object.hasOwn(connections, device.connection) ? device.connection : 'auto')}</select></label>
      <div class="button-row"><button class="button primary" type="submit">保存修改</button>
      ${device.is_new ? '<button class="button" type="button" data-ack>标记已知</button>' : ''}</div>
    </form>` : '<p class="hint">此设备没有可用的 MAC 地址，无法保存设备备注或分类。</p>'}
    ${routerSection}
    <section class="detail-history"><h3>设备活动</h3><div id="detail-history">${history}</div></section>
    ${editable ? '<div class="detail-danger"><button class="button danger" data-forget>忘记此设备</button></div>' : ''}`;
}
