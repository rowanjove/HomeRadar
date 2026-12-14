const drawings = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  devices: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 21h8m-4-5v5"/>',
  network: '<path d="M3 8a15 15 0 0 1 18 0M6 12a10 10 0 0 1 12 0m-9 4a5 5 0 0 1 6 0"/><circle cx="12" cy="20" r=".7"/>',
  services: '<rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 6.5h.1M8 17.5h.1m4-11h4m-4 11h4"/>',
  activity: '<path d="M4 4v16h16M7 14l4-4 3 3 5-6"/>',
  automation: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/><path d="M16 3l3 3M5 6L8 3"/>',
  proxy: '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  agent: '<rect x="5" y="7" width="14" height="12" rx="3"/><path d="M12 3v4M9 12h.1M15 12h.1M9 16h6"/>',
  system: '<path d="M12 3l8 4v5c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V7l8-4z"/><path d="M9 12l2 2 4-4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="m9 3-.6 2.6-2.1 1.2-2.6-.7-2 3.4 2 1.8v2.4l-2 1.8 2 3.4 2.6-.7 2.1 1.2.6 2.6h4l.6-2.6 2.1-1.2 2.6.7 2-3.4-2-1.8v-2.4l2-1.8-2-3.4-2.6.7-2.1-1.2L13 3Z" transform="translate(1 -.5)"/>',
  router: '<rect x="3" y="12" width="18" height="8" rx="2"/><path d="M6 12V6m12 6V6M7 16h.1m4 0h.1m4.9 0h2"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>',
  computer: '<rect x="4" y="4" width="16" height="12" rx="2"/><path d="M2 20h20m-12-4v4m4-4v4"/>',
  tv: '<rect x="3" y="5" width="18" height="13" rx="2"/><path d="M7 21h10"/>',
  iot: '<path d="m3 11 9-7 9 7v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1Z"/><circle cx="12" cy="14" r="2.5"/>',
  other: '<rect x="5" y="5" width="14" height="14" rx="3"/><path d="M9 12h6m-3-3v6"/>',
  search: '<circle cx="10.5" cy="10.5" r="5.5"/><path d="m15 15 4 4"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5m-4 0a7 7 0 0 1 12-5l3 5M4 12l3 5a7 7 0 0 0 12-5"/>',
  scan: '<path d="M8 3H5a2 2 0 0 0-2 2v3m13-5h3a2 2 0 0 1 2 2v3M3 16v3a2 2 0 0 0 2 2h3m13-5v3a2 2 0 0 1-2 2h-3M7 12h10"/><circle cx="12" cy="12" r="2"/>',
  arrow: '<path d="M5 12h14m-5-5 5 5-5 5"/>',
  down: '<path d="M12 5v14m-5-5 5 5 5-5"/>',
  up: '<path d="M12 19V5m-5 5 5-5 5 5"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  check: '<path d="m5 12 5 5L19 7"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
  chip: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4m6-4v4M9 18v4m6-4v4M2 9h4m-4 6h4m12-6h4m-4 6h4"/><rect x="10" y="10" width="4" height="4" rx=".4"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  play: '<path d="M8 5l11 7-11 7V5z"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
};

export const icon = name => `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${drawings[name] ?? drawings.other}</svg>`;
export const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));
export const shown = value => value === null || value === undefined || value === '' ? '—' : escape(value);
export const num = (value, digits = 1) => Number.isFinite(value) ? Number(value.toFixed(digits)).toLocaleString('zh-CN', { maximumFractionDigits: digits }) : '—';
export const measure = (value, unit, digits) => Number.isFinite(value) ? `${num(value, digits)} ${unit}` : '—';
export const bytes = value => {
  if (!Number.isFinite(value) || value < 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const index = Math.min(units.length - 1, Math.floor(Math.log(Math.max(value, 1)) / Math.log(1024)));
  return measure(value / 1024 ** index, units[index]);
};
export const rate = value => Number.isFinite(value) ? bytes(value) + '/s' : '—';
export const categories = { router: '路由器', phone: '手机', computer: '电脑', tv: '电视', iot: '智能家居', other: '其他' };
export const states = {
  online: '在线', offline: '离线', unknown: '未知', running: '运行中', stopped: '已停止',
  error: '异常', success: '成功', failed: '失败', partial: '部分成功', skipped: '已跳过',
  connected: '可连接', slow: '高延迟', unreachable: '不可连接',
  normal: '正常', throttled: '节制降级', conservative: '保守降级',
  good: '良好', degraded: '有波动',
};
export const badge = (state, text = states[state] ?? '未采集') => `<span class="status ${escape(state)}"><i></i>${escape(text)}</span>`;
export function date(value) {
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)) {
    value = value.replace(' ', 'T');
  }
  const result = value === null || value === undefined ? new Date(NaN) : new Date(value);
  return Number.isFinite(result.getTime()) ? result : null;
}
export const time = (value, full = false) => date(value)?.toLocaleString('zh-CN', {
  ...(full ? { month: '2-digit', day: '2-digit' } : {}), hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
}) ?? '—';
export function relative(value) {
  const timestamp = date(value);
  if (!timestamp) return '—';
  const elapsed = (Date.now() - timestamp) / 1000;
  if (elapsed < -60) return time(value, true);
  if (elapsed < 60) return '刚刚';
  if (elapsed < 3600) return `${Math.floor(elapsed / 60)} 分钟前`;
  if (elapsed < 86400) return `${Math.floor(elapsed / 3600)} 小时前`;
  return `${Math.floor(elapsed / 86400)} 天前`;
}
export function frequencyChannel(mhz) {
  if (mhz === 2484) return 14;
  if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
  if (mhz >= 4910 && mhz <= 4980) return (mhz - 4000) / 5;
  if (mhz >= 5000 && mhz < 5925) return (mhz - 5000) / 5;
  if (mhz === 5935) return 2;
  if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
  return null;
}
export const heading = (title, subtitle, actions = '') => `<div class="page-heading"><div><h1>${title}</h1><p>${subtitle}</p></div>${actions}</div>`;
export const panel = (id, title, sub, body, action = '', cls = '') => `<section class="panel ${cls}" id="${id}"><header class="panel-head"><div><h2>${title}</h2>${sub ? `<p>${sub}</p>` : ''}</div>${action}</header>${body}</section>`;
export const link = (route, label) => `<a class="text-link" href="#${route}">${label} ${icon('arrow')}</a>`;
export const empty = (title, detail = '') => `<div class="empty"><strong>${title}</strong>${detail ? `<span>${detail}</span>` : ''}</div>`;
