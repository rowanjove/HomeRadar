import { channel, refresh, request, setCsrfToken, startPolling, unpack } from './api.js?v=2.1.0-rc.3';
import { canEdit, canPing, deviceDetails, deviceKey, deviceName, devicePanel, renderDeviceRows } from './devices.js?v=2.1.0-rc.3';
import { chartHover, internetBody, internetPanel, meshBody, meshPanel, nearbyBody, nearbyPanel, normalizeNetwork, normalizeSystem, pushTraffic,
  qualityBody, qualityPanel, routerDeviceMeshHtml, systemBody, systemPanel, trafficBody, trafficPanel, wifiBody, wifiPanel } from './monitor.js?v=2.1.0-rc.3';
import { automationPanel, automationRows, eventList, eventsPanel, historyRows, serviceDetails, servicePanel, serviceRows } from './activity.js?v=2.1.0-rc.3';
import { badge, bytes, categories, empty, escape, heading, icon, link, measure, rate, shown, time } from './ui.js?v=2.1.0-rc.3';

const obsPages = { overview: '总览', devices: '设备', network: '网络', activity: '记录' };
const opsPages = { automation: '自动化', proxy: '代理', agent: '智能体', services: '服务', system: '系统' };
const pages = { ...obsPages, ...opsPages };
const deviceControls = { query: '', filter: 'all', type: 'all', connection: 'all', sort: 'lane' };
const state = { snapshots: {}, errors: {}, received: {}, points: [], pings: new Map(), eventType: 'all', eventSeverity: 'all',
  eventPage: null, eventPending: false, wifiView: 'list', meshTab: 'clients', qWin: '1h', view: '', editing: null, open: null, scanning: false };
let opsModulePromise = null;
let opsLoadAttempt = 0;
function loadOps() {
  // Browsers cache failed module fetches by URL. Only retry on explicit navigation/refresh.
  if (!opsModulePromise) {
    const suffix = opsLoadAttempt ? '&retry=' + opsLoadAttempt : '';
    opsModulePromise = import('./ops.js?v=2.1.0-rc.3' + suffix).catch(error => {
      opsModulePromise = null;
      opsLoadAttempt++;
      throw error;
    });
  }
  return opsModulePromise;
}
const main = document.querySelector('#main');
const sidebar = document.querySelector('#sidebar');
const topbar = document.querySelector('#topbar');
const mobile = document.querySelector('#mobile-nav');
const dialog = document.querySelector('#dialog');
const toast = document.querySelector('#toast');
let toastTimer;
let dialogTrigger;
let dialogVersion = 0;
let operationBusy = false;
let trafficEnabled = false;
try { trafficEnabled = localStorage.getItem('homenode.trafficEnabled') === '1'; } catch { /* Optional browser storage. */ }
const get = id => document.getElementById(id);
const deviceData = () => state.snapshots.devices;
const findDevice = key => deviceData()?.devices.find(device => deviceKey(device) === key);
const wifiData = () => state.snapshots.nearby;
const hasExtension = () => Boolean(state.snapshots.health?.version);
const networkData = () => state.view === 'network' || trafficEnabled
  ? state.snapshots.networkNormalized ?? state.snapshots.legacyNetwork
  : state.snapshots.legacyNetwork ?? state.snapshots.networkNormalized;

function setHTML(id, value) {
  const element = get(id);
  if (!element || element._rendered === value) return;
  const focused = element.contains(document.activeElement) ? document.activeElement : null;
  const attrs = ['data-service', 'data-wifi-view', 'data-mesh-tab'];
  const attr = focused && attrs.find(key => focused.hasAttribute(key));
  element.innerHTML = value;
  element._rendered = value;
  if (attr) Array.from(element.querySelectorAll(`[${attr}]`)).find(node => node.getAttribute(attr) === focused.getAttribute(attr))?.focus({ preventScroll: true });
}

function notify(message, failed = false) {
  clearTimeout(toastTimer);
  toast.classList.remove('visible');
  dialog.querySelector('.dialog-toast')?.classList.remove('visible');
  const target = dialog.open ? dialog.querySelector('.dialog-toast') : toast;
  target.textContent = message;
  target.className = (target === toast ? 'toast' : 'dialog-toast') + ' visible' + (failed ? ' failed' : '');
  toastTimer = setTimeout(() => target.classList.remove('visible'), failed ? 5200 : 3000);
}

function navItem(key, label) {
  return `<a href="#${key}" data-route="${key}">${icon(key)}<span>${label}</span></a>`;
}
sidebar.innerHTML = `<a class="brand" href="#overview"><img src="./mark.svg?v=blue" alt="" width="36" height="36"><span><strong>HomeRadar</strong><small>网络与运维中心</small></span></a>
  <div class="nav-label">观测</div><nav class="side-links" aria-label="观测导航">${Object.entries(obsPages).map(([key, label]) => navItem(key, label)).join('')}</nav>
  <div class="nav-label">运维</div><nav class="side-links" aria-label="运维导航">${Object.entries(opsPages).map(([key, label]) => navItem(key, label)).join('')}</nav>
  <div class="side-bottom"><div id="node-side" class="side-node"></div><button class="nav-setting" data-settings>${icon('settings')}<span>设置</span></button></div>`;
topbar.innerHTML = `<div class="crumb"><span>工作台</span><span>/</span><strong id="crumb-current"></strong></div>
  <a href="#overview" class="mobile-brand"><img src="./mark.svg?v=blue" alt="" width="26" height="26">HomeRadar</a>
  <div class="top-actions"><div id="connection" aria-live="polite"></div>
    <button type="button" class="icon-button bordered" data-refresh aria-label="刷新数据" title="刷新数据">${icon('refresh')}</button>
    <button type="button" class="icon-button bordered desktop-setting" data-settings aria-label="设置" title="设置">${icon('settings')}</button></div>`;
mobile.innerHTML = Object.entries(obsPages).slice(0, 3).map(([key, label]) => navItem(key, label)).join('') +
  `<button type="button" id="mobile-more" data-more>${icon('more')}<span>更多</span></button>`;

const overview = () => `${heading('家庭网络', '<span id="network-subtitle">Home</span>', '<span id="overview-sync" class="sync"></span>')}
  <div id="new-notice"></div><section class="stats" id="stats" aria-label="设备统计"></section>
  <div class="overview-grid">
    <div class="overview-column">${devicePanel(true, deviceControls)}${wifiPanel()}${eventsPanel(true, 'all')}</div>
    <div class="overview-column">${systemPanel()}${trafficPanel()}${servicePanel(true)}</div>
  </div>`;
const layouts = {
  overview,
  devices: () => `${heading('局域网设备', '发现、识别和管理家庭网络中的设备。')}${devicePanel(false, deviceControls)}`,
  network: () => `${heading('网络', '查看 Mesh 无线归属、链路质量、设备流量、无线链路和按需外网探测。')}<div class="network-grid">
    ${meshPanel()}${qualityPanel(state.qWin)}${trafficPanel(true)}${wifiPanel()}${internetPanel()}${nearbyPanel()}</div>`,
  services: () => `${heading('服务', '后台服务、计划任务与受控启停控制。')}<div class="services-grid">${servicePanel(false)}${automationPanel()}</div><div id="services-ops-slot" style="margin-top:16px"></div>`,
  activity: () => `${heading('活动记录', '设备变化、网络检测和后台任务的时间线。')}${eventsPanel(false, state.eventType, state.eventSeverity)}`,
  automation: () => `${heading('自动化与签到', '受控低权限定时任务、脚本库与每日自动签到。')}<div id="ops-root">${empty('正在加载自动化中心')}</div>`,
  proxy: () => `${heading('sing-box 代理中心', '策略组切换、结构化节点编辑、订阅更新与配置校验。')}<div id="ops-root">${empty('正在加载代理中心')}</div>`,
  agent: () => `${heading('PicoClaw 智能体', '模型参数、渠道设置、白名单工作区与原生任务。')}<div id="ops-root">${empty('正在加载智能体中心')}</div>`,
  system: () => `${heading('系统治理与备份', '三级负载降级、64 MiB 存储预算、配置快照与审计记录。')}<div id="ops-root">${empty('正在加载系统治理')}</div>`,
};

function activeChannels() {
  const core = ['devices', 'health'];
  if (state.view === 'overview') return [...core, 'mesh', 'system', 'services', 'recent', ...(trafficEnabled ? ['traffic'] : [])];
  if (state.view === 'network') return [...core, 'mesh', trafficEnabled ? 'traffic' : 'network', 'nearby', 'quality-' + state.qWin];
  if (state.view === 'services') return [...core, 'services', 'automations'];
  if (state.view === 'activity') return [...core, 'recent'];
  return core;
}

function navigate() {
  const [name, filter] = location.hash.slice(1).split('/');
  const route = Object.hasOwn(pages, name) ? name : 'overview';
  if (dialog.open) dialog.close();
  state.open = null;
  state.editing = null;
  state.view = route;
  main.dataset.view = route;
  if (route === 'devices' && ['all', 'online', 'offline', 'new'].includes(filter)) {
    Object.assign(deviceControls, { filter, type: 'all', connection: 'all', query: '' });
  }
  main.innerHTML = layouts[route]();
  get('crumb-current').textContent = pages[route];
  for (const anchor of document.querySelectorAll('[data-route]')) {
    if (anchor.dataset.route === route) anchor.setAttribute('aria-current', 'page');
    else anchor.removeAttribute('aria-current');
  }
  get('mobile-more').classList.toggle('current', ['services', 'activity', 'automation', 'proxy', 'agent', 'system'].includes(route));
  window.scrollTo(0, 0);
  render();
  if (route === 'activity') loadEventPage();
  if (['automation', 'proxy', 'agent', 'system'].includes(route) || route === 'services') renderOpsLazy(false);
  for (const key of activeChannels()) refresh(key);
}

function renderConnection() {
  const last = state.received.devices;
  const failed = state.errors.devices;
  const data = deviceData();
  const sampleAge = data?.sampled_at ? Date.now() - Date.parse(data.sampled_at) : Infinity;
  const scanError = data?.scan_error;
  const stale = !Number.isFinite(sampleAge) || sampleAge > 180_000;
  const status = failed ? ['error', '无法连接设备'] : scanError ? ['error', '局域网扫描失败'] : stale ? ['slow', data?.is_scanning ? '正在首次扫描' : scanPaused() ? '资源紧张，已暂停扫描' : '设备数据已过期'] :
    last ? ['online', '连接正常'] : ['unknown', '正在连接'];
  const rLevel = state.snapshots.health?.resource_level;
  const rTag = rLevel && rLevel !== 'normal' ? `<span class="mock-label">${rLevel === 'throttled' ? '节制降级' : '保守降级'}</span>` : '';
  setHTML('connection', (state.snapshots.health?.mode === 'mock' ? '<span class="mock-label">Mock 演示</span>' : '') + rTag + badge(...status));
  setHTML('overview-sync', last ? `<span>${failed || stale ? '上次成功' : '最后同步'}</span> <time class="mono">${time(last)}</time>` : '');
}

function renderStats() {
  const stats = deviceData()?.stats;
  const metrics = [['total', '总设备', 'all'], ['online', '在线设备', 'online'], ['offline', '离线设备', 'offline'], ['new_devices', '新发现', 'new']];
  setHTML('stats', metrics.map(([key, label, filter]) =>
    `<a href="#devices/${filter}" class="stat ${key === 'new_devices' && stats?.[key] > 0 ? 'attention' : ''}"><span>${label}</span>
    <div><strong>${shown(stats?.[key])}</strong><small>台</small></div>${icon('arrow')}</a>`).join(''));
  const count = stats?.new_devices;
  const stickyCount = state.snapshots.mesh?.bound ? (state.snapshots.mesh?.summary?.suspected_sticky ?? 0) : 0;
  const notices = [];
  if (count > 0) notices.push(`<div class="notice"><span class="notice-icon">${icon('scan')}</span><span>有 <strong>${shown(count)}</strong> 台新发现设备待确认</span>${link('devices/new', '查看')}</div>`);
  if (stickyCount > 0) notices.push(`<div class="notice"><span class="notice-icon">${icon('network')}</span><span>有 <strong>${shown(stickyCount)}</strong> 台 5GHz 终端处于持续弱信号 / 疑似粘滞状态</span>${link('network', '查看 Mesh')}</div>`);
  setHTML('new-notice', notices.join(''));
}

function scanPaused() {
  return ['throttled', 'conservative'].includes(state.snapshots.health?.resource_level);
}

function renderDevices() {
  if (!get('device-rows')) return;
  renderDeviceRows(main, deviceData(), deviceControls, state.pings, { preview: state.view === 'overview',
    editing: state.editing, failure: state.errors.devices, scanPaused: scanPaused(), scanning: state.scanning || deviceData()?.is_scanning });
}

function renderMesh() {
  if (!get('mesh-body')) return;
  setHTML('mesh-body', meshBody(state.snapshots.mesh, state.meshTab, state.errors.mesh));
  const syncBtn = main.querySelector('[data-mesh-sync]');
  if (syncBtn) syncBtn.hidden = !state.snapshots.mesh?.bound;
}

function renderNearby() {
  const data = wifiData();
  setHTML('nearby-body', nearbyBody(data, state.wifiView, state.errors.nearby));
  const button = get('wifi-scan');
  if (button) {
    const scanning = state.wifiStarting || data?.scanning;
    button.disabled = !data?.supported || scanning || scanPaused();
    button.title = scanPaused() ? '设备资源紧张，恢复后可扫描' : '';
    const label = scanning ? '扫描中…' : scanPaused() ? '已暂停扫描' : '扫描热点';
    if (button.textContent !== label) button.innerHTML = icon('scan') + label;
  }
}

function render(changed = null) {
  const all = changed === null;
  if (all || changed === 'devices' || changed === 'health') renderConnection();
  if (all || changed === 'devices') { renderStats(); renderDevices(); }
  const networkChanged = all || changed === 'network' || changed === 'system';
  if (networkChanged) {
    const network = networkData();
    setHTML('network-subtitle', `Home${network?.cidr || network?.ip ? ' <span class="slash">·</span> <span class="mono">' + shown(network.cidr ?? network.ip) + '</span>' : ''}`);
    setHTML('node-side', `<span class="side-chip">${icon('chip')}</span><span><strong>Linux 节点</strong><small>${shown(network?.ip ?? network?.iface ?? 'HomeRadar')}</small></span>`);
    if (get('traffic-body')) setHTML('traffic-body', trafficBody(network, state.points, trafficEnabled));
    if (get('wifi-body')) setHTML('wifi-body', wifiBody(network));
    if (get('internet-body')) setHTML('internet-body', internetBody(network));
  }
  if ((all || changed === 'system') && get('system-body')) setHTML('system-body', systemBody(state.snapshots.systemNormalized, state.received.system, state.errors.system));
  if (all || changed === 'traffic' || changed === 'network' || changed === 'system') renderTrafficToggles();
  if (changed === 'health') renderDevices();
  if (all || changed === 'nearby' || changed === 'health') renderNearby();
  const qualityKey = 'quality-' + state.qWin;
  if (all || changed === qualityKey) {
    if (get('quality-body')) setHTML('quality-body', qualityBody(state.snapshots[qualityKey], state.errors[qualityKey], state.qWin));
  }
  if (all || changed === 'mesh') { renderMesh(); if (state.view === 'overview') renderStats(); }
  if ((all || changed === 'services' || changed === 'system') && get('service-body')) setHTML('service-body', serviceRows(state.snapshots.services, state.snapshots.system?.services, state.view === 'overview'));
  if ((all || changed === 'automations') && get('automation-body')) setHTML('automation-body', automationRows(state.snapshots.automations, state.errors.automations));
  if ((all || changed === 'recent') && state.view === 'overview') setHTML('events-body', eventList(state.snapshots.recent?.events, state.errors.recent, true));
  if (all && state.view === 'activity') renderEventPage();
}

function accept(key, response, error) {
  state.errors[key] = error;
  if (!error) {
    const data = unpack(response);
    if (key === 'devices') {
      if (!Array.isArray(data.devices) || !data.stats) throw new Error('设备接口格式异常');
    }
    state.received[key] = Date.now();
    state.snapshots[key] = data;
    if (key === 'devices') for (const id of state.pings.keys()) if (!findDevice(id)) state.pings.delete(id);
    if (key === 'system') {
      state.snapshots.systemNormalized = normalizeSystem(data);
      if (data.network) {
        state.snapshots.legacyNetwork = normalizeNetwork(data.network, !Object.hasOwn(data.network, 'rx_bytes_per_sec'));
      }
    }
    if (key === 'network') {
      state.snapshots.networkNormalized = normalizeNetwork({ ...data, sampled_at: response.sampled_at ?? data.sampled_at });
      if (trafficEnabled && ['overview', 'network'].includes(state.view)) pushTraffic(state.points, networkData());
    }
    if (key === 'recent' && state.view === 'activity' && !state.eventPending) loadEventPage(false, true);
  }
  render(key);
}

for (const [key, path, interval] of [
  ['devices', '/api/devices', 15_000], ['mesh', '/api/router/mesh', 30_000], ['system', '/api/system/status', 15_000],
  ['network', '/api/network/status', 60_000], ['traffic', '/api/network/status', 30_000],
  ['nearby', '/api/network/wifi/nearby', 30_000], ...['1h', '24h', '7d'].map(win => ['quality-' + win, '/api/v2/network/quality?fields=gateway&window=' + win, 60_000]),
  ['services', '/api/services', 30_000], ['automations', '/api/automations', 60_000],
  ['recent', '/api/events?limit=5', 30_000], ['health', '/api/health', 60_000],
]) channel(key, path, interval, (data, error) => accept(key === 'traffic' ? 'network' : key, data, error));

async function loadBootstrap(required = false) {
  try {
    const boot = unpack(await request('/api/v2/bootstrap'));
    state.snapshots.bootstrap = boot;
    setCsrfToken(boot.csrf_token);
  } catch (error) {
    state.snapshots.bootstrap = null;
    setCsrfToken(null);
    if (required) throw error;
  }
}

let opsRender = 0;
function opsContext() {
  const root = get('ops-root') || get('services-ops-slot');
  const version = dialogVersion;
  const current = () => root?.isConnected;
  return {
    bootstrap: state.snapshots.bootstrap,
    notify,
    showDialog: (...args) => {
      if (current() && version === dialogVersion) return showDialog(...args);
    },
    closeDialog: () => { if (dialog.open && version === dialogVersion) dialog.close(); },
    refreshView: () => current() && renderOpsLazy(true),
  };
}

async function renderOpsLazy(force = false) {
  const route = state.view;
  const root = get(route === 'services' ? 'services-ops-slot' : 'ops-root');
  if (!root) return;
  const version = ++opsRender;
  const current = () => version === opsRender && root.isConnected;
  root.setAttribute('aria-busy', 'true');
  try {
    const [, ops] = await Promise.all([loadBootstrap(true), loadOps()]);
    if (!current()) return;
    const ctx = { ...opsContext(), current };
    if (route === 'services') await ops.renderServicesExtension(root, ctx, force);
    else await ops.renderRoute(route, root, ctx, force);
    if (!current() || !ctx.bootstrap?.authenticated) return;
    for (const table of root.querySelectorAll('.ops-table')) {
      const header = table.querySelector('.ops-head');
      if (!header) continue;
      for (const row of table.querySelectorAll('.ops-row')) {
        for (const [index, cell] of Array.from(row.children).entries()) {
          if (index && !cell.matches('.ops-actions') && header.children[index]) {
            cell.dataset.label = header.children[index].textContent;
          }
        }
      }
    }
    const sync = document.createElement('p');
    sync.className = 'ops-sync';
    sync.textContent = '上次读取 ' + time(Date.now());
    root.prepend(sync);
  } catch (error) {
    if (!current()) return;
    if (force && ![401, 403].includes(error.status) && root.querySelector('.ops-stack')) notify('同步失败，保留上次数据：' + error.message, true);
    else root.innerHTML = empty('运维模块加载失败', '请检查与设备的连接，然后重试。') +
      '<button type="button" class="button" data-refresh>重新加载</button>';
  } finally {
    if (current()) root.removeAttribute('aria-busy');
  }
}

function renderTrafficToggles() {
  const label = trafficEnabled ? '关闭实时流量' : '开启实时流量';
  for (const button of document.querySelectorAll('[data-toggle-traffic]')) {
    button.setAttribute('aria-pressed', trafficEnabled);
    if (button.textContent !== label) button.textContent = label;
  }
}

function toggleTraffic() {
  trafficEnabled = !trafficEnabled;
  try { localStorage.setItem('homenode.trafficEnabled', trafficEnabled ? '1' : '0'); } catch { /* Optional browser storage. */ }
  state.points.length = 0;
  render();
  if (trafficEnabled && ['overview', 'network'].includes(state.view)) refresh('traffic', true);
}

function renderEventPage() {
  const page = state.eventPage;
  setHTML('events-body', page || state.errors.eventPage ? eventList(page?.events, state.errors.eventPage) : empty('正在获取活动记录'));
  get('event-count').textContent = page ? `已显示 ${page.events.length} 条` : '';
  const more = get('events-more');
  more.hidden = !page?.next;
  more.disabled = state.eventPending;
  more.textContent = state.eventPending ? '正在加载…' : '加载更多';
}

let eventRequest = 0;
async function loadEventPage(append = false, preserve = false) {
  const cursor = append ? state.eventPage?.next : null;
  if (append && (!cursor || state.eventPending)) return;
  const version = ++eventRequest;
  state.eventPending = true;
  if (state.view === 'activity') renderEventPage();
  try {
    const query = new URLSearchParams({ limit: '50', type: state.eventType, severity: state.eventSeverity });
    if (cursor) query.set('before', cursor);
    const data = unpack(await request('/api/events?' + query));
    if (version !== eventRequest) return;
    const old = state.eventPage;
    let events = append ? old.events.concat(data.events) : data.events;
    let next = data.next ?? null;
    if (preserve && old && data.next && old.events.length >= 50) {
      const overlap = old.events.findIndex(e => e.id === data.events.at(-1)?.id);
      if (overlap >= 0) {
        const seen = new Set(events.map(e => e.id));
        events = events.concat(old.events.slice(overlap + 1).filter(e => !seen.has(e.id)));
        next = old.next;
      }
    }
    state.eventPage = { events, next };
    state.errors.eventPage = null;
  } catch (error) {
    if (version !== eventRequest) return;
    state.errors.eventPage = error;
    if (append) notify(error.message, true);
  } finally {
    if (version === eventRequest) {
      state.eventPending = false;
      if (state.view === 'activity') renderEventPage();
    }
  }
}

function showDialog(title, body, kind = 'drawer', trigger) {
  if (!dialog.open) dialogTrigger = trigger ?? document.activeElement;
  dialog.className = kind;
  dialog.innerHTML = `<header class="dialog-head"><h2 id="dialog-title">${title}</h2><button class="icon-button" data-close aria-label="关闭" autofocus>${icon('close')}</button></header><div class="dialog-body">${body}</div><div class="dialog-toast" role="status"></div>`;
  if (!dialog.open) dialog.showModal();
  else dialog.querySelector('[data-close]').focus();
  return ++dialogVersion;
}

async function openDevice(key, trigger, edit = false) {
  const device = findDevice(key);
  if (!device) return notify('设备记录已变化', true);
  state.open = key;
  const routerSection = canEdit(device) && state.snapshots.health?.router_binding
    ? '<section id="router-device" class="detail-history" hidden></section>' : '';
  const version = showDialog('设备详情', deviceDetails(device, state.pings.get(key), empty('正在读取设备活动'), routerSection), 'drawer', trigger);
  if (routerSection) loadRouterDevice(device.mac, version);
  if (edit) dialog.querySelector('[name="name"]')?.focus();
  try {
    const data = unpack(await request('/api/events?' + new URLSearchParams({ limit: '8', device: device.mac ?? device.ip })));
    if (dialogVersion === version) {
      const more = data.next ? '<div class="button-row"><button type="button" class="button" data-device-activity>查看全部</button></div>' : '';
      setHTML('detail-history', eventList(data.events, null, true) + more);
    }
  } catch (error) {
    if (dialogVersion === version) setHTML('detail-history', empty(error.status === 404 ? '设备历史接口未部署' : '设备历史暂不可用'));
  }
}

const deviceActivity = { key: '', pages: [], index: 0, pending: false };

function renderDeviceActivity(version) {
  if (dialogVersion !== version) return;
  const page = deviceActivity.pages[deviceActivity.index];
  setHTML('device-activity', page ? eventList(page.events, null, true) : empty('正在读取活动'));
  const label = get('activity-page');
  if (label && page) label.textContent = `第 ${deviceActivity.index + 1} 页 · 本页 ${page.events.length} 条`;
  const prev = dialog.querySelector('[data-activity-move="-1"]');
  const next = dialog.querySelector('[data-activity-move="1"]');
  if (prev) prev.disabled = deviceActivity.pending || deviceActivity.index === 0;
  if (next) next.disabled = deviceActivity.pending || !page?.next;
}

async function loadDeviceActivity(version, device, index) {
  if (dialogVersion !== version || deviceActivity.pending || index < 0) return;
  if (deviceActivity.pages[index]) {
    deviceActivity.index = index;
    renderDeviceActivity(version);
    return;
  }
  const before = index > 0 ? deviceActivity.pages[index - 1]?.next : null;
  if (index > 0 && !before) return;
  deviceActivity.pending = true;
  renderDeviceActivity(version);
  let failed = false;
  try {
    const query = new URLSearchParams({ limit: '20', device: device.mac ?? device.ip });
    if (before) query.set('before', before);
    const data = unpack(await request('/api/events?' + query));
    if (dialogVersion !== version) return;
    deviceActivity.pages[index] = { events: data.events ?? [], next: data.next ?? null };
    deviceActivity.index = index;
  } catch (error) {
    failed = true;
    if (dialogVersion === version) setHTML('device-activity', empty('设备活动暂不可用', escape(error.message)));
  } finally {
    deviceActivity.pending = false;
  }
  if (failed || dialogVersion !== version) {
    const prev = dialog.querySelector('[data-activity-move="-1"]');
    const next = dialog.querySelector('[data-activity-move="1"]');
    if (prev) prev.disabled = index === 0;
    if (next) next.disabled = false;
    return;
  }
  renderDeviceActivity(version);
}

async function openDeviceActivity(trigger) {
  const device = findDevice(state.open);
  if (!device) return;
  deviceActivity.key = deviceKey(device);
  deviceActivity.pages = [];
  deviceActivity.index = 0;
  deviceActivity.pending = false;
  const version = showDialog('设备活动', `<p class="hint" id="activity-page">正在读取</p><div id="device-activity">${empty('正在读取活动')}</div>
    <div class="button-row"><button type="button" class="button" data-activity-move="-1" disabled>上一页</button>
    <button type="button" class="button" data-activity-move="1" disabled>下一页</button>
    <button type="button" class="button" data-back>返回详情</button></div>`, 'drawer', trigger);
  await loadDeviceActivity(version, device, 0);
}

async function acknowledgeAll(button) {
  if (operationBusy) return;
  const count = (deviceData()?.devices ?? []).filter(device => device.is_new && canEdit(device)).length;
  if (!count) return;
  operationBusy = true;
  button.disabled = true;
  try {
    const response = await request('/api/device/acknowledge-all', { method: 'POST', body: {} });
    await refresh('devices', true, true);
    refresh('recent', true);
    const updated = response.updated ?? 0;
    notify(updated ? `已标记 ${updated} 台设备为已知` : '没有待确认的新设备');
  } catch (error) {
    notify(error.message, true);
  } finally {
    operationBusy = false;
    if (button.isConnected) button.disabled = false;
    render();
  }
}

function openMenu(key, trigger) {
  const device = findDevice(key);
  if (!device) return;
  state.open = key;
  showDialog(escape(deviceName(device)), `<div class="menu-actions"><button class="button" data-open="${escape(key)}">${icon('devices')}查看详情</button>
    <button class="button" data-edit="${escape(key)}" ${canEdit(device) ? '' : 'disabled'}>修改设备资料</button>
    <button class="button" data-ping="${escape(key)}" ${canPing(device) ? '' : 'disabled'}>立即 Ping</button>
    ${device.is_new && canEdit(device) ? '<button class="button" data-ack>标记已知</button>' : ''}
    <button class="button danger" data-forget ${canEdit(device) ? '' : 'disabled'}>忘记此设备</button></div>`, 'popover', trigger);
}

function settings(trigger) {
  const health = state.snapshots.health;
  const version = showDialog('工作台设置', `<dl class="facts"><div><dt>数据来源</dt><dd>同源 HomeRadar API</dd></div>
    <div><dt>运行模式</dt><dd>${hasExtension() ? shown(state.snapshots.health.mode === 'mock' ? 'Mock 演示 · 样例数据' : '节点采集') : '旧版接口兼容'}</dd></div>
    <div><dt>管理访问</dt><dd>${health?.management_auth ? (health.management_unlocked ? '已解锁' : '需要管理密钥') : '局域网同源'}</dd></div>
    <div><dt>同步策略</dt><dd>前台分级刷新 · 后台暂停</dd></div>
    <div><dt>最近设备 API 响应</dt><dd>${time(state.received.devices, true)}</dd></div>
    <div><dt>最近成功扫描</dt><dd>${time(state.snapshots.devices?.sampled_at, true)}</dd></div>
    ${state.snapshots.devices?.scan_error ? `<div><dt>扫描状态</dt><dd>${escape(state.snapshots.devices.scan_error)}</dd></div>` : ''}</dl>
    ${health?.management_auth && !health.management_unlocked ? '<form id="auth-form" class="edit-form"><label>管理密钥<input type="password" name="key" required maxlength="512" autocomplete="current-password"></label><div class="button-row"><button class="button primary" type="submit">解锁管理操作</button></div></form>' : ''}
    <div class="button-row"><button class="button" data-refresh>${icon('refresh')}立即同步</button></div>
    <section class="detail-history"><h3>流量采样</h3><p class="hint">开启后，当前浏览器每 30 秒刷新一次流量图表。</p><div class="button-row"><button type="button" class="button" data-toggle-traffic></button></div></section>
    <section class="detail-history"><h3>活动记录</h3><div id="activity-settings"><p class="hint">正在读取活动类别…</p></div></section>
    <section class="detail-history"><h3>主路由</h3><div id="router-settings"><p class="hint">正在检查主路由绑定…</p></div></section>`, 'drawer', trigger);
  renderTrafficToggles();
  loadActivitySettings(version);
  loadRouterSettings(version);
}

function activitySettings(data) {
  const selected = new Set(data.categories ?? []);
  const boxes = Object.entries(categories).map(([value, label]) =>
    `<label><input type="checkbox" name="category" value="${escape(value)}"${selected.has(value) ? ' checked' : ''}>${escape(label)}</label>`).join('');
  const hours = Number.isFinite(data.quiet_hours) ? data.quiet_hours : 6;
  return `<form id="activity-form" class="edit-form"><div class="check-list">${boxes}</div>
    <p class="hint">勾选的类别会显示在活动记录中，上下线每次都记。未勾选的类别不出现在总记录里；同一台设备的上线、离线和 IP 变化至少间隔 ${hours} 小时才保留一条。打开某台设备时，仍可以看到它自己的活动。</p>
    <div class="button-row"><button class="button primary" type="submit">保存活动类别</button></div></form>`;
}

async function loadActivitySettings(version) {
  try {
    const data = unpack(await request('/api/activity-settings'));
    if (dialogVersion === version) setHTML('activity-settings', activitySettings(data));
  } catch (error) {
    if (dialogVersion === version) setHTML('activity-settings', `<p class="hint">${escape(error.message)}</p>`);
  }
}

function routerSettings(data) {
  const canWrite = !state.snapshots.health?.management_auth || state.snapshots.health?.management_unlocked;
  const bound = data.bound && !data.gateway_changed;
  const cfg = data.config ?? { poll_interval_sec: 60, weak_signal_threshold: 35, recover_signal_threshold: 45, weak_duration_sec: 180 };
  return `<dl class="facts compact">
    <div><dt>当前网关</dt><dd class="mono">${shown(data.gateway)}</dd></div>
    <div><dt>绑定状态</dt><dd>${data.gateway_changed ? '网关已变化 · 需要重新绑定' : bound ? shown(data.model) + ' · ' + shown(data.router) : '未绑定'}</dd></div>
    ${bound ? `<div><dt>最近同步</dt><dd>${time(data.sampled_at, true)}</dd></div>
      <div><dt>Mesh 节点</dt><dd>${shown(data.mesh_nodes_online)} / ${shown(data.mesh_nodes_total)} 在线 · 无线 ${shown(data.wireless_online)} 台</dd></div>
      <div><dt>路由器观测</dt><dd>${shown(data.device_count)} 台设备 · 24h 漫游 ${shown(data.roams_24h ?? 0)} 次</dd></div>` : ''}
    </dl>
    ${data.error ? `<p class="hint">保留上次同步数据。 ${escape(data.error)}</p>` : ''}
    ${bound ? `<div class="button-row"><button type="button" class="button primary" data-router-action="sync" ${canWrite ? '' : 'disabled'}>${icon('refresh')}同步主路由</button>
      ${data.can_manage ? '<button type="button" class="button" data-router-action="unbind">解除绑定</button>' : ''}</div>` : ''}
    ${canWrite ? `<form id="router-config-form" class="edit-form" method="post">
      <div class="mesh-config-grid">
        <label>轮询间隔 (秒)<input name="poll_interval_sec" type="number" min="30" max="300" value="${cfg.poll_interval_sec}" required></label>
        <label>5G 弱信号阈值<input name="weak_signal_threshold" type="number" min="10" max="80" value="${cfg.weak_signal_threshold}" required></label>
        <label>恢复信号阈值<input name="recover_signal_threshold" type="number" min="15" max="100" value="${cfg.recover_signal_threshold}" required></label>
        <label>持续弱信号时长 (秒)<input name="weak_duration_sec" type="number" min="60" max="1800" value="${cfg.weak_duration_sec}" required></label>
      </div>
      <div class="button-row"><button type="submit" class="button">保存监控阈值</button></div>
      <p class="hint">仅只读单播监控与记录，不踢出终端。信号阈值为小米官方信号分值（非 dBm）。</p>
    </form>` : ''}
    ${data.can_manage && canWrite && (!bound || data.error) ? `<form id="router-form" class="edit-form" method="post">
      <label>用户名（可选）<input name="username" placeholder="留空使用 admin" maxlength="80" autocomplete="off"></label>
      <label>路由器管理员密码<input name="password" type="password" maxlength="256" required autocomplete="off"></label>
      <div class="button-row"><button type="submit" class="button primary" ${data.gateway ? '' : 'disabled'}>绑定并同步</button></div>
      <p class="hint">支持小米 RA74 主路由及自动发现 RA81 Mesh 子节点。仅在内存保留会话与 TLS 指纹，不保存密码。</p>
    </form>` : !data.can_manage && (!bound || data.error) ? '<p class="hint">绑定需要通过 SSH 转发打开本机页面。电脑运行 <code>ssh -N -L 8848:127.0.0.1:8848 linux-node</code> 后，访问 <a class="text-link" href="http://127.0.0.1:8848/">127.0.0.1:8848</a>。绑定后将每 60 秒自动单播采集。</p>' : ''}`;
}

async function loadRouterSettings(version) {
  try {
    const data = unpack(await request('/api/router/status'));
    if (dialogVersion === version) setHTML('router-settings', routerSettings(data));
  } catch (error) {
    if (dialogVersion === version) setHTML('router-settings', `<p class="hint">${error.status === 404 ? '主路由绑定接口未部署' : escape(error.message)}</p>`);
  }
}

async function loadRouterDevice(mac, version) {
  try {
    const data = unpack(await request('/api/router/device?' + new URLSearchParams({ mac })));
    const section = get('router-device');
    if (dialogVersion !== version || !section) return;
    if (data.gateway_changed) {
      setHTML('router-device', '<h3>主路由与 Mesh 观测</h3><p class="hint">当前网关已变化，旧路由数据已停用。请在设置中重新绑定主路由。</p>');
      section.hidden = false;
      return;
    }
    if (!data.bound) return;
    setHTML('router-device', routerDeviceMeshHtml(data));
    section.hidden = false;
  } catch {
    // Device details remain available when the optional source is unreachable.
  }
}

async function routerAction(action, control, body = {}) {
  if (operationBusy) return;
  operationBusy = true;
  const version = dialogVersion;
  control.disabled = true;
  const labelHtml = control.innerHTML;
  control.textContent = action === 'unbind' ? '正在解绑…' : '正在同步…';
  try {
    const data = unpack(await request('/api/router/' + action, { method: 'POST', body, timeout: 24000 }));
    refresh('devices', true, true);
    refresh('mesh', true, true);
    if (dialogVersion !== version) return;
    setHTML('router-settings', routerSettings(data));
    notify(action === 'unbind' ? '已解除主路由绑定' : '主路由与 Mesh 同步完成');
  } catch (error) {
    if (dialogVersion === version) {
      if (action === 'sync') await loadRouterSettings(version);
      if (dialogVersion === version) notify(error.message, true);
    }
  } finally {
    if (control.isConnected) {
      control.disabled = false;
      control.innerHTML = labelHtml;
    }
    operationBusy = false;
  }
}

function patchDevice(response) {
  const updated = response.device;
  if (!updated || !deviceData()) return;
  const data = deviceData();
  const index = data.devices.findIndex(device => deviceKey(device) === deviceKey(updated));
  if (index >= 0) data.devices[index] = updated;
}

async function changeDevice(device, changes, control) {
  if (operationBusy || !canEdit(device)) return false;
  operationBusy = true;
  if (control) control.disabled = true;
  try {
    const response = await request('/api/device/update', { method: 'POST', body: { mac: device.mac, ...changes } });
    patchDevice(response);
    await refresh('devices', true, true);
    refresh('recent', true);
    return true;
  } catch (error) {
    notify(error.message, true);
    return false;
  } finally {
    operationBusy = false;
    if (control) control.disabled = false;
    render();
  }
}

function inlineEdit(button) {
  const key = button.dataset.open;
  const device = findDevice(key);
  if (state.editing || !device || !canEdit(device)) return;
  const wrapper = button.closest('.device-name-block');
  if (!wrapper) return;
  state.editing = key;
  const form = document.createElement('form');
  form.className = 'inline-edit';
  const input = document.createElement('input');
  input.maxLength = 40;
  input.value = device.name ?? '';
  input.placeholder = deviceName(device);
  input.setAttribute('aria-label', '编辑设备名称');
  form.append(input);
  wrapper.replaceWith(form);
  input.select();
  const finish = () => {
    const row = form.closest('.device-row');
    state.editing = null;
    if (row) row._markup = null;
    renderDevices();
    row?.querySelector('[data-open]')?.focus({ preventScroll: true });
  };
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!input.value.trim()) return notify('请输入设备名称', true);
    const saved = await changeDevice(device, { name: input.value.trim(), expected_name: device.name ?? '' }, input);
    finish();
    if (saved) notify('名称已保存');
  });
  input.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !operationBusy) finish();
  });
  input.addEventListener('blur', () => { if (!operationBusy && state.editing === key) finish(); });
}

async function pingDevice(key) {
  const device = findDevice(key);
  if (!device || !canPing(device) || [...state.pings.values()].some(item => item.state === 'pending')) return;
  if (Date.now() - (state.pings.get(key)?.at ?? 0) < 2500) return notify('请稍后再测试');
  state.pings.set(key, { state: 'pending', message: '正在测试…' });
  const update = () => {
    renderDevices();
    if (dialog.open && state.open === key) {
      const info = state.pings.get(key);
      if (get('detail-ping')) get('detail-ping').textContent = info.message;
      const button = dialog.querySelector('[data-ping]');
      if (button) button.disabled = info.state === 'pending';
    }
  };
  update();
  let result;
  try {
    const data = unpack(await request('/api/ping?' + new URLSearchParams({ ip: device.ip }), { timeout: 5000 }));
    const status = data.result ?? (data.online ? 'ok' : 'timeout');
    result = status === 'ok' ? { state: 'ok', latency: data.latency_ms, message: Number.isFinite(data.latency_ms) ? measure(data.latency_ms, 'ms') : '收到 ICMP 响应' } :
      status === 'unreachable' ? { state: 'unreachable', message: '无法连接' } :
      status === 'timeout' ? { state: 'timeout', message: '请求超时 · ICMP 无响应' } : { state: 'error', message: '测试失败' };
  } catch (error) {
    result = { state: 'error', message: '测试失败 · ' + error.message };
  }
  state.pings.set(key, { ...result, at: Date.now() });
  update();
  notify(deviceName(device) + ' · ' + result.message, result.state !== 'ok');
}

async function scanDevices() {
  if (state.scanning || deviceData()?.is_scanning) return;
  state.scanning = true;
  renderDevices();
  const before = deviceData()?.last_scan;
  try {
    await request('/api/scan', { method: 'POST', body: {} });
    notify('正在扫描局域网');
    const deadline = Date.now() + 52_000;
    while (Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, document.hidden ? 5000 : 1200));
      if (document.hidden) continue;
      await refresh('devices', true);
      const data = deviceData();
      if (!data?.is_scanning && data?.scan_error && !state.errors.devices) throw new Error(data.scan_error);
      if (!data?.is_scanning && data?.last_scan !== before && !state.errors.devices) {
        notify('局域网扫描完成');
        refresh('recent', true);
        return;
      }
    }
    notify('未能确认扫描结果，请稍后查看最近扫描时间', true);
  } catch (error) {
    notify('扫描未完成 · ' + error.message, true);
  } finally {
    state.scanning = false;
    renderDevices();
  }
}

async function scanWifi() {
  if (state.wifiStarting || wifiData()?.scanning) return;
  state.wifiStarting = true;
  const before = wifiData()?.scanned_at;
  renderNearby();
  try {
    await request('/api/network/wifi/scan', { method: 'POST', body: {} });
    const deadline = Date.now() + 23_000;
    while (Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, document.hidden ? 5000 : 1300));
      if (document.hidden) continue;
      await refresh('nearby', true);
      const data = wifiData();
      if (data?.scanning || state.errors.nearby) continue;
      if (data?.error) throw new Error(data.error);
      if (data?.scanned_at !== before) return notify('周边热点扫描完成');
    }
    notify('未能确认周边热点扫描结果', true);
  } catch (error) {
    notify(error.message, true);
  } finally {
    state.wifiStarting = false;
    renderNearby();
  }
}

async function forgetDevice() {
  const device = findDevice(state.open);
  if (!device || !canEdit(device)) return;
  showDialog('忘记此设备', `<p class="confirm-text">将移除 <strong>${escape(deviceName(device))}</strong> 的保存记录。此操作仅移除已保存的设备记录，不会断开设备连接或阻止其再次被发现。</p>
    <div class="button-row"><button class="button" data-back>取消</button><button class="button danger strong" data-confirm-forget>确认忘记</button></div>`, 'popover');
}

async function confirmForget(button) {
  const device = findDevice(state.open);
  if (!device || operationBusy) return;
  operationBusy = true;
  button.disabled = true;
  try {
    await request('/api/device/delete', { method: 'POST', body: { mac: device.mac } });
    if (dialog.open) dialog.close();
    await refresh('devices', true, true);
    refresh('recent', true);
    notify('已忘记此设备');
  } catch (error) {
    notify(error.message, true);
  } finally {
    operationBusy = false;
    button.disabled = false;
  }
}

async function openHistory(trigger) {
  const version = showDialog('签到执行历史', '<div id="automation-history">' + empty('正在读取签到历史') + '</div>', 'drawer', trigger);
  try {
    const data = unpack(await request('/api/automations/history?limit=50'));
    if (dialogVersion === version) setHTML('automation-history', historyRows(data.items));
  } catch (error) {
    if (dialogVersion === version) setHTML('automation-history', empty('签到历史暂不可用', escape(error.message)));
  }
}

async function copyAddress(field) {
  const value = findDevice(state.open)?.[field];
  if (!value) return;
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value);
    else {
      const input = document.createElement('textarea');
      input.value = value;
      input.className = 'sr-only';
      dialog.append(input);
      input.select();
      const ok = document.execCommand('copy');
      input.remove();
      if (!ok) throw new Error();
    }
    notify(field.toUpperCase() + ' 已复制');
  } catch {
    notify('无法访问剪贴板，可在详情中手动复制', true);
  }
}

function refreshAll() {
  for (const key of activeChannels()) refresh(key, true);
  if (Object.hasOwn(opsPages, state.view)) renderOpsLazy(true);
  notify('正在同步数据');
}

const clicks = [
  ['[data-refresh]', refreshAll],
  ['[data-settings]', settings],
  ['[data-router-action]', button => routerAction(button.dataset.routerAction, button)],
  ['[data-mesh-sync]', button => routerAction('sync', button)],
  ['[data-mesh-tab]', button => { state.meshTab = button.dataset.meshTab; renderMesh(); }],
  ['[data-toggle-traffic]', toggleTraffic],
  ['[data-more]', button => showDialog('更多', `<div class="menu-actions">${link('automation', '自动化')}${link('proxy', '代理')}${link('agent', '智能体')}${link('services', '服务')}${link('activity', '记录')}${link('system', '系统')}<button class="button" data-settings>${icon('settings')}设置</button></div>`, 'popover', button)],
  ['[data-internet-check]', async button => {
    button.disabled = true;
    try {
      const internet = unpack(await request('/api/v2/network/internet-check', { method: 'POST', body: {}, timeout: 16000 }));
      if (state.snapshots.networkNormalized) state.snapshots.networkNormalized.internet = internet;
      if (state.snapshots.legacyNetwork) state.snapshots.legacyNetwork.internet = internet;
      render('network');
      notify('外网连通性检测完成');
    } catch (e) { notify(e.message, true); }
    finally { if (button.isConnected) button.disabled = false; }
  }],
  ['[data-qwin]', async button => {
    state.qWin = button.dataset.qwin;
    for (const b of main.querySelectorAll('[data-qwin]')) b.setAttribute('aria-pressed', b.dataset.qwin === state.qWin);
    const key = 'quality-' + state.qWin;
    render(key);
    await refresh(key, true);
  }],
  ['[data-close]', () => dialog.close()],
  ['[data-open]', button => openDevice(button.dataset.open, button)],
  ['[data-menu]', button => openMenu(button.dataset.menu, button)],
  ['[data-edit]', button => openDevice(button.dataset.edit, button, true)],
  ['[data-ping]', button => pingDevice(button.dataset.ping)],
  ['[data-copy]', button => copyAddress(button.dataset.copy)],
  ['[data-forget]', forgetDevice],
  ['[data-confirm-forget]', confirmForget],
  ['[data-back]', () => openDevice(state.open)],
  ['#ack-all', acknowledgeAll],
  ['[data-device-activity]', button => openDeviceActivity(button)],
  ['[data-activity-move]', button => {
    const device = findDevice(deviceActivity.key || state.open);
    if (device) loadDeviceActivity(dialogVersion, device, deviceActivity.index + Number(button.dataset.activityMove));
  }],
  ['[data-ack]', async button => {
    const device = findDevice(state.open);
    if (device && await changeDevice(device, { clear_new: true }, button)) {
      if (dialog.open) openDevice(deviceKey(device));
      notify('已标记为已知设备');
    }
  }],
  ['[data-filter]', button => { deviceControls.filter = button.dataset.filter; renderDevices(); }],
  ['#scan-button', scanDevices],
  ['#wifi-scan', scanWifi],
  ['[data-wifi-view]', button => { state.wifiView = button.dataset.wifiView; renderNearby(); }],
  ['#events-more', () => loadEventPage(true)],
  ['[data-history]', openHistory],
  ['[data-service]', button => {
    const id = button.dataset.service;
    const service = state.snapshots.services?.services.find(item => item.id === id);
    showDialog('服务详情', serviceDetails(service ?? { id, status: 'unknown' }), 'drawer', button);
  }],
];
document.addEventListener('click', event => {
  if (event.target === dialog) return dialog.close();
  // Pointer activation waits for the second click to support inline editing.
  const name = event.target.closest('.device-name');
  if (name && event.detail > 0 && matchMedia('(hover: hover) and (pointer: fine)').matches) {
    clearTimeout(name._clickTimer);
    if (event.detail === 1) name._clickTimer = setTimeout(() => openDevice(name.dataset.open, name), 260);
    return;
  }
  for (const [selector, handle] of clicks) {
    const target = event.target.closest(selector);
    if (target) {
      handle(target);
      return;
    }
  }
  if (['automation', 'proxy', 'agent', 'services', 'system'].includes(state.view)) {
    const control = event.target.closest('button[type=button], button:not([type])');
    if (!control || control.disabled) return;
    const ctx = opsContext();
    control.disabled = true;
    loadOps().then(ops => control.isConnected && ops.handleOpsClick(control, ctx))
      .catch(err => notify(err.message, true))
      .finally(() => { if (control.isConnected) control.disabled = false; });
  }
  const row = event.target.closest('.device-row');
  if (row && !event.target.closest('form')) openDevice(row.dataset.key, row.querySelector('[data-open]'));
});
main.addEventListener('dblclick', event => {
  const button = event.target.closest('.device-name');
  if (button) {
    clearTimeout(button._clickTimer);
    inlineEdit(button);
  }
});
main.addEventListener('input', event => {
  if (event.target.id !== 'device-search') return;
  deviceControls.query = event.target.value;
  renderDevices();
});
main.addEventListener('change', event => {
  const { id, value } = event.target;
  if (id === 'device-type') deviceControls.type = value;
  if (id === 'device-connection') deviceControls.connection = value;
  if (id === 'device-sort') deviceControls.sort = value;
  if (id === 'event-type' || id === 'event-severity') {
    if (id === 'event-type') state.eventType = value;
    else state.eventSeverity = value;
    state.eventPage = null;
    loadEventPage();
  }
  if (['automation', 'proxy', 'agent', 'services', 'system'].includes(state.view)) {
    loadOps().then(ops => ops.handleOpsChange(event.target, opsContext())).catch(err => notify(err.message, true));
  }
  renderDevices();
});
main.addEventListener('pointermove', event => chartHover(event, state.points));
main.addEventListener('pointerout', event => {
  if (event.target.closest('#traffic-chart') && !event.relatedTarget?.closest?.('#traffic-chart') && get('chart-tip')) get('chart-tip').hidden = true;
});
// Handle both inline and drawer management forms before native navigation.
document.addEventListener('submit', async event => {
  const form = event.target;
  if (!form.matches('form[data-ops-form]')) return;
  event.preventDefault();
  if (form.dataset.saving) return;
  form.dataset.saving = '1';
  const button = form.querySelector('[type=submit]');
  if (button) button.disabled = true;
  const ctx = opsContext();
  try {
    const ops = await loadOps();
    if (form.isConnected) await ops.handleOpsSubmit(form, ctx);
  } catch (error) {
    notify(error.message, true);
  } finally {
    delete form.dataset.saving;
    if (button?.isConnected) button.disabled = false;
  }
});

dialog.addEventListener('submit', async event => {
  if (event.target.id === 'activity-form') {
    event.preventDefault();
    const form = event.target;
    const version = dialogVersion;
    const button = form.querySelector('button');
    const selected = [...form.querySelectorAll('input[name="category"]:checked')].map(input => input.value);
    button.disabled = true;
    try {
      const data = unpack(await request('/api/activity-settings', { method: 'POST', body: { categories: selected } }));
      if (dialogVersion === version) setHTML('activity-settings', activitySettings(data));
      refresh('recent', true);
      if (state.view === 'activity') loadEventPage();
      notify('活动类别已保存');
    } catch (error) {
      notify(error.message, true);
      if (button.isConnected) button.disabled = false;
    }
    return;
  }
  if (event.target.id === 'router-config-form') {
    event.preventDefault();
    const form = event.target;
    const version = dialogVersion;
    const button = form.querySelector('button');
    button.disabled = true;
    try {
      const body = {
        poll_interval_sec: Number(form.elements.poll_interval_sec.value),
        weak_signal_threshold: Number(form.elements.weak_signal_threshold.value),
        recover_signal_threshold: Number(form.elements.recover_signal_threshold.value),
        weak_duration_sec: Number(form.elements.weak_duration_sec.value),
      };
      const data = unpack(await request('/api/router/config', { method: 'POST', body }));
      if (dialogVersion === version) setHTML('router-settings', routerSettings(data));
      refresh('mesh', true);
      notify('Mesh 监控阈值已保存');
    } catch (error) {
      notify(error.message, true);
    } finally {
      if (button.isConnected) button.disabled = false;
    }
    return;
  }
  if (event.target.id === 'router-form') {
    event.preventDefault();
    const form = event.target;
    const body = { username: form.elements.username.value, password: form.elements.password.value };
    form.elements.password.value = '';
    await routerAction('bind', form.querySelector('button'), body);
    return;
  }
  if (event.target.id === 'auth-form') {
    event.preventDefault();
    const button = event.target.querySelector('button');
    const version = dialogVersion;
    button.disabled = true;
    try {
      const ops = await loadOps();
      await ops.unlockManagement(event.target.elements.key.value);
      await loadBootstrap();
      await refresh('health', true, true);
      if (dialog.open && version === dialogVersion) settings();
      renderOpsLazy(true);
      notify('管理操作已解锁');
    } catch (error) {
      notify(error.message, true);
    } finally {
      button.disabled = false;
    }
    return;
  }
  if (event.target.id !== 'edit-device') return;
  event.preventDefault();
  const device = findDevice(state.open);
  if (!device) return;
  const form = event.target;
  const name = form.elements.name.value.trim();
  const vendor = form.elements.vendor.value.trim();
  const category = form.elements.category.value;
  const connection = form.elements.connection.value;
  const previous = form.dataset;
  if (!name && form.elements.name.value) return notify('名称不能只包含空格', true);
  const changes = {};
  if (name !== (previous.initialName ?? device.name ?? '')) {
    if (!name) return notify('请输入设备名称', true);
    changes.name = name;
    changes.expected_name = previous.initialName ?? device.name ?? '';
  }
  if (vendor !== (previous.initialVendor ?? device.vendor ?? '')) {
    changes.vendor = vendor;
    changes.expected_vendor = previous.initialVendor ?? device.vendor ?? '';
  }
  if (category !== (previous.initialCategory ?? device.category)) {
    changes.category = category;
    changes.expected_category = previous.initialCategory ?? device.category ?? '';
  }
  if (connection !== (previous.initialConnection || 'auto')) {
    changes.connection = connection;
    changes.expected_connection = previous.initialConnection || 'auto';
  }
  if (!Object.keys(changes).length) return notify('设备资料没有变化');
  const version = dialogVersion;
  if (await changeDevice(device, changes, form.querySelector('[type=submit]'))) {
    if (dialog.open && version === dialogVersion) openDevice(deviceKey(device));
    notify('设备资料已保存');
  }
});
dialog.addEventListener('close', () => {
  if (dialog.open) return;
  dialogVersion++;
  const key = state.open;
  state.open = null;
  dialog.replaceChildren();
  const fallback = key && Array.from(main.querySelectorAll('[data-open]')).find(button => button.dataset.open === key);
  const trigger = dialogTrigger?.isConnected ? dialogTrigger : fallback;
  trigger?.focus({ preventScroll: true });
  dialogTrigger = null;
});
window.addEventListener('hashchange', navigate);
document.querySelector('.skip').addEventListener('click', event => {
  event.preventDefault();
  main.focus();
});
navigate();
loadBootstrap();
refresh('health', true);
startPolling(activeChannels, renderConnection);
