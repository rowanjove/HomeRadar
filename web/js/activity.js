import { badge, empty, escape, icon, link, panel, shown, time } from './ui.js?v=2.1.0-rc.3';
import { options } from './devices.js?v=2.1.0-rc.3';

export const eventTypes = { device: '设备', network: '网络', system: '系统', service: '服务', automation: '自动化' };
const eventIcons = { device: 'devices', network: 'network', system: 'chip', service: 'services', automation: 'clock' };
const statusLabels = { not_configured: '未配置', configured: '已配置', disabled: '已停用', idle: '等待计划', never: '暂无记录' };
const statusBadge = status => badge(status ?? 'unknown', statusLabels[status]);

export function eventList(events, error, compact = false) {
  if (!events?.length) return empty(error ? '活动接口暂不可用' : '暂无活动记录',
    error ? '' : '新设备、网络扫描和服务变化会记录在这里。');
  return `<ol class="event-list ${compact ? 'compact' : ''}">${events.map(event => `<li>
    <span class="event-icon">${icon(eventIcons[event.type] ?? 'activity')}</span>
    <div><strong>${shown(event.title)}${event.count > 1 ? ` <small class="new-tag">×${event.count}</small>` : ''}</strong>${event.detail ? `<p>${shown(event.detail)}</p>` : ''}</div>
    <div class="event-meta"><span>${eventTypes[event.type] ?? '其他'}</span><time class="mono">${time(event.at, true)}</time></div>
  </li>`).join('')}</ol>`;
}

export function eventsPanel(preview, selected, severity = 'all') {
  return panel('events-panel', '最近活动', preview ? '' : '保留最近 30 天内至多 1,000 条事件（支持防抖去重与分类过滤）', `
    <div class="panel-body" id="events-body"></div>${preview ? '' : '<div class="panel-foot"><span id="event-count"></span><button id="events-more" class="button" hidden>加载更多</button></div>'}`,
  preview ? link('activity', '查看记录') : `<div class="head-actions"><select id="event-type" aria-label="活动分类">${options({ all: '全部类型', ...eventTypes }, selected)}</select><select id="event-severity" aria-label="严重级别">${options({ all: '全部级别', info: '信息', warn: '警告', error: '异常' }, severity)}</select></div>`);
}

const serviceNames = { singbox: 'sing-box', picoclaw: 'PicoClaw', dailycheckin: '每日自动签到', pushplus: 'PushPlus' };
const serviceIcons = { singbox: 'network', picoclaw: 'services', dailycheckin: 'clock', pushplus: 'activity' };
const legacyState = value => value === true ? 'running' : value === false ? 'stopped' : 'unknown';
export const servicePanel = preview => panel('service-panel', '服务与任务', preview ? '后台进程与计划任务' : '进程状态与业务检测分别记录',
  '<div class="panel-body" id="service-body"></div>', preview ? link('services', '服务详情') : '');

export function serviceRows(data, legacy, preview) {
  const items = data?.services ?? Object.keys(serviceNames).map(key => ({
    id: key, status: ['singbox', 'picoclaw'].includes(key) ? legacyState(legacy?.[key]) :
      key === 'pushplus' && legacy?.[key] ? 'configured' : 'unknown',
  }));
  return `<ul class="service-list">${items.map(service => {
    const key = service.id;
    const details = serviceFacts(service);
    const label = serviceNames[key] ?? service.name ?? key;
    return `<li><div class="service-line"><span class="event-icon">${icon(serviceIcons[key] ?? 'services')}</span><div>
      <strong>${escape(label)}</strong><p>${details[0]?.[1] ?? '详情未采集'}</p></div><div class="service-status">${statusBadge(service.status)}
      ${!preview && service.checked_at ? `<time class="mono" title="最近检查">${time(service.checked_at)}</time>` : ''}</div>
      ${preview ? '' : `<button class="icon-button" data-service="${escape(key)}" aria-label="${escape(label)}详情">${icon('arrow')}</button>`}</div></li>`;
  }).join('')}</ul>`;
}

function serviceFacts(service) {
  const checked = ['最近检查', time(service.checked_at, true)];
  if (service.id === 'singbox') return [
    ['节点检测', Number.isFinite(service.available_nodes) ? `${service.available_nodes} / ${shown(service.tested_nodes)} 个近期实测可用` : '暂无近期测速'],
    ['已配置节点', shown(service.total_nodes)],
    ['监听端口', Array.isArray(service.ports) && service.ports.length ? service.ports.map(shown).join('、') : '—'],
    ['测速口径', shown(service.node_source)], ['最近节点检测', time(service.node_checked_at, true)], checked,
  ];
  if (service.id === 'picoclaw') return [
    ['当前模型', shown(service.model)], ['Telegram', statusBadge(service.telegram_status)],
    ['最近成功通信', time(service.telegram_success_at, true)], ['最近连接错误', time(service.telegram_error_at, true)], checked,
  ];
  if (service.id === 'dailycheckin') return [
    ['下次运行', time(service.next_run_at, true)], ['最近执行', time(service.last_run_at, true)], checked,
  ];
  if (service.id === 'pushplus') return [
    ['通道配置', service.configured === true ? '已配置' : service.configured === false ? '未配置' : '未采集'],
    ['最近发送接口结果', statusBadge(service.last_result)], ['最近尝试', time(service.last_attempt_at, true)],
    ['最近成功', time(service.last_success_at, true)], ['最近失败', shown(service.last_error)], checked,
  ];
  return [checked];
}

export function serviceDetails(service) {
  return `<div class="drawer-identity"><span class="device-icon">${icon(serviceIcons[service.id])}</span><div><strong>${escape(serviceNames[service.id] ?? service.id)}</strong><div>${statusBadge(service.status)}</div></div></div>
    <dl class="facts">${serviceFacts(service).map(([key, value]) => `<div><dt>${key}</dt><dd>${value}</dd></div>`).join('')}</dl>
    ${service.id === 'pushplus' ? '<p class="hint">发送接口接受请求后，微信端的送达状态仍需在微信里核对。</p>' : ''}`;
}

export const automationPanel = () => panel('automation-panel', '签到计划', '每日任务与历史执行结果', '<div class="panel-body" id="automation-body"></div>',
  '<button class="button" data-history>执行历史</button>');

export function automationRows(data, error) {
  if (!data?.tasks?.length) return empty(error ? '签到数据暂不可用' : '暂无签到记录');
  return `<div class="task-table"><div class="task-head"><span>平台</span><span>上次结果</span><span>上次执行</span><span>下次计划</span></div>
    ${data.tasks.map(task => `<div class="task-row"><strong>${shown(task.label)}</strong>${statusBadge(task.status)}
    <span class="mono">${time(task.last_run_at, true)}</span><span class="mono">${time(task.next_run_at, true)}</span></div>`).join('')}</div>`;
}

export function historyRows(items) {
  if (!items?.length) return empty('暂无签到执行记录');
  return `<ol class="history-list">${items.map(item => `<li><div><strong>${shown(item.label)}</strong>${statusBadge(item.status)}</div>
    <time class="mono">${time(item.at, true)}</time><p>${shown(item.detail)}</p></li>`).join('')}</ol>`;
}
