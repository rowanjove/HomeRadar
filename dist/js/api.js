export class ApiError extends Error {
  constructor(message, status, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const inflight = new Map();
const channels = new Map();
let csrfToken = null;
const messages = {
  401: '管理操作需要登录', 403: '服务器拒绝此次操作', 404: '采集接口未部署',
  409: '记录已变化或任务正在运行，请刷新后重试', 429: '操作过于频繁，请稍后重试',
  507: '设备磁盘空间严重不足，操作已拒绝',
};

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function getCsrfToken() {
  return csrfToken;
}

export function request(path, { method = 'GET', body, timeout = path.startsWith('/api/v2/') ? (method === 'GET' ? 14000 : 32000) : 8000 } = {}) {
  const key = method + ' ' + path;
  if (method === 'GET' && inflight.has(key)) return inflight.get(key).promise;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;

  const promise = (async () => {
    try {
      const response = await fetch(path, {
        method, signal: controller.signal, cache: 'no-store', credentials: 'same-origin',
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok || !data || data.status === 'error' || data.success === false) {
        const reason = data?.error?.message ?? data?.message ?? data?.error;
        throw new ApiError(typeof reason === 'string' && reason.length < 180 ? reason :
          messages[response.status] || '接口返回异常', response.status, data?.error?.code);
      }
      return data;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      const reason = controller.signal.aborted ? '请求超时' : '无法连接设备';
      throw new ApiError(method === 'GET' ? reason : reason + '，结果未确认，请先刷新核对', 0);
    } finally {
      clearTimeout(timer);
      if (method === 'GET') inflight.delete(key);
    }
  })();
  if (method === 'GET') inflight.set(key, { controller, promise });
  return promise;
}

export function unpack(response) {
  return response.data ?? response;
}

export function channel(name, path, interval, onResult) {
  channels.set(name, { path, interval, onResult, failures: 0, due: 0, pending: null });
}

export async function refresh(name, force = false, afterPending = false) {
  const item = channels.get(name);
  if (!item || document.hidden) return;
  if (item.pending) {
    await item.pending;
    if (!afterPending || document.hidden) return;
    if (item.pending) return item.pending;
  }
  if (!force && Date.now() < item.due) return;
  item.pending = (async () => {
    try {
      item.onResult(await request(item.path), null);
      item.failures = 0;
    } catch (error) {
      item.failures++;
      item.onResult(null, error);
    } finally {
      item.pending = null;
      item.due = Date.now() + Math.min(600_000, item.interval * 2 ** Math.min(5, item.failures));
    }
  })();
  return item.pending;
}

export function startPolling(active, onTick) {
  const tick = () => {
    if (document.hidden) return;
    for (const name of active()) refresh(name);
    onTick();
  };
  setInterval(tick, 1000);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    for (const name of active()) refresh(name, true);
  });
  window.addEventListener('pagehide', () => {
    for (const { controller } of inflight.values()) controller.abort();
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted) for (const name of active()) refresh(name, true);
  });
  tick();
}
