# HomeRadar API

API 与面板同源，使用 UTF‑8 JSON。除设备兼容接口外，读取接口通常返回：

```json
{"status":"ok","sampled_at":"2026-01-01T00:00:00+00:00","data":{}}
```

扩展接口的错误通常返回 HTTP 状态码和简短 JSON：

```json
{"status":"error","error":"请求参数无效"}
```

为兼容旧设备接口，`/api/ping`、`/api/device/update`、`/api/device/delete`、`/api/device/acknowledge` 和批量确认在部分参数或保存失败场景可能只返回 `{"error":"…"}`，调用方必须同时检查 HTTP 状态码和 JSON 中的 `error`。连接被提前关闭表示服务端异常或未捕获的系统依赖错误，应查看服务日志。

## 请求边界

服务默认监听 `127.0.0.1:8848`，并校验 Host、来源和当前 LAN。扩展接口要求同源；六个兼容接口（`/api/devices`、`/api/ping`、`/api/system/status`、`/api/scan`、`/api/device/update`、`/api/device/delete`）支持受信任 LAN Origin 的有限 CORS 和 OPTIONS 预检。不要把服务直接暴露到公网。

节点启动必须配置 `HOMENODE_MANAGEMENT_KEY_FILE`。写操作除 `/api/auth` 外需要有效会话 Cookie，或 `Authorization: Bearer <key>`。密钥文件必须是 24–512 个 ASCII 字符。基础观测接口可匿名读取，仅在可信本机使用。

请求体必须是 `application/json`，兼容接口上限 4096 字节，V2 默认 16384 字节，脚本、工作区和节点导入上限 327680 字节，且必须为 JSON 对象。读取接口使用 `Cache-Control: no-store`。

## 设备与扫描

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/devices` | 返回设备数组、统计、最近扫描、扫描错误和采样时间。设备以 MAC 关联。 |
| POST | `/api/scan` | 接受 `{}`，启动 ARP 扫描；扫描中返回 409，手动触发冷却返回 429。 |
| GET | `/api/ping?ip=…` | 只允许当前 IPv4 LAN，返回 `result: ok/timeout/unreachable/error`、`online` 和延迟。 |
| POST | `/api/device/update` | `{mac, name?, category?, clear_new?, expected_name?, expected_category?}`；名称 1–40 字符，支持冲突检测。 |
| POST | `/api/device/delete` | `{mac}`，删除保存记录；设备再次出现时可重新发现。 |
| POST | `/api/device/acknowledge` | `{mac}`，清除单台设备的新发现标记。 |
| POST | `/api/device/acknowledge-all` | `{}`，清除全部新发现标记，返回 `acknowledged_count`。 |

设备分类为 `router`、`phone`、`computer`、`tv`、`iot`、`other`。名称、分类、状态和延迟中的不可用值以 `null` 或省略表示；随机 MAC 会形成新的设备记录。

### 管理认证

`POST /api/auth` 接受 `{"key":"<management-key>"}`。成功返回 `status` 和 `csrf_token` 并设置 `homenode_session`（HttpOnly、SameSite=Strict）Cookie。浏览器可先从 `GET /api/auth/challenge` 获取 nonce，再提交 nonce 与 HMAC-SHA256 十六进制签名。Cookie 会话在 V2 写入时须带 `X-CSRF-Token`。错误返回 401（密钥错误）、429（登录冷却）或 403（来源不受信任）。建议浏览器使用 Cookie，不要把密钥写入 URL；脚本客户端也可使用 `Authorization: Bearer <key>`。

## V2

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/v2/bootstrap` | 当前会话、助手可用性、采样计划和资源状态 |
| GET | `/api/v2/network/quality?window=1h` | 网关和 Mesh 质量，支持 1h、24h、7d |
| POST | `/api/v2/network/internet-check` | 手动发起外网检测，会访问第三方站点 |
| GET | `/api/v2/automation/overview`、`/api/v2/proxy/overview`、`/api/v2/agent/overview` | 需要认证的运维摘要 |
| GET | `/api/v2/services/list`、`/api/v2/system/overview` | 需要认证的服务和系统信息 |

部分操作还要求本机通道和已安装的特权助手。示例服务禁用提权。

## 节点、网络与 Wi‑Fi

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 版本、运行模式、管理认证是否开启及当前会话状态。 |
| GET | `/api/system/status` | CPU、内存、Swap、磁盘、运行时间和兼容服务布尔状态。 |
| GET | `/api/network/status` | 网卡、地址、计数器、速率、当前 Wi‑Fi 和可选外网探测。 |
| GET | `/api/network/wifi/nearby` | 周边热点快照、支持状态、扫描状态、错误和最多 150 个热点。 |
| POST | `/api/network/wifi/scan` | 接受 `{}`，启动按需扫描；驱动不支持时返回 503，冷却期间返回 429。 |

手动检测独立于 `HOMENODE_INTERNET` 开关；`HOMENODE_IP_GEO=1` 才会查询 IPinfo 归属地。两者默认关闭，系统透明代理可能影响路径。

## 服务、自动化与活动

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/services` | systemd 状态、监听端口、近期测速摘要、PicoClaw Telegram 证据和 PushPlus 脱敏结果。 |
| GET | `/api/automations` | 既有签到任务、最近结果和下次计划。 |
| GET | `/api/automations/history?limit=50` | 返回最多 50 条字段白名单后的历史摘要。`limit` 范围 1–50。 |
| GET | `/api/events?limit=50&type=all&before=…&device=…` | 活动倒序分页。`type` 为 `all/device/network/system/service/automation`；`before` 使用上一页 `next` 游标。 |
| GET | `/api/activity-settings` | 返回全局活动列表启用的设备分类。 |
| POST | `/api/activity-settings` | `{categories:["phone","computer"]}`；空数组只隐藏设备事件，不隐藏系统、网络、服务和自动化事件。 |

指定 `device` 的活动查询用于详情页，不应用全局分类设置。活动热日志最多保留 1000 条和 30 天；超出热窗口的记录会追加到同目录的冷归档文件（例如 `homenode-events-archive.jsonl`），归档不参与 API 分页，也不代表磁盘总量有 1000 条上限。运行时文件只应存放在状态目录，并按容量和保留策略自行管理冷归档。

## 路由器适配

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/router/status` | 当前网关、绑定状态、同步时间和记录数。 |
| GET | `/api/router/device?mac=…` | 返回指定设备的路由器名称、在线证据和流量摘要。 |
| POST | `/api/router/bind` | `{username?, password}`，仅回环来源，主路由支持小米 RA74，Mesh 节点支持 RA74 和 RA81。 |
| POST | `/api/router/sync` | 刷新当前网关的快照；至少间隔 6 秒。 |
| POST | `/api/router/unbind` | 清除内存会话和快照，仅回环来源。 |

路由器密码、令牌和证书指纹只保存在内存。网关变化或证书变化会停用旧快照并要求重新绑定。

## 运行参数

命令行参数：`--directory`（状态目录）、`--web`（静态目录）、`--bind`、`--port`、`--interface`、`--management-key-file`。对应环境变量为 `HOMENODE_DIR`、`HOMENODE_WEB`、`HOMENODE_BIND`、`HOMENODE_PORT`、`HOMENODE_INTERFACE`、`HOMENODE_MANAGEMENT_KEY_FILE`。

其他环境变量：`HOMENODE_HOSTS`、`HOMENODE_CORS_ORIGINS`、`HOMENODE_AUTO_SCAN`、`HOMENODE_WIFI_SCAN`、`HOMENODE_SERVICES`、`HOMENODE_INTERNET`、`HOMENODE_IP_GEO`、`HOMENODE_CHECKIN_DIR`、`HOMENODE_PICO_CONFIG`。布尔值使用 `1` 或 `0`。
