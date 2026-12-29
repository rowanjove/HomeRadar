# HomeRadar · Linux 部署

使用 Python 3.9+ 和 Linux。推荐仍受支持的 Python 版本。后端只依赖标准库。网络采集按需使用 iproute2、iputils-ping、arp-scan 和 wpa_supplicant，服务管理依赖 systemd。缺少工具或权限时，相关数据可能不可用。

## 下载与校验

从 [2.1.0 发布页](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0) 下载 `HomeRadar-2.1.0-linux.zip` 和 `SHA256SUMS` 到同一空目录。

```sh
sha256sum --check --ignore-missing SHA256SUMS
unzip HomeRadar-2.1.0-linux.zip -d homeradar
cd homeradar
```

确认下载的文件校验为 OK。源码包另含 web、构建工具和测试，可用 `python3 tools/build.py` 重新生成 dist。两个包都可以直接运行 `python3 tools/mock_server.py` 体验演示。

## 前台运行 / Run locally

以普通用户执行，先用 `ip -br link` 确认接口名。把示例中的 `wlan0` 改成实际接口。管理密钥须为 24–512 个 ASCII 字符。以下命令只在文件不存在时生成密钥。

```sh
umask 077
export HOMENODE_DIR="$HOME/.local/state/homeradar"
export HOMENODE_MANAGEMENT_KEY_FILE="$HOME/.config/homeradar/management.key"
mkdir -p "$HOMENODE_DIR" "$HOME/.config/homeradar"
test -e "$HOMENODE_MANAGEMENT_KEY_FILE" || python3 -c 'import os,secrets; open(os.environ["HOMENODE_MANAGEMENT_KEY_FILE"], "x").write(secrets.token_hex(32))'
python3 backend/homeradar.py --interface wlan0
```

打开 <http://127.0.0.1:8848/>，在设置中使用密钥解锁。健康检查可访问 <http://127.0.0.1:8848/api/health>。远程访问请在电脑上运行 `ssh -N -L 8848:127.0.0.1:8848 user@your-node`，再打开同一本机地址。基础观测接口可匿名读取，请勿直接开放到公网或不受信任的局域网。

## Docker 基础监测

在解压后的项目根目录构建。先按上节生成密钥，以下命令将其只读挂载给容器。Linux 主机使用 host 网络，默认仅监听本机回环地址。状态卷独立保存，勿与正在运行的 systemd 实例共用端口或数据。首次运行前确认 8848 未占用。

```sh
docker build -t homeradar:2.1.0 .
sudo install -o 10001 -g 10001 -m 0400 "$HOMENODE_MANAGEMENT_KEY_FILE" ./management.docker.key
docker run -d --name homeradar --network host --cap-drop ALL \
  --security-opt no-new-privileges --read-only --tmpfs /tmp \
  -v homeradar-state:/var/lib/homeradar \
  -v "$PWD/management.docker.key:/run/secrets/management.key:ro" \
  -e HOMENODE_INTERFACE=wlan0 homeradar:2.1.0
```

请替换示例接口名。不要将密钥加入 Git 或分享目录。此模式不挂载主机的系统总线和特权助手，不提供主机服务管理、ARP 主动扫描或 Wi-Fi 控制。部分进程和资源统计属于容器。若需要完整集成，请使用原生安装。

## systemd 全新安装

仅用于尚未安装的主机，先确认目标目录和服务名未被占用。已有安装应先备份代码、配置与状态，单独验证升级。前台进程和 systemd 服务使用独立密钥与状态目录。

```sh
sudo useradd --system --user-group --home-dir /var/lib/homeradar --shell /usr/sbin/nologin homeradar
sudo install -d -m 0755 /opt/homeradar
sudo cp -R backend dist /opt/homeradar/
sudo install -d -o root -g homeradar -m 0750 /etc/homeradar
sudo install -m 0600 examples/homeradar.env.example /etc/homeradar/homeradar.env
sudo python3 -c 'import os,secrets; os.umask(0o077); open("/etc/homeradar/management.key","x").write(secrets.token_hex(32))'
sudo chown root:homeradar /etc/homeradar/management.key
sudo chmod 0640 /etc/homeradar/management.key
sudoedit /etc/homeradar/homeradar.env
sudo install -m 0644 examples/homeradar.service /etc/systemd/system/homeradar.service
sudo systemctl daemon-reload
sudo systemctl enable --now homeradar.service
systemctl status homeradar.service
```

编辑环境文件时设置 `HOMENODE_INTERFACE`。沿用 `HOMENODE_*` 变量名以兼容已有配置。CLI 不自动加载 .env 文件。systemd 负责创建 `/var/lib/homeradar` 状态目录。

## 数据与权限

- 自动 ARP 发现、周边 Wi-Fi 扫描、服务轮询和 IP 归属查询默认关闭。按需设置 `HOMENODE_AUTO_SCAN`、`HOMENODE_WIFI_SCAN`、`HOMENODE_SERVICES`、`HOMENODE_IP_GEO` 为 1，重启服务。ARP 扫描需要主机工具具备相应网络权限。
- 节点会采样本机与网关质量。手动外网检测会访问第三方站点。仅在受信任的回环页面绑定兼容路由器，重启后需重新绑定。
- 示例使用 `NoNewPrivileges=yes` 和 `HOMENODE_ENABLE_HELPER=0`。需要系统权限的功能依赖另外安装和审查的助手、策略及系统服务。单独设置开关无法完成安装。不要授予面板通用 sudo 权限。
- 停止服务用 `sudo systemctl stop homeradar.service`。备份时先停止写入，保留整个状态目录及独立配置目录。回退需恢复匹配的代码、配置和备份数据。
