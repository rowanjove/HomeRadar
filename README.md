# HomeRadar

[English](README.en.md) · [下载 2.1.0 RC3](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3) · [Linux 部署](docs/DEPLOY.md) · [API](docs/API.md)

HomeRadar 是运行在 Linux 上的家庭网络面板。打开总览就能看到谁刚接入、哪些设备离线、网关延迟有没有升高。手机和电脑共用同一套记录，数据保存在自己的节点上。

![HomeRadar 总览，设备列表与节点资源](docs/images/overview.png)

## 从一台设备查到一次断网

- **认出新设备**　按名称、地址、连接方式或类型筛选，给设备加备注，确认新发现的终端。
- **回看链路质量**　查看最近 1 小时、24 小时或 7 天的网关延迟与丢包。连接兼容的小米路由器后，还能查看 Mesh 归属和漫游记录。
- **对照活动记录**　按设备或事件类型回看上下线与服务变化，配合系统负载判断问题出现的时间。
- **管理节点**　在同一界面查看自动化任务、服务、代理和智能体。可用操作取决于主机已有的集成和权限，示例服务默认禁用特权助手。

| 网络质量 | 自动化 |
| --- | --- |
| ![网络质量历史](docs/images/network.png) | ![自动化任务](docs/images/automation.png) |

<details>
<summary>查看手机端设备列表</summary>

<img src="docs/images/mobile.png" alt="手机端设备筛选与状态" width="320">

</details>

## 先用演示数据体验

下载并解压 [Linux 运行包或源码包](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3)，在解压目录用 Python 3.9+ 运行下列命令。已包含前端资源，无需 npm。

```sh
python3 tools/mock_server.py
```

打开 <http://127.0.0.1:8180/>。截图均来自此演示环境，使用虚构设备和示例地址。演示只修改内存数据，重启即重置。

## 连接自己的网络

按 [部署指南](docs/DEPLOY.md) 创建独立管理密钥并选择网卡。节点默认监听 `127.0.0.1:8848`，基础观测数据可被本机用户读取。远程访问请使用 SSH 转发。主路由适配小米 RA74，Mesh 节点适配 RA74 和 RA81。

**2.1.0 RC3 为预发布版。** 运行包适用于全新安装。升级前请备份原有状态和配置，在独立目录验证，避免覆盖现有服务。

[版本记录](CHANGELOG.md) · [隐私说明](PRIVACY.md) · [安全报告](SECURITY.md) · [测试](docs/TESTING.md) · [Apache-2.0](LICENSE)
