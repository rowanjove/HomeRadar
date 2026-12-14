# HomeRadar

[简体中文](README.md) · [Download 2.1.0 RC3](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3) · [Linux setup](docs/DEPLOY.md) · [API](docs/API.md)

HomeRadar is a self-hosted home network dashboard for Linux. See which devices just joined, which ones went offline and when gateway latency climbed. Your phone and desktop share the same history on your own node. The dashboard is currently in Simplified Chinese.

![Device inventory and host resources](docs/images/overview.png)

## Investigate a connection problem

- **Identify a device.** Search by name or address, filter by connection or type, add a label and acknowledge new arrivals.
- **Check the link.** Compare gateway latency and packet loss over an hour, a day or a week. Compatible Xiaomi routers also report Mesh associations and roaming events.
- **Trace changes.** Filter the activity log by device or event type and compare outages with service changes and host load.
- **Manage the node.** Review scheduled jobs, services, proxies and agents. Actions depend on installed integrations and permissions. The example service disables privileged operations.

| Link quality | Automation |
| --- | --- |
| ![Gateway quality history](docs/images/network.png) | ![Scheduled tasks](docs/images/automation.png) |

<details>
<summary>Mobile device list</summary>

<img src="docs/images/mobile.png" alt="Mobile device filters and status" width="320">

</details>

## Try the demo

Extract either [release archive](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3) and run this command with Python 3.9+ from its root. The UI is prebuilt.

```sh
python3 tools/mock_server.py
```

Open <http://127.0.0.1:8180/>. All screenshots use synthetic devices and documentation addresses from this demo. Changes stay in memory and reset on restart.

## Connect a Linux node

Create a private management key and select your interface as described in [Linux setup](docs/DEPLOY.md). The node listens on `127.0.0.1:8848` by default. Local users can read basic observations. Use SSH forwarding for remote access. Xiaomi RA74 is supported as the main router, with RA74 and RA81 as Mesh nodes.

**2.1.0 RC3 is a prerelease.** The Linux package is intended for a fresh install. Back up existing configuration and data and test in a separate directory before upgrading.

[Changelog](CHANGELOG.md) · [Privacy](PRIVACY.md) · [Security](SECURITY.md) · [Testing](docs/TESTING.md) · [Apache-2.0](LICENSE)
