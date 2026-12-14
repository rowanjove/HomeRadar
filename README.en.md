# HomeRadar

[简体中文](README.md) · [Download 2.1.0 RC3](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3) · [Linux setup](docs/DEPLOY.md) · [API](docs/API.md)

**HomeRadar is a self-hosted monitor for your home network.** Install it on an always-on Linux machine and open the dashboard in a phone or desktop browser. See which devices are online, which Wi-Fi node they use and when a connection started slowing down. The dashboard is currently in Simplified Chinese.

Imagine your TV buffered for several minutes last night, but a speed test looks fine today. If HomeRadar was running at the time, you can check whether the TV went offline or latency to the gateway rose. With a compatible Mesh router, you can also check whether the TV switched access points or bands.

![Device inventory beside host resources and network traffic](docs/images/overview.png)

## What do I need?

Start with a Linux mini PC, Raspberry Pi or server that can run Python. Connect it to the LAN you want to observe, select an interface and enable discovery as needed. **There’s no app to install on every phone or appliance, and household traffic can keep flowing through your existing router.**

| Question | Where to look | Requirements |
| --- | --- | --- |
| Which device just appeared? Have I seen it before? | Overview and Devices | Same LAN, ARP scan tools and permissions |
| Was the gateway reachable during last night’s slowdown? | Network → Link quality | A reachable gateway and samples from that period |
| How many nearby networks share a channel? | Network → Nearby Wi-Fi | A wireless adapter, driver and permissions that allow scanning |
| Did my phone switch to the bedroom access point? | Network → Mesh | A paired, compatible Xiaomi router |
| Which device is using the most bandwidth? | Network → Device traffic | A router that reports per-device traffic |
| Did my scheduled job run last night? | Automation and Services | The relevant integration and permissions |

## Investigate a slowdown

### 1. Identify the affected device

Search by name, IP, MAC address or vendor. Filter by connection, band or device status. Label an unfamiliar entry “Living room TV” so you can recognize it in the activity log later.

Open its details to check when it first appeared, when it was last active and when it went offline. Choose which device categories appear in the main activity feed to keep frequent smart plug reconnects from obscuring events you care about.

<details>
<summary>View the mobile device list</summary>

<img src="docs/images/mobile.png" alt="Mobile filters for device type, connection and status" width="320">

</details>

### 2. Find the time of the interruption

The Network page offers **one-hour, 24-hour and seven-day** views. Find a spike on the daily chart, then check the activity log for devices going offline or services changing state around that time.

![Gateway and Mesh latency, packet loss and historical samples](docs/images/network.png)

Two distinctions help you interpret the charts.

- **Gateway latency and packet loss** describe the path from the monitoring host to the router. A steady graph still leaves the TV’s Wi-Fi connection, the internet uplink and the streaming service to investigate.
- **Live traffic on Overview** measures the monitoring host’s own network interface. Use the router’s per-device traffic ranking on the Network page to compare bandwidth across the household.

### 3. Check roaming if only one room has poor reception

Pair a compatible router in Settings → Main router. For each wireless client, check the access point, 2.4 GHz or 5 GHz band and reported signal score. The roaming history distinguishes a move to another access point from a band change on the same one.

If a phone stays connected to the living room node in the bedroom, look for a persistent weak-signal flag on its 5 GHz connection. Move the node and compare the history on your next walk through the house. HomeRadar flags weak connections without disconnecting clients. Xiaomi’s signal scores use a vendor scale and should not be read as dBm.

Supported Xiaomi models are **RA74** for the main router and **RA74 or RA81** for Mesh nodes. Basic monitoring works independently of these router integrations.

## Keep an eye on the host, too

If the same machine runs other home services, check CPU usage, temperature, memory, storage and uptime. For a slowdown that recurs every night, compare job schedules and logs with the network chart before deciding whether to reschedule a task.

![Scheduled jobs, check-in results and system timers](docs/images/automation.png)

| Page | Available with the corresponding integration |
| --- | --- |
| Automation | Review schedules, recent results and logs. Manage approved scripts and scheduled jobs. |
| Proxy | Inspect sing-box status, policy groups and outbound nodes. Test node latency. |
| Agent | Inspect PicoClaw model settings, restricted workspace files and scheduled jobs. |
| Services and System | Review selected service logs, check storage usage and back up or restore supported configurations. |

Integrations are optional. The runtime does not install third-party services. The example service runs as an unprivileged user with the privileged helper disabled. System changes require separate permissions and policy configuration.

## Try the demo, then connect your network

**Just exploring?** Extract the [Linux runtime](https://github.com/rowanjove/HomeRadar/releases/download/v2.1.0-rc.3/HomeRadar-2.1.0-rc.3-linux.zip) and run the following command from its root with Python 3.9+. The interface is prebuilt, so you can skip npm.

```sh
python3 tools/mock_server.py
```

Open <http://127.0.0.1:8180/>. Filter for new devices, rename one and look for the change in the activity feed. The demo uses synthetic data, does not scan your LAN and resets on restart. All screenshots come from this demo.

**Ready for live data?** Follow the [Linux setup guide](docs/DEPLOY.md) to generate a management key, select an interface and enable discovery as needed. The node listens on `127.0.0.1:8848` by default. Local users can read basic observations. Use SSH forwarding for remote access.

Inventory, history and settings stay on your host. Manual internet checks and some optional integrations contact external services. See [Privacy](PRIVACY.md).

**2.1.0 RC3 is a prerelease.** The [release page](https://github.com/rowanjove/HomeRadar/releases/tag/v2.1.0-rc.3) also provides source code and SHA-256 checksums. Back up existing data and configuration and test in a separate directory before upgrading.

[Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Testing](docs/TESTING.md) · [Apache-2.0](LICENSE)
