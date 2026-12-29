# Changelog

## 2.1.0 — 2026-12-29

- Publish the reviewed RC3 feature set as HomeRadar with separate Linux and source packages.
- Keep hardware integrations optional. The Xiaomi router adapter supports RA74 as the main router and RA74/RA81 Mesh nodes.

## 2.1.0-rc.3 — 2026-12-14

- Renamed the project to HomeRadar and refreshed the desktop and mobile dashboard.
- Added Mesh visibility, quality history, activity filters and operational views.
- Required a node management key and disabled privileged integrations by default.
- Added a Linux runtime archive, source archive and SHA-256 checksums.

## 0.1.0 — 2026-11-07

- Prepared a standalone public source tree with an explicit release allowlist.
- Added bilingual project documentation, deployment guidance, API reference, privacy checks, and Apache-2.0 licensing.
- Documented the local-first defaults and optional system integrations.
- Fixed environment-file overrides in the systemd template.
- Enforced HTTPS for optional new-device notifications and rejected invalid management-key text safely.
- Added standalone CLI startup coverage and a pinned CI workflow.

## Earlier development

- Restored activity filtering and settings endpoints.
- Fixed bulk acknowledgement and the `/legacy/` static route.
- Added retry handling for transient activity-log write failures.
- Added sampled timestamps to the Mock devices response and refreshed the activity page after pagination.
- Added regression coverage for HTTP routes, release privacy, and standalone archive checks.
