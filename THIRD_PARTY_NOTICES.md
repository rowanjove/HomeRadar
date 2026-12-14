# Third-party notices

HomeRadar does not bundle third-party runtime packages.

- Python standard library: used by the backend and release tools. Python is distributed under the Python Software Foundation License; see the Python distribution for its notice.
- Browser platform APIs: `fetch`, `AbortController`, `<dialog>`, Web Storage, Clipboard, and SVG are provided by the user’s browser and are not bundled.
- Optional system commands: `arp-scan`, `ping`, `wpa_supplicant`, `systemctl`, `journalctl`, and `curl` are invoked from the host when the corresponding collectors are enabled. Their licenses are supplied by the host operating system.
- Playwright: an optional development-only dependency used by the browser tests. It is not required at runtime and is not included in the release archive. Playwright is licensed under Apache-2.0: https://github.com/microsoft/playwright/blob/main/LICENSE.
- Chrome or Chromium: an optional browser used to run the tests. It is not bundled; obtain it from the relevant distributor and review that distributor's license separately.

The source tree includes no copied vendor libraries, web fonts, CDN assets, or proprietary runtime files. The interface uses inline SVG assets and project source files. If a downstream distribution adds a dependency, retain that dependency’s license and update this notice.

GitHub Actions uses checkout and setup-python (MIT-licensed) by pinned commit SHA; these execute only in CI and are not runtime components.
