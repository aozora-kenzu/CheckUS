<div align="center">

<img src="src/CheckUS.App/Assets/appicon.png" alt="CheckUS Logo" width="96" height="96" />

<h1>CheckUS v1 (v1.0.0)</h1>

<p><strong>Native Portable Windows Bulk Email Validator with Zero-Send SMTP Port 25 &amp; SOCKS5 Proxy</strong><br />
Built with <strong>.NET 10</strong> + <strong>Avalonia UI 12</strong> &middot; Zero WebView2 Overhead &middot; Strict GitHub Dark Zed-Inspired Workspace &amp; Ioskeley Mono</p>

<p>
  <a href="https://github.com/aozora-kenzu/CheckUS/actions/workflows/ci.yml"><img src="https://badges.botsec.dev/github/actions/workflow/status/aozora-kenzu/CheckUS/ci.yml?logo=githubactions&amp;logoColor=white" alt="CI" /></a>
  <a href="https://github.com/aozora-kenzu/CheckUS/actions/workflows/release.yml"><img src="https://badges.botsec.dev/github/actions/workflow/status/aozora-kenzu/CheckUS/release.yml?logo=githubactions&amp;label=release&amp;logoColor=white" alt="Release build" /></a>
  <a href="https://github.com/aozora-kenzu/CheckUS/releases"><img src="https://badges.botsec.dev/github/v/release/aozora-kenzu/CheckUS?logo=github&amp;logoColor=white" alt="Release" /></a>
  <a href="https://github.com/aozora-kenzu/CheckUS/commits/main"><img src="https://badges.botsec.dev/github/last-commit/aozora-kenzu/CheckUS?logo=github&amp;logoColor=white" alt="Last commit" /></a>
</p>

<p>
  <a href="LICENSE"><img src="https://badges.botsec.dev/github/license/aozora-kenzu/CheckUS?logo=github&amp;logoColor=white" alt="License" /></a>
  <a href="https://github.com/aozora-kenzu/CheckUS/releases"><img src="https://badges.botsec.dev/github/downloads/aozora-kenzu/CheckUS/total?logo=github&amp;logoColor=white" alt="Total downloads" /></a>
  <img src="https://badges.botsec.dev/badge/Windows-10%2F11-0078D4" alt="Windows 10/11" />
  <img src="https://badges.botsec.dev/badge/.NET-10-512BD4?logo=dotnet&amp;logoColor=white" alt=".NET 10" />
  <img src="https://badges.botsec.dev/badge/Avalonia-12.2-3fb950?logo=avaloniaui&amp;logoColor=white" alt="Avalonia 12.2" />
</p>

<p>
  <a href="https://t.me/AozoraKZ"><img src="https://badges.botsec.dev/badge/Telegram-2CA5E0?logo=telegram&amp;logoColor=white" alt="Telegram" /></a>
  <a href="mailto:aozora@botsec.dev"><img src="https://badges.botsec.dev/badge/Email-D14836?logo=gmail&amp;logoColor=white" alt="Email" /></a>
  <a href="https://botsec.dev"><img src="https://badges.botsec.dev/badge/Website-58a6ff?logo=googlechrome&amp;logoColor=white" alt="Website" /></a>
</p>

<br />

<img src="docs/screenshots/validator.png" alt="CheckUS v1 Main Workspace" width="900" />

</div>

---

## Overview

**CheckUS v1** is a fast, 100% portable Windows desktop application for **bulk email address validation** supporting native DNS MX lookups, **non-sending SMTP Port 25 verification**, and **SOCKS5 proxy routing** (single proxy or rotating proxy pool).

CheckUS verifies mailbox existence at the SMTP envelope layer (`EHLO`/`HELO` -> optional `STARTTLS` -> `MAIL FROM` -> `RCPT TO` -> `RSET` -> `QUIT`) and **strictly never sends `DATA` or any email message body**. Compiled natively on **.NET 10** and **Avalonia UI 12**, it runs as a single portable executable (`CheckUS.exe`) without Administrator privileges (`asInvoker`), Windows Registry edits, or `%AppData%` pollution.

---

## Screenshots

| Bulk Validator & Mailbox Inspector (`Bulk Validator`) | SOCKS5 Proxy & Port 25 (`SOCKS5 & Port 25`) |
| :---: | :---: |
| <img src="docs/screenshots/validator.png" alt="Bulk Validator and Mailbox Inspector" /> | <img src="docs/screenshots/proxy.png" alt="SOCKS5 Proxy and Port 25 Diagnostics" /> |
| **Session History (`Session History`)** | **Live Logs (`Live Logs`)** |
| <img src="docs/screenshots/history.png" alt="Session History" /> | <img src="docs/screenshots/logs.png" alt="Live Logs" /> |
| **Engine & SMTP Settings (`Settings`)** | **Collapsible Live Logs Drawer (`Dock Workspace`)** |
| <img src="docs/screenshots/settings.png" alt="Engine and SMTP Settings" /> | <img src="docs/screenshots/validator-drawer.png" alt="Bulk Validator with Collapsible Live Logs Drawer" /> |

---

## Highlights

- **3-Layer Zero-Send Bulk Validation Pipeline**
  - **Layer 1 — Syntax & Hygiene:** RFC 5321/5322 validation, IDN/Punycode conversion, automatic deduplication, common domain typo suggestions (`gmial.com` -> `gmail.com`), built-in disposable email domain detector (180+ domains + custom lists), and role-based mailbox tagging (`admin@`, `info@`, `noreply@`, etc.).
  - **Layer 2 — Native DNS MX Resolver (RFC 1035):** Direct UDP/TCP DNS queries against customizable DNS servers (`1.1.1.1`, `8.8.8.8`), RFC 5321 A/AAAA fallback, and persistent domain MX caching.
  - **Layer 3 — Zero-Send SMTP Port 25 Probe:** Multi-worker concurrency with per-domain rate limiting, optional `STARTTLS`, cached Catch-All / Accept-All detection, automatic 4xx greylisting retries, live Pause/Resume/Stop, and full protocol transcript inspection proving no `DATA` command is ever transmitted.
- **Native SOCKS5 Proxy Support for SMTP Port 25 (RFC 1928 & RFC 1929)**
  - Bypass ISP outbound Port 25 blocks by routing SMTP probes through a **Single SOCKS5 Proxy** or a **Rotating SOCKS5 Proxy Pool** (round-robin).
  - Supports No-Auth and Username/Password authentication, remote MX hostname resolution (`ATYP=0x03`), optional Direct fallback, live **Test Direct :25** and **Test SOCKS5 :25** diagnostics, and local **Windows DPAPI (`CurrentUser`)** encryption for proxy credentials with automatic secret redaction across UI logs and log files.
- **Strict GitHub Dark Zed-Inspired Desktop Workspace**
  - Frameless custom titlebar with 8-directional window resizing, collapsible left workspace sidebar (`Ctrl+B`), right-hand Mailbox Inspector (`Ctrl+I`), collapsible bottom Live Logs drawer (`Ctrl+J`), interactive drag splitters, embedded `Ioskeley Mono` typography and 54 local Hugeicons SVGs, custom dark modals & in-app toasts (zero OS `MessageBox`), `ForceSmoothAnimations` override, and persisted window geometry & Maximized state.
- **Single-Instance Portable Architecture & Self-Updater**
  - Scoped Named Mutex prevents concurrent write conflicts on `./data/` while activating the existing window with an in-app toast. Includes manual and automatic GitHub Releases update checking with fail-closed SHA-256 verification and safe in-place executable replacement.

---

## Supported Capabilities

| Category | Included Features |
| :--- | :--- |
| **Syntax & Hygiene** | RFC 5321/5322 parsing, IDN/Punycode, CSV/TXT/JSON bulk import, auto-deduplication, typo suggestions, disposable & role-based flagging, custom disposable & whitelist rules |
| **DNS MX Lookup** | Pure RFC 1035 UDP/TCP resolver, custom DNS servers, DNS compression pointer decoding, RFC 5321 A/AAAA fallback, persistent TTL domain cache |
| **SMTP Port 25 (Zero-Send)** | `EHLO`/`HELO`, optional `STARTTLS`, `MAIL FROM`, `RCPT TO`, cached Catch-All probe, `RSET` + `QUIT` (hard guard prohibiting `DATA`), 4xx greylist auto-retry, per-domain rate limiting |
| **SOCKS5 Proxy Routing** | RFC 1928 `CONNECT` (IPv4/IPv6/Domain `ATYP=0x03`), RFC 1929 Username/Password auth, Single Proxy & Round-Robin Pool modes, DPAPI encryption, Direct/SOCKS5 Port 25 diagnostics |
| **Export & History** | Export per-status TXT (Valid, Invalid, Catch-All, Risky, Unknown, Uncheck, Filtered), Split-by-Status TXT folders, Filtered/Unknown/Uncheck/All CSV (RFC 4180), and Full JSON reports to `data/exports/`; persistent Session History in `data/sessions/` |
| **Security & Portable Ops** | Standard user `asInvoker` (no UAC), single-instance Mutex, Windows DPAPI credential vault, secret-redacted Live Logs, SHA-256 verified portable self-update & restart |

---

## Portable Setup & Directory Layout

Download either the standalone `CheckUS.exe` or `CheckUS-v1.0.0-win-x64-portable.zip` from the [Releases](https://github.com/aozora-kenzu/CheckUS/releases) page (verify with `CheckUS.exe.sha256`) and place `CheckUS.exe` in any writable folder (e.g., `D:\Tools\CheckUS\`).

All settings, encrypted proxy credentials, caches, session history, exports, updates, and logs live strictly inside the portable `data/` folder alongside `CheckUS.exe` — with **zero** Windows Registry writes and **zero** `%AppData%` footprint:

```text
CheckUS/
├── CheckUS.exe
└── data/
    ├── settings.json          # Portable config & DPAPI-encrypted SOCKS5 credentials
    ├── window-state.json      # Persisted size, position, Maximized & dock state
    ├── mx-cache.json          # Cached domain MX records & Catch-All flags
    ├── sessions/              # Saved bulk validation session snapshots
    ├── exports/               # Exported TXT, CSV, and JSON reports
    ├── logs/
    │   └── checkus.log        # Credential-redacted activity, SMTP & SOCKS5 logs
    └── updates/               # Staged SHA-256 verified portable updates
```

---

## Build, Test & Publish from Source

### Prerequisites
- [Windows 10 / 11 (x64)](https://www.microsoft.com/windows)
- [.NET 10 SDK](https://dotnet.microsoft.com/download)

### Quick Build, Test & Portable Publish
```bat
build.bat --no-pause
```

This runs all unit tests (`dotnet test CheckUS.slnx -c Release`), publishes a self-contained single-file `win-x64` executable to `dist\win-x64\CheckUS.exe`, and generates `dist\win-x64\CheckUS.exe.sha256`.

---

## Solution Architecture

```text
CheckUS/
├── CheckUS.slnx
├── build.bat
├── scripts/
│   ├── publish.ps1            # Automated test, single-file publish & SHA-256 generator
│   └── generate-icon.ps1      # Programmatic GitHub Dark icon (.png + multi-size .ico)
├── src/
│   ├── CheckUS.Core/          # Syntax, RFC 1035 DNS, RFC 1928/1929 SOCKS5, Zero-Send SMTP, DPAPI, Storage, Updater
│   └── CheckUS.App/           # Avalonia UI 12 + CommunityToolkit.Mvvm GitHub Dark desktop UI
└── tests/
    └── CheckUS.Core.Tests/    # xUnit test suite including loopback Mock SMTP & Authenticated SOCKS5 tests
```

---

## Support & Links

- **Developer:** Aozora Kenzu
- **Organization:** AKZ Team
- **Email:** [aozora@botsec.dev](mailto:aozora@botsec.dev)
- **Website:** [https://botsec.dev](https://botsec.dev)
- **Telegram:** [@AozoraKZ](https://t.me/AozoraKZ)
- **Repository:** [https://github.com/aozora-kenzu/CheckUS](https://github.com/aozora-kenzu/CheckUS)

---

## License

Licensed under the [MIT License](LICENSE) — Copyright © 2026 Aozora Kenzu / AKZ Team.
