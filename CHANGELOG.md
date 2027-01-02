# Changelog

All notable changes to **CheckUS** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-02
Fixes for IDN TLDs, fail-closed updater SHA-256, SOCKS5, and inspector sync.

### Security
- **Fail-Closed Updater SHA-256 Verification**: Refused update downloads when `Sha256DownloadUrl` is missing or empty and enforced SHA-256 verification before staging any downloaded executable.
- **RFC 1929 SOCKS5 Auth Version Validation**: Validated that the SOCKS5 username/password subnegotiation reply starts with version byte `0x01`, rejecting malformed or protocol-violating proxy responses.

### Fixed
- **IDN Punycode TLD Support**: Updated `EmailSyntaxValidator` to accept valid Punycode TLDs (`xn--...`) such as `.рф` (`xn--p1ai`) and `.中国` (`xn--fiqs8s`) after IDN-to-ASCII conversion while continuing to reject malformed `xn--` labels.
- **SOCKS5 Pool Round-Robin Starting Index**: Fixed `BulkValidationEngine` proxy rotation so the first request starts at the first configured proxy (`proxies[0]`) and wraps safely without overflow issues.
- **Mailbox Inspector Filter Synchronization**: Synchronized `SelectedResult` in `MainWindowViewModel` whenever active status/search filters exclude the previously selected row so the Mailbox Inspector never displays a hidden result.

## [1.0.0] - 2026-12-25
Initial portable Windows release with zero-send SMTP Port 25 and SOCKS5 support.

### Added
- **Multi-Layer Bulk Email Validation Engine**:
  - Layer 1 syntax & hygiene validation (RFC 5321/5322, IDN/Punycode, auto-deduplication, common domain typo suggestions, built-in disposable domain list, role-based detection, and custom disposable/whitelist rules).
  - Layer 2 native RFC 1035 DNS MX resolver over UDP/TCP with custom DNS servers (`1.1.1.1`, `8.8.8.8`), RFC 5321 A/AAAA fallback, and persistent domain MX cache.
  - Layer 3 strictly non-sending SMTP Port 25 probe (`EHLO`/`HELO`, optional `STARTTLS`, `MAIL FROM`, `RCPT TO`, optional Catch-All probe, `RSET`, `QUIT` — never sends `DATA` or message bodies) with per-domain concurrency/rate limiting and automatic 4xx greylisting retries.
- **SOCKS5 Proxy Support for SMTP Port 25 (RFC 1928 & RFC 1929)**:
  - Supports Disabled (Direct), Single SOCKS5 Proxy, and Rotating SOCKS5 Proxy Pool (round-robin).
  - Supports No-Auth and Username/Password authentication, remote MX hostname resolution (`ATYP=0x03`), optional Direct fallback, and live Direct/SOCKS5 Port 25 connectivity diagnostics.
  - Proxy passwords and proxy pools are encrypted locally with Windows DPAPI (`CurrentUser`) and automatically redacted from UI logs and `data/logs/checkus.log`.
- **GitHub Dark Zed-Inspired Desktop Workspace (.NET 10 + Avalonia UI 12)**:
  - Frameless custom titlebar, collapsible left navigation sidebar, right Mailbox Inspector with full zero-send SMTP transcript, collapsible bottom Live Logs drawer, custom dark modals & in-app toasts (zero OS `MessageBox`), embedded `Ioskeley Mono` font and local Hugeicons SVGs.
  - `ForceSmoothAnimations` toggle (default `true`, mutually exclusive with `ReducedMotion`, applies immediately).
- **100% Portable & Single-Instance Infrastructure**:
  - Single-file self-contained `win-x64` executable (`asInvoker`, zero Registry, zero `%AppData%`) storing all config, DPAPI secrets, sessions, exports, cache, logs, and updates inside `./data/`.
  - Single-instance Mutex with window activation & in-app toast notification, window geometry/Maximized persistence, and SHA-256 verified portable self-updater targeting GitHub Releases.

### Fixed
- **Settings & DNS Form Grid Overlap and Wrapping**: Added explicit `Grid.Row`/`Grid.Column` placement to multi-column form fields across **Settings** (`SMTP Port 25 Zero-Send Probe`, `Concurrency & Per-Domain Rate Limiting`, `Hygiene, Disposable & Whitelist Rules`) and **SOCKS5 & Port 25** (`Native DNS MX Resolver`), plus responsive header and label wrapping so text never overlaps or clips at narrower window widths.
- **DNS MX Resolver Accuracy & Caching**: Differentiated authoritative `NXDOMAIN`/`NODATA` from transient DNS server errors (`SERVFAIL`, `REFUSED`, `FORMERR`) so lookups properly fail over to secondary DNS servers and mark unreachable lookups as `Uncheck` rather than caching false negatives; enforced RFC 7505 Null MX (`0 .`) without falling back to A/AAAA records; enforced TTL expiration and thread-safe immutable updates on Catch-All cache entries.
- **Per-Domain Rate Limiter & SMTP/SOCKS5 Failover**: Made per-domain delay slot reservation atomic across concurrent domain workers; enabled secondary MX failover and SOCKS5-to-Direct fallback when connections fail after TCP connect (e.g. `421` greeting rejection or `STARTTLS` failure).
- **SMTP Policy Classification & Nested JSON Import**: Added word-boundary matching and angle-bracket recipient stripping in `IsPolicyBlockMessage` to eliminate `"ptr"`/`"rbl"` false positives; supported recursive extraction of nested JSON objects/arrays without misparsing empty valid JSON documents as invalid email rows.
- **SOCKS5 Credential Parsing & DPAPI Redaction**: Supported colons inside passwords for `host:port:user:pass` and `[ipv6]:port:user:pass` formats; logged warnings for malformed rotating pool lines; unified credential masking to `••••`, registered rotating pool secrets on startup, and added `host:port:user:pass` + short-secret redaction.
- **Workspace Concurrency & Portable Self-Updater**: Prevented race conditions when stopping, clearing, or loading sessions during an active run; preserved `LastUpdateCheckUtc` across settings saves; hardened the PowerShell update helper with `-LiteralPath`, `ArgumentList`, and `%TEMP%` working directory.
- **Frameless Resizing, Responsive Layout & GitHub Dark Compliance**: Added 8-directional frameless window resize grips, dynamic Maximize/Restore titlebar icon, interactive drag splitters for the Live Logs drawer (with persisted `LogsDrawerHeight`) and Mailbox Inspector, incremental `O(1)` filtered table updates without UI freeze/selection loss, strict GitHub Dark `#58a6ff` palette & semantic `Error`/`Route` colors, `Risky` metrics in Sidebar/History, live `AutoDeduplicate` summary sync, unsaved settings indicator, Live Logs auto-scroll & `data/logs` folder shortcut, clickable zero-underline About metadata links, and removal of redundant tooltips on text-labeled buttons.
