# CheckUS v1.0.1 (2027-01-02)

Fixes for IDN TLDs, fail-closed updater SHA-256, SOCKS5, and inspector sync.

### Security
- **Fail-Closed Updater SHA-256 Verification**: Refused update downloads when `Sha256DownloadUrl` is missing or empty and enforced SHA-256 verification before staging any downloaded executable.
- **RFC 1929 SOCKS5 Auth Version Validation**: Validated that the SOCKS5 username/password subnegotiation reply starts with version byte `0x01`, rejecting malformed or protocol-violating proxy responses.

### Fixed
- **IDN Punycode TLD Support**: Updated `EmailSyntaxValidator` to accept valid Punycode TLDs (`xn--...`) such as `.рф` (`xn--p1ai`) and `.中国` (`xn--fiqs8s`) after IDN-to-ASCII conversion while continuing to reject malformed `xn--` labels.
- **SOCKS5 Pool Round-Robin Starting Index**: Fixed `BulkValidationEngine` proxy rotation so the first request starts at the first configured proxy (`proxies[0]`) and wraps safely without overflow issues.
- **Mailbox Inspector Filter Synchronization**: Synchronized `SelectedResult` in `MainWindowViewModel` whenever active status/search filters exclude the previously selected row so the Mailbox Inspector never displays a hidden result.
