namespace CheckUS.Core.Models;

/// <summary>
/// Pengaturan portabel aplikasi yang disimpan di data/settings.json.
/// Kredensial SOCKS5 dienkripsi menggunakan Windows DPAPI (CurrentUser).
/// </summary>
public sealed class AppSettings
{
    // --- Engine Validasi ---
    public ValidationDepth ValidationDepth { get; set; } = ValidationDepth.FullSmtp;
    public int MaxConcurrency { get; set; } = 8;
    public int PerDomainConcurrency { get; set; } = 2;
    public int PerDomainDelayMs { get; set; } = 350;

    // --- DNS MX ---
    public string CustomDnsServers { get; set; } = "1.1.1.1, 8.8.8.8";
    public int DnsTimeoutSeconds { get; set; } = 6;
    public bool FallbackToARecord { get; set; } = true;
    public int MxCacheTtlMinutes { get; set; } = 120;

    // --- SMTP Port 25 (Zero-Send) ---
    public int SmtpPort { get; set; } = 25;
    public int SmtpTimeoutSeconds { get; set; } = 12;
    public string HeloDomain { get; set; } = "mail.checkus.local";
    public string MailFromAddress { get; set; } = "verify@checkus.local";
    public bool UseStartTls { get; set; } = true;
    public bool AllowInvalidTlsCertificate { get; set; } = true;
    public bool EnableCatchAllDetection { get; set; } = true;
    public bool RetryGreylisted { get; set; } = true;
    public int GreylistRetryDelayMs { get; set; } = 1500;

    // --- Hygiene & Filter ---
    public bool AutoDeduplicate { get; set; } = true;
    public bool FlagDisposableDomains { get; set; } = true;
    public bool FlagRoleBasedAddresses { get; set; } = true;
    public bool SkipSmtpForDisposable { get; set; } = true;
    public string CustomDisposableDomains { get; set; } = string.Empty;
    public string WhitelistedDomains { get; set; } = string.Empty;

    // --- SOCKS5 Proxy untuk SMTP Port 25 ---
    public Socks5ProxyMode ProxyMode { get; set; } = Socks5ProxyMode.Disabled;
    public string Socks5Host { get; set; } = string.Empty;
    public int Socks5Port { get; set; } = 1080;
    public string Socks5Username { get; set; } = string.Empty;
    public string Socks5PasswordEncrypted { get; set; } = string.Empty;
    public bool Socks5ResolveHostnameRemotely { get; set; } = true;
    public int Socks5TimeoutSeconds { get; set; } = 12;
    public bool Socks5FallbackToDirectOnError { get; set; } = false;
    public string Socks5ProxyPoolEncrypted { get; set; } = string.Empty;

    // --- UI, Animasi & Update ---
    public bool ForceSmoothAnimations { get; set; } = true;
    public bool ReducedMotion { get; set; } = false;
    public bool AutoCheckUpdates { get; set; } = true;
    public DateTimeOffset? LastUpdateCheckUtc { get; set; }

    public AppSettings Clone()
    {
        return (AppSettings)MemberwiseClone();
    }
}
