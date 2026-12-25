namespace CheckUS.Core.Models;

/// <summary>
/// Hasil validasi lengkap satu alamat email untuk tampilan tabel, inspector, dan ekspor.
/// </summary>
public sealed class EmailValidationResult
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..10];
    public string OriginalInput { get; init; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string LocalPart { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public ValidationStatus Status { get; set; } = ValidationStatus.Pending;
    public string Reason { get; set; } = "Queued";
    public int ConfidenceScore { get; set; }

    // Layer 1: Syntax & Hygiene
    public bool SyntaxValid { get; set; }
    public bool IsDisposable { get; set; }
    public bool IsRoleBased { get; set; }
    public string? TypoSuggestion { get; set; }

    // Layer 2: DNS MX
    public bool MxFound { get; set; }
    public string MxHost { get; set; } = string.Empty;
    public List<string> MxRecords { get; set; } = [];
    public bool UsedFallbackARecord { get; set; }

    // Layer 3: SMTP Port 25 (Zero-Send)
    public bool SmtpAttempted { get; set; }
    public bool SmtpConnected { get; set; }
    public int? SmtpStatusCode { get; set; }
    public string SmtpResponse { get; set; } = string.Empty;
    public string SmtpBanner { get; set; } = string.Empty;
    public bool UsedStartTls { get; set; }
    public bool? IsCatchAll { get; set; }
    public string ProxyUsed { get; set; } = "Direct";
    public List<string> Transcript { get; set; } = [];

    // Telemetry
    public long DurationMs { get; set; }
    public DateTimeOffset? CheckedAtUtc { get; set; }

    public string StatusBadgeText => Status switch
    {
        ValidationStatus.Pending => "PENDING",
        ValidationStatus.Running => "CHECKING",
        ValidationStatus.Valid => "VALID",
        ValidationStatus.Invalid => "INVALID",
        ValidationStatus.CatchAll => "CATCH-ALL",
        ValidationStatus.Disposable => "DISPOSABLE",
        ValidationStatus.RoleBased => "ROLE",
        ValidationStatus.Risky => "RISKY",
        ValidationStatus.Greylisted => "GREYLIST",
        ValidationStatus.Timeout => "TIMEOUT",
        ValidationStatus.Unknown => "UNKNOWN",
        ValidationStatus.Unchecked => "UNCHECK",
        ValidationStatus.Error => "ERROR",
        _ => Status.ToString().ToUpperInvariant()
    };
}

/// <summary>
/// Ringkasan statistik real-time untuk satu sesi validasi bulk.
/// </summary>
public sealed class BulkValidationStats
{
    public int Total { get; init; }
    public int Processed { get; init; }
    public int Valid { get; init; }
    public int Invalid { get; init; }
    public int CatchAll { get; init; }
    public int Disposable { get; init; }
    public int RoleBased { get; init; }
    public int Risky { get; init; }
    public int Unknown { get; init; }
    public int Unchecked { get; init; }
    public int RiskyOrUnknown => Risky + Unknown;
    public double ProgressPercent => Total == 0 ? 0 : Math.Round((double)Processed / Total * 100.0, 1);
    public double EmailsPerSecond { get; init; }
}

/// <summary>
/// Record MX DNS ter-parsing dengan prioritas.
/// </summary>
public sealed record MxRecordEntry(int Preference, string Exchange);

/// <summary>
/// Entri cache DNS MX dan status catch-all per domain.
/// </summary>
public sealed class DomainLookupCacheEntry
{
    public string Domain { get; set; } = string.Empty;
    public List<MxRecordEntry> MxRecords { get; set; } = [];
    public bool UsedFallbackARecord { get; set; }
    public bool HasNullMx { get; set; }
    public bool MxResolved { get; set; } = true;
    public bool? IsCatchAll { get; set; }
    public DateTimeOffset CachedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CatchAllCachedAtUtc { get; set; }
}

/// <summary>
/// Metadata ringkas sesi validasi yang disimpan di data/sessions/.
/// </summary>
public sealed class ValidationSessionRecord
{
    public string SessionId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string Name { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public int TotalCount { get; set; }
    public int ValidCount { get; set; }
    public int InvalidCount { get; set; }
    public int CatchAllCount { get; set; }
    public int DisposableCount { get; set; }
    public int RoleBasedCount { get; set; }
    public int RiskyCount { get; set; }
    public int UnknownCount { get; set; }
    public int UncheckedCount { get; set; }
    public string ModeSummary { get; set; } = string.Empty;
    public List<EmailValidationResult> Results { get; set; } = [];
}

/// <summary>
/// Entri log aktivitas di Live Logs dan file data/logs/checkus.log.
/// </summary>
public sealed record LogEntry(
    DateTimeOffset Timestamp,
    LogLevel Level,
    string Source,
    string Message)
{
    public string TimeText => Timestamp.ToLocalTime().ToString("HH:mm:ss.fff");
    public string LevelTag => Level.ToString().ToUpperInvariant();
}

/// <summary>
/// Keadaan posisi, ukuran, Maximized, dan panel drawer jendela utama.
/// </summary>
public sealed class WindowStateData
{
    public double Width { get; set; } = 1360;
    public double Height { get; set; } = 840;
    public int? X { get; set; }
    public int? Y { get; set; }
    public bool IsMaximized { get; set; }
    public bool SidebarOpen { get; set; } = true;
    public bool InspectorOpen { get; set; } = true;
    public bool LogsDrawerOpen { get; set; } = false;
    public double LogsDrawerHeight { get; set; } = 210;
}

/// <summary>
/// Hasil pengecekan rilis terbaru dari GitHub Releases API.
/// </summary>
public sealed class UpdateCheckResult
{
    public bool Success { get; init; }
    public bool UpdateAvailable { get; init; }
    public string CurrentVersion { get; init; } = "1.0.0";
    public string LatestVersion { get; init; } = "1.0.0";
    public string ReleaseTag { get; init; } = string.Empty;
    public string ReleaseUrl { get; init; } = string.Empty;
    public string ReleaseNotes { get; init; } = string.Empty;
    public string? ExeDownloadUrl { get; init; }
    public string? Sha256DownloadUrl { get; init; }
    public string? ErrorMessage { get; init; }
}
