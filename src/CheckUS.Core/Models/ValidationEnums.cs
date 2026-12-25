namespace CheckUS.Core.Models;

/// <summary>
/// Status akhir atau sementara hasil validasi satu alamat email.
/// </summary>
public enum ValidationStatus
{
    Pending,
    Running,
    Valid,
    Invalid,
    CatchAll,
    Disposable,
    RoleBased,
    Risky,
    Greylisted,
    Timeout,
    Unknown,
    Unchecked,
    Error
}

/// <summary>
/// Klasifikasi terpusat untuk kategori output Unknown dan Uncheck agar konsisten di engine, UI, dan ekspor.
/// </summary>
public static class ValidationStatusClassifier
{
    /// <summary>
    /// Mengembalikan true bila email tidak sempat diperiksa (stopped/pending), mengalami timeout (SMTP/DNS),
    /// atau gagal terhubung sebelum verifikasi mailbox selesai.
    /// </summary>
    public static bool IsUnchecked(ValidationStatus status) =>
        status is ValidationStatus.Unchecked
            or ValidationStatus.Timeout
            or ValidationStatus.Pending
            or ValidationStatus.Error;

    /// <summary>
    /// Mengembalikan true bila server merespons tetapi status mailbox tidak dapat dipastikan
    /// (mis. SMTP 252, blokir kebijakan/IP/RBL, atau greylisting 4xx).
    /// </summary>
    public static bool IsUnknown(ValidationStatus status) =>
        status is ValidationStatus.Unknown or ValidationStatus.Greylisted;
}

/// <summary>
/// Kedalaman pemeriksaan validasi email yang dipilih pengguna.
/// </summary>
public enum ValidationDepth
{
    SyntaxOnly,
    SyntaxAndMx,
    FullSmtp
}

/// <summary>
/// Mode penggunaan SOCKS5 proxy untuk koneksi SMTP Port 25.
/// </summary>
public enum Socks5ProxyMode
{
    Disabled,
    SingleProxy,
    RotatePool
}

/// <summary>
/// Tingkat keparahan log aktivitas aplikasi.
/// </summary>
public enum LogLevel
{
    Info,
    Ok,
    Warn,
    Error,
    Smtp,
    Proxy
}
