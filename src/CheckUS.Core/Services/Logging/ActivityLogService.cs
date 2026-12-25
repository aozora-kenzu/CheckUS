using System.Collections.Concurrent;
using System.Text;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Security;
using CheckUS.Core.Services.Storage;

namespace CheckUS.Core.Services.Logging;

/// <summary>
/// Layanan pencatatan aktivitas real-time ke buffer UI dan file data/logs/checkus.log
/// dengan penyamaran otomatis kredensial SOCKS5 proxy.
/// </summary>
public sealed class ActivityLogService
{
    private const int MaxMemoryEntries = 2000;
    private readonly PortablePaths _paths;
    private readonly object _lock = new();
    private readonly LinkedList<LogEntry> _entries = new();
    private readonly ConcurrentDictionary<string, byte> _registeredSecrets = new(StringComparer.Ordinal);

    public event Action<LogEntry>? EntryAdded;

    public ActivityLogService(PortablePaths paths)
    {
        _paths = paths;
        _paths.EnsureDirectories();
    }

    /// <summary>
    /// Mendaftarkan string sensitif (mis. password SOCKS5) agar selalu disamarkan sebelum dicatat.
    /// </summary>
    public void RegisterSecret(string? secret)
    {
        if (!string.IsNullOrEmpty(secret))
        {
            _registeredSecrets.TryAdd(secret, 0);
        }
    }

    public void ClearRegisteredSecrets() => _registeredSecrets.Clear();

    public void Log(LogLevel level, string source, string message)
    {
        var sanitized = SecretRedactor.Redact(message, _registeredSecrets.Keys);
        var entry = new LogEntry(DateTimeOffset.UtcNow, level, source, sanitized);

        lock (_lock)
        {
            _entries.AddLast(entry);
            while (_entries.Count > MaxMemoryEntries)
            {
                _entries.RemoveFirst();
            }

            try
            {
                var line = $"[{entry.Timestamp.ToLocalTime():yyyy-MM-dd HH:mm:ss.fff}] [{entry.LevelTag,-5}] [{entry.Source}] {entry.Message}{Environment.NewLine}";
                File.AppendAllText(_paths.LogFile, line, new UTF8Encoding(false));
            }
            catch
            {
                // Jangan sampai kegagalan tulis log mengganggu eksekusi validasi
            }
        }

        EntryAdded?.Invoke(entry);
    }

    public void Info(string source, string message) => Log(LogLevel.Info, source, message);
    public void Ok(string source, string message) => Log(LogLevel.Ok, source, message);
    public void Warn(string source, string message) => Log(LogLevel.Warn, source, message);
    public void Error(string source, string message) => Log(LogLevel.Error, source, message);
    public void Smtp(string source, string message) => Log(LogLevel.Smtp, source, message);
    public void Proxy(string source, string message) => Log(LogLevel.Proxy, source, message);

    public List<LogEntry> GetSnapshot()
    {
        lock (_lock)
        {
            return _entries.ToList();
        }
    }

    public void ClearMemory()
    {
        lock (_lock)
        {
            _entries.Clear();
        }
    }
}
