using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CheckUS.Core.Models;

namespace CheckUS.Core.Services.Storage;

/// <summary>
/// Pengelola jalur direktori portabel aplikasi. Seluruh file state, cache, log, export, dan update
/// disimpan 100% di folder data/ di sebelah CheckUS.exe (zero Registry, zero %AppData%).
/// </summary>
public sealed class PortablePaths
{
    public string AppDirectory { get; }
    public string DataDirectory { get; }
    public string SettingsFile { get; }
    public string WindowStateFile { get; }
    public string MxCacheFile { get; }
    public string SessionsDirectory { get; }
    public string ExportsDirectory { get; }
    public string LogsDirectory { get; }
    public string LogFile { get; }
    public string UpdatesDirectory { get; }

    public PortablePaths(string? appDirectoryOverride = null)
    {
        AppDirectory = string.IsNullOrWhiteSpace(appDirectoryOverride)
            ? AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            : Path.GetFullPath(appDirectoryOverride);

        DataDirectory = Path.Combine(AppDirectory, "data");
        SettingsFile = Path.Combine(DataDirectory, "settings.json");
        WindowStateFile = Path.Combine(DataDirectory, "window-state.json");
        MxCacheFile = Path.Combine(DataDirectory, "mx-cache.json");
        SessionsDirectory = Path.Combine(DataDirectory, "sessions");
        ExportsDirectory = Path.Combine(DataDirectory, "exports");
        LogsDirectory = Path.Combine(DataDirectory, "logs");
        LogFile = Path.Combine(LogsDirectory, "checkus.log");
        UpdatesDirectory = Path.Combine(DataDirectory, "updates");
    }

    public void EnsureDirectories()
    {
        Directory.CreateDirectory(DataDirectory);
        Directory.CreateDirectory(SessionsDirectory);
        Directory.CreateDirectory(ExportsDirectory);
        Directory.CreateDirectory(LogsDirectory);
        Directory.CreateDirectory(UpdatesDirectory);
    }
}

/// <summary>
/// Layanan baca/tulis JSON atomik untuk pengaturan, window state, MX cache, dan riwayat sesi validasi.
/// </summary>
public sealed class PortableStorageService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _ioLock = new();

    public PortablePaths Paths { get; }

    public PortableStorageService(PortablePaths paths)
    {
        Paths = paths;
        Paths.EnsureDirectories();
    }

    public AppSettings LoadSettings()
    {
        var settings = ReadJsonOrDefault(Paths.SettingsFile, () => new AppSettings());
        // Pastikan ForceSmoothAnimations & ReducedMotion selalu mutually exclusive
        if (settings.ForceSmoothAnimations && settings.ReducedMotion)
        {
            settings.ReducedMotion = false;
        }
        return settings;
    }

    public void SaveSettings(AppSettings settings)
    {
        if (settings.ForceSmoothAnimations && settings.ReducedMotion)
        {
            settings.ReducedMotion = false;
        }
        WriteJsonAtomic(Paths.SettingsFile, settings);
    }

    public WindowStateData LoadWindowState()
        => ReadJsonOrDefault(Paths.WindowStateFile, () => new WindowStateData());

    public void SaveWindowState(WindowStateData state)
        => WriteJsonAtomic(Paths.WindowStateFile, state);

    public List<DomainLookupCacheEntry> LoadMxCache()
        => ReadJsonOrDefault(Paths.MxCacheFile, () => new List<DomainLookupCacheEntry>());

    public void SaveMxCache(List<DomainLookupCacheEntry> entries)
        => WriteJsonAtomic(Paths.MxCacheFile, entries);

    public void SaveSession(ValidationSessionRecord session)
    {
        Paths.EnsureDirectories();
        var safeId = string.Concat(session.SessionId.Where(char.IsLetterOrDigit));
        if (string.IsNullOrEmpty(safeId))
        {
            safeId = Guid.NewGuid().ToString("N")[..12];
        }
        var path = Path.Combine(Paths.SessionsDirectory, $"session-{safeId}.json");
        WriteJsonAtomic(path, session);
    }

    public List<ValidationSessionRecord> LoadRecentSessions(int maxCount = 25)
    {
        var list = new List<ValidationSessionRecord>();
        if (!Directory.Exists(Paths.SessionsDirectory))
        {
            return list;
        }

        foreach (var file in Directory.GetFiles(Paths.SessionsDirectory, "session-*.json")
                     .OrderByDescending(File.GetLastWriteTimeUtc)
                     .Take(maxCount))
        {
            try
            {
                var json = File.ReadAllText(file, Encoding.UTF8);
                var rec = JsonSerializer.Deserialize<ValidationSessionRecord>(json, JsonOptions);
                if (rec is not null)
                {
                    list.Add(rec);
                }
            }
            catch
            {
                // Abaikan file sesi korup agar startup tetap mulus
            }
        }

        return list.OrderByDescending(x => x.CreatedAtUtc).ToList();
    }

    public void DeleteSession(string sessionId)
    {
        var safeId = string.Concat(sessionId.Where(char.IsLetterOrDigit));
        if (string.IsNullOrEmpty(safeId))
        {
            return;
        }

        var path = Path.Combine(Paths.SessionsDirectory, $"session-{safeId}.json");
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    private T ReadJsonOrDefault<T>(string path, Func<T> factory)
    {
        lock (_ioLock)
        {
            if (!File.Exists(path))
            {
                return factory();
            }

            try
            {
                var json = File.ReadAllText(path, Encoding.UTF8);
                return JsonSerializer.Deserialize<T>(json, JsonOptions) ?? factory();
            }
            catch
            {
                return factory();
            }
        }
    }

    private void WriteJsonAtomic<T>(string path, T value)
    {
        lock (_ioLock)
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(value, JsonOptions);
            var temp = path + ".tmp";
            File.WriteAllText(temp, json, new UTF8Encoding(false));
            File.Move(temp, path, overwrite: true);
        }
    }
}
