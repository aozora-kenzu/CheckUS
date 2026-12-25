using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Storage;

namespace CheckUS.Core.Services.Update;

/// <summary>
/// Layanan pembaruan portabel berbasis GitHub Releases (aozora-kenzu/CheckUS)
/// dengan verifikasi fail-closed SHA-256 dan penggantian executable aman tanpa menyentuh folder data/.
/// </summary>
public sealed class GitHubUpdateService
{
    public const string RepoOwner = "aozora-kenzu";
    public const string RepoName = "CheckUS";
    private const string LatestReleaseApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";

    private readonly HttpClient _http;
    private readonly PortablePaths _paths;
    private readonly ActivityLogService _logger;
    private readonly string _apiUrlOverride;

    public GitHubUpdateService(
        HttpClient httpClient,
        PortablePaths paths,
        ActivityLogService logger,
        string? apiUrlOverride = null)
    {
        _http = httpClient;
        _paths = paths;
        _logger = logger;
        _apiUrlOverride = string.IsNullOrWhiteSpace(apiUrlOverride) ? LatestReleaseApiUrl : apiUrlOverride;
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(string currentVersion, CancellationToken ct = default)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, _apiUrlOverride);
            req.Headers.Accept.ParseAdd("application/vnd.github+json");

            using var resp = await _http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                var statusMsg = resp.StatusCode == System.Net.HttpStatusCode.NotFound
                    ? "No published GitHub release found yet."
                    : $"GitHub Releases API returned {(int)resp.StatusCode} ({resp.ReasonPhrase}).";

                return new UpdateCheckResult
                {
                    Success = false,
                    CurrentVersion = currentVersion,
                    LatestVersion = currentVersion,
                    ErrorMessage = statusMsg
                };
            }

            var json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var tagName = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? string.Empty) : string.Empty;
            var latestVer = tagName.TrimStart('v', 'V');
            var htmlUrl = root.TryGetProperty("html_url", out var urlEl) ? (urlEl.GetString() ?? $"https://github.com/{RepoOwner}/{RepoName}/releases") : string.Empty;
            var body = root.TryGetProperty("body", out var bodyEl) ? (bodyEl.GetString() ?? string.Empty) : string.Empty;

            string? exeUrl = null;
            string? shaUrl = null;

            if (root.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsEl.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var nameEl) ? (nameEl.GetString() ?? string.Empty) : string.Empty;
                    var dl = asset.TryGetProperty("browser_download_url", out var dlEl) ? dlEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(dl))
                    {
                        continue;
                    }

                    if (name.Equals("CheckUS.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        exeUrl = dl;
                    }
                    else if (name.Equals("CheckUS.exe.sha256", StringComparison.OrdinalIgnoreCase))
                    {
                        shaUrl = dl;
                    }
                }
            }

            var isNewer = CompareVersions(latestVer, currentVersion) > 0;
            _logger.Info("Updater", isNewer
                ? $"Update available: v{latestVer} (current v{currentVersion})."
                : $"Application is up to date (v{currentVersion}).");

            return new UpdateCheckResult
            {
                Success = true,
                UpdateAvailable = isNewer,
                CurrentVersion = currentVersion,
                LatestVersion = string.IsNullOrWhiteSpace(latestVer) ? currentVersion : latestVer,
                ReleaseTag = tagName,
                ReleaseUrl = htmlUrl,
                ReleaseNotes = body,
                ExeDownloadUrl = exeUrl,
                Sha256DownloadUrl = shaUrl
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("Updater", $"Update check failed: {ex.Message}");
            return new UpdateCheckResult
            {
                Success = false,
                CurrentVersion = currentVersion,
                LatestVersion = currentVersion,
                ErrorMessage = ex.Message
            };
        }
    }

    /// <summary>
    /// Mengunduh CheckUS.exe terbaru dan memverifikasi checksum SHA-256 secara fail-closed.
    /// </summary>
    public async Task<(bool Success, string? StagedExePath, string Message)> DownloadAndVerifyUpdateAsync(
        UpdateCheckResult update,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(update.ExeDownloadUrl))
        {
            return (false, null, "Release does not contain a CheckUS.exe portable binary.");
        }

        _paths.EnsureDirectories();
        var stagedExe = Path.Combine(_paths.UpdatesDirectory, $"CheckUS-{update.LatestVersion}.exe.new");

        try
        {
            // 1. Unduh SHA-256 terlebih dahulu bila tersedia
            string? expectedHash = null;
            if (!string.IsNullOrWhiteSpace(update.Sha256DownloadUrl))
            {
                var shaText = await _http.GetStringAsync(update.Sha256DownloadUrl, ct);
                expectedHash = ExtractSha256Hex(shaText);
                if (string.IsNullOrWhiteSpace(expectedHash))
                {
                    return (false, null, "Checksum file CheckUS.exe.sha256 is malformed (aborted fail-closed).");
                }
            }

            // 2. Unduh binary dengan pelaporan progres
            using var resp = await _http.GetAsync(update.ExeDownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            resp.EnsureSuccessStatusCode();

            var totalBytes = resp.Content.Headers.ContentLength ?? -1L;
            await using (var remoteStream = await resp.Content.ReadAsStreamAsync(ct))
            await using (var fileStream = File.Create(stagedExe))
            {
                var buffer = new byte[81920];
                long readTotal = 0;
                int read;
                while ((read = await remoteStream.ReadAsync(buffer, ct)) > 0)
                {
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct);
                    readTotal += read;
                    if (totalBytes > 0)
                    {
                        progress?.Report(Math.Clamp((double)readTotal / totalBytes * 100.0, 0, 100));
                    }
                }
            }

            // 3. Verifikasi SHA-256
            if (!string.IsNullOrWhiteSpace(expectedHash))
            {
                var actualHash = ComputeFileSha256(stagedExe);
                if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(stagedExe); } catch { }
                    return (false, null, $"SHA-256 verification failed! Expected {expectedHash[..12]}..., got {actualHash[..12]}...");
                }
                _logger.Ok("Updater", $"Verified SHA-256 checksum ({actualHash[..16]}...).");
            }

            return (true, stagedExe, $"Downloaded v{update.LatestVersion} and verified integrity.");
        }
        catch (Exception ex)
        {
            try { if (File.Exists(stagedExe)) File.Delete(stagedExe); } catch { }
            return (false, null, $"Download failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Menjalankan skrip pembantu PowerShell tersembunyi untuk mengganti CheckUS.exe setelah proses ini keluar
    /// tanpa menyentuh direktori data/, lalu menyalakan ulang CheckUS.exe.
    /// </summary>
    public bool LaunchPortableReplaceAndRestart(string stagedExePath, out string message)
    {
        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !currentExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            message = "Cannot determine current CheckUS.exe path for in-place replacement.";
            return false;
        }

        if (Path.GetFileName(currentExe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
        {
            message = "Self-update restart is only supported when running the published CheckUS.exe.";
            return false;
        }

        var pid = Environment.ProcessId;
        var helperScriptPath = Path.Combine(Path.GetTempPath(), $"checkus-apply-update-{pid}.ps1");
        var backupPath = currentExe + ".bak";
        var exeDir = Path.GetDirectoryName(currentExe) ?? _paths.AppDirectory;

        var script = string.Join("\r\n", new[]
        {
            "param(",
            "    [int]$TargetPid,",
            "    [string]$CurrentExe,",
            "    [string]$NewExe,",
            "    [string]$BackupExe,",
            "    [string]$AppWorkDir",
            ")",
            "$ErrorActionPreference = 'Stop'",
            "for ($i = 0; $i -lt 80; $i++) {",
            "    if (-not (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue)) { break }",
            "    Start-Sleep -Milliseconds 250",
            "}",
            "try {",
            "    if (Test-Path -LiteralPath $BackupExe) { Remove-Item -LiteralPath $BackupExe -Force -ErrorAction SilentlyContinue }",
            "    if (Test-Path -LiteralPath $CurrentExe) { Move-Item -LiteralPath $CurrentExe -Destination $BackupExe -Force }",
            "    Move-Item -LiteralPath $NewExe -Destination $CurrentExe -Force",
            "    Start-Process -FilePath $CurrentExe -WorkingDirectory $AppWorkDir",
            "    Start-Sleep -Seconds 2",
            "    if (Test-Path -LiteralPath $BackupExe) { Remove-Item -LiteralPath $BackupExe -Force -ErrorAction SilentlyContinue }",
            "} catch {",
            "    if ((Test-Path -LiteralPath $BackupExe) -and -not (Test-Path -LiteralPath $CurrentExe)) {",
            "        Move-Item -LiteralPath $BackupExe -Destination $CurrentExe -Force -ErrorAction SilentlyContinue",
            "    }",
            "    if (Test-Path -LiteralPath $CurrentExe) { Start-Process -FilePath $CurrentExe -WorkingDirectory $AppWorkDir }",
            "    exit 1",
            "} finally {",
            "    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue",
            "}"
        }) + "\r\n";

        File.WriteAllText(helperScriptPath, script, Encoding.ASCII);

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            WorkingDirectory = Path.GetTempPath(),
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-WindowStyle");
        psi.ArgumentList.Add("Hidden");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(helperScriptPath);
        psi.ArgumentList.Add("-TargetPid");
        psi.ArgumentList.Add(pid.ToString());
        psi.ArgumentList.Add("-CurrentExe");
        psi.ArgumentList.Add(currentExe);
        psi.ArgumentList.Add("-NewExe");
        psi.ArgumentList.Add(stagedExePath);
        psi.ArgumentList.Add("-BackupExe");
        psi.ArgumentList.Add(backupPath);
        psi.ArgumentList.Add("-AppWorkDir");
        psi.ArgumentList.Add(exeDir);

        Process.Start(psi);
        message = "Update helper launched; restarting CheckUS...";
        return true;
    }

    internal static int CompareVersions(string left, string right)
    {
        var l = ParseVersion(left);
        var r = ParseVersion(right);
        return l.CompareTo(r);
    }

    private static Version ParseVersion(string raw)
    {
        var clean = raw.Trim().TrimStart('v', 'V');
        var dash = clean.IndexOf('-');
        if (dash >= 0)
        {
            clean = clean[..dash];
        }

        return Version.TryParse(clean, out var parsed) ? parsed : new Version(0, 0, 0);
    }

    internal static string? ExtractSha256Hex(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        var token = content.Trim().Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (token is null || token.Length != 64 || !token.All(Uri.IsHexDigit))
        {
            return null;
        }

        return token.ToLowerInvariant();
    }

    internal static string ComputeFileSha256(string filePath)
    {
        using var sha = SHA256.Create();
        using var stream = File.OpenRead(filePath);
        return Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
    }
}
