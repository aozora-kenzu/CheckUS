using System.Net;
using System.Security.Cryptography;
using CheckUS.Core.Models;
using CheckUS.Core.Services.ImportExport;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Runtime;
using CheckUS.Core.Services.Security;
using CheckUS.Core.Services.Storage;
using CheckUS.Core.Services.Update;
using Xunit;

namespace CheckUS.Core.Tests;

public sealed class StorageSecurityUpdaterTests
{
    [Fact]
    public void DpapiSecretProtector_RoundTripsSecretAndRejectsPlaintext()
    {
        var protector = new DpapiSecretProtector();
        const string secret = "Socks5#SuperSecret!2026";

        var encrypted = protector.Protect(secret);
        Assert.StartsWith("dpapi:", encrypted);
        Assert.DoesNotContain(secret, encrypted);

        var decrypted = protector.Unprotect(encrypted);
        Assert.Equal(secret, decrypted);
        Assert.Equal(string.Empty, protector.Unprotect("plaintext-not-dpapi"));
    }

    [Fact]
    public void SecretRedactor_And_ActivityLogService_RedactProxyCredentialsInMemoryAndDisk()
    {
        var tempDir = CreateTempDir();
        try
        {
            var paths = new PortablePaths(tempDir);
            var logger = new ActivityLogService(paths);
            logger.RegisterSecret("MySecretPass123");
            logger.RegisterSecret("xy");

            logger.Proxy("SOCKS5", "Connecting via socks5://admin:TopSecret@127.0.0.1:1080 or proxy.local:1080:bob: rawpass with MySecretPass123 and pass=xy");
            logger.Proxy("SOCKS5", "Pool entry 10.0.0.1:1080:pooluser:PoolPass:Colon failed");

            var snap = logger.GetSnapshot();
            Assert.Equal(2, snap.Count);
            Assert.DoesNotContain("TopSecret", snap[0].Message);
            Assert.DoesNotContain("MySecretPass123", snap[0].Message);
            Assert.DoesNotContain("pass=xy", snap[0].Message);
            Assert.Contains($"socks5://admin:{SecretRedactor.Mask}@127.0.0.1:1080", snap[0].Message);
            Assert.Contains($"pass={SecretRedactor.Mask}", snap[0].Message);
            Assert.DoesNotContain("PoolPass:Colon", snap[1].Message);
            Assert.Contains($"10.0.0.1:1080:pooluser:{SecretRedactor.Mask}", snap[1].Message);

            var diskLog = File.ReadAllText(paths.LogFile);
            Assert.DoesNotContain("TopSecret", diskLog);
            Assert.DoesNotContain("MySecretPass123", diskLog);
            Assert.DoesNotContain("PoolPass:Colon", diskLog);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void PortableStorageService_SavesAndLoadsSettingsWindowStateAndSessions()
    {
        var tempDir = CreateTempDir();
        try
        {
            var paths = new PortablePaths(tempDir);
            var storage = new PortableStorageService(paths);

            var settings = new AppSettings
            {
                SmtpPort = 25,
                ProxyMode = Socks5ProxyMode.SingleProxy,
                Socks5Host = "127.0.0.1",
                Socks5Port = 1080,
                ForceSmoothAnimations = true,
                ReducedMotion = true // Harus dinormalkan jadi mutually exclusive
            };
            storage.SaveSettings(settings);

            var loaded = storage.LoadSettings();
            Assert.Equal(Socks5ProxyMode.SingleProxy, loaded.ProxyMode);
            Assert.True(loaded.ForceSmoothAnimations);
            Assert.False(loaded.ReducedMotion);

            var win = new WindowStateData { Width = 1400, Height = 900, X = 100, Y = 50, IsMaximized = true };
            storage.SaveWindowState(win);
            var loadedWin = storage.LoadWindowState();
            Assert.Equal(1400, loadedWin.Width);
            Assert.True(loadedWin.IsMaximized);

            var session = new ValidationSessionRecord
            {
                Name = "Test Session",
                TotalCount = 2,
                ValidCount = 1,
                InvalidCount = 1,
                Results = [new EmailValidationResult { Email = "a@b.com", Status = ValidationStatus.Valid }]
            };
            storage.SaveSession(session);
            var sessions = storage.LoadRecentSessions();
            Assert.Single(sessions);
            Assert.Equal("Test Session", sessions[0].Name);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void SingleInstanceService_BlocksSecondInstanceInSamePortableFolder()
    {
        var tempDir = CreateTempDir();
        try
        {
            using var first = new SingleInstanceService(tempDir);
            Assert.True(first.IsPrimaryInstance);

            using var second = new SingleInstanceService(tempDir);
            Assert.False(second.IsPrimaryInstance);

            first.ReleaseForRestart();

            using var third = new SingleInstanceService(tempDir);
            Assert.True(third.IsPrimaryInstance);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task ImportExportService_ExportsAndReimportsTxtCsvJson()
    {
        var tempDir = CreateTempDir();
        try
        {
            var items = new List<EmailValidationResult>
            {
                new() { Email = "valid@example.com", Status = ValidationStatus.Valid, ConfidenceScore = 100, Reason = "OK, accepted" },
                new() { Email = "bad@example.com", Status = ValidationStatus.Invalid, ConfidenceScore = 0, Reason = "550 \"Unknown\"" }
            };

            var txtPath = Path.Combine(tempDir, "out.txt");
            var csvPath = Path.Combine(tempDir, "out.csv");
            var jsonPath = Path.Combine(tempDir, "out.json");

            await ImportExportService.ExportTxtAsync(txtPath, items);
            await ImportExportService.ExportCsvAsync(csvPath, items);
            await ImportExportService.ExportJsonAsync(jsonPath, items);

            var (fromTxt, _) = await ImportExportService.ImportFromFileAsync(txtPath, true);
            var (fromCsv, _) = await ImportExportService.ImportFromFileAsync(csvPath, true);
            var (fromJson, _) = await ImportExportService.ImportFromFileAsync(jsonPath, true);

            Assert.Equal(2, fromTxt.Count);
            Assert.Equal(2, fromCsv.Count);
            Assert.Equal(2, fromJson.Count);

            // Verifikasi nested JSON object + empty valid JSON
            var nestedJsonPath = Path.Combine(tempDir, "nested.json");
            await File.WriteAllTextAsync(nestedJsonPath, """
            {
              "meta": { "source": "crm" },
              "data": {
                "users": [
                  { "id": 1, "email": "nested1@example.com" },
                  { "id": 2, "contact": { "mail": "nested2@example.com" } }
                ]
              }
            }
            """);
            var (fromNested, _) = await ImportExportService.ImportFromFileAsync(nestedJsonPath, true);
            Assert.Equal(2, fromNested.Count);
            Assert.Contains("nested1@example.com", fromNested);
            Assert.Contains("nested2@example.com", fromNested);

            var emptyJsonPath = Path.Combine(tempDir, "empty.json");
            await File.WriteAllTextAsync(emptyJsonPath, """{ "users": [] }""");
            var (fromEmpty, _) = await ImportExportService.ImportFromFileAsync(emptyJsonPath, true);
            Assert.Empty(fromEmpty);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task ImportExportService_ExportSplitByStatusTxt_GroupsUnknownAndUncheckProperly()
    {
        var tempDir = CreateTempDir();
        try
        {
            var items = new List<EmailValidationResult>
            {
                new() { Email = "ok@example.com", Status = ValidationStatus.Valid },
                new() { Email = "bad@example.com", Status = ValidationStatus.Invalid },
                new() { Email = "unk@example.com", Status = ValidationStatus.Unknown },
                new() { Email = "grey@example.com", Status = ValidationStatus.Greylisted },
                new() { Email = "timeout@example.com", Status = ValidationStatus.Timeout },
                new() { Email = "stopped@example.com", Status = ValidationStatus.Unchecked },
                new() { Email = "queued@example.com", Status = ValidationStatus.Pending }
            };

            Assert.True(ValidationStatusClassifier.IsUnknown(ValidationStatus.Unknown));
            Assert.True(ValidationStatusClassifier.IsUnknown(ValidationStatus.Greylisted));
            Assert.False(ValidationStatusClassifier.IsUnknown(ValidationStatus.Timeout));

            Assert.True(ValidationStatusClassifier.IsUnchecked(ValidationStatus.Unchecked));
            Assert.True(ValidationStatusClassifier.IsUnchecked(ValidationStatus.Timeout));
            Assert.True(ValidationStatusClassifier.IsUnchecked(ValidationStatus.Pending));
            Assert.True(ValidationStatusClassifier.IsUnchecked(ValidationStatus.Error));
            Assert.False(ValidationStatusClassifier.IsUnchecked(ValidationStatus.Valid));

            var summary = await ImportExportService.ExportSplitByStatusTxtAsync(tempDir, items);

            Assert.Equal(1, summary["valid.txt"]);
            Assert.Equal(1, summary["invalid.txt"]);
            Assert.Equal(2, summary["unknown.txt"]);
            Assert.Equal(3, summary["uncheck.txt"]);

            var unknownLines = await File.ReadAllLinesAsync(Path.Combine(tempDir, "unknown.txt"));
            Assert.Contains("unk@example.com", unknownLines);
            Assert.Contains("grey@example.com", unknownLines);

            var uncheckLines = await File.ReadAllLinesAsync(Path.Combine(tempDir, "uncheck.txt"));
            Assert.Contains("timeout@example.com", uncheckLines);
            Assert.Contains("stopped@example.com", uncheckLines);
            Assert.Contains("queued@example.com", uncheckLines);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void GitHubUpdateService_VersionComparisonAndSha256Extraction()
    {
        Assert.True(GitHubUpdateService.CompareVersions("1.0.1", "1.0.0") > 0);
        Assert.True(GitHubUpdateService.CompareVersions("1.2.0", "1.1.9") > 0);
        Assert.Equal(0, GitHubUpdateService.CompareVersions("v1.0.0", "1.0.0"));
        Assert.True(GitHubUpdateService.CompareVersions("1.0.0", "1.0.1") < 0);

        var validHex = new string('a', 64);
        Assert.Equal(validHex, GitHubUpdateService.ExtractSha256Hex($"{validHex}  CheckUS.exe\r\n"));
        Assert.Null(GitHubUpdateService.ExtractSha256Hex("malformed-checksum"));
    }

    [Fact]
    public async Task GitHubUpdateService_DownloadAndVerifyUpdateAsync_FailsClosedWhenChecksumMissingAndVerifiesHash()
    {
        var tempDir = CreateTempDir();
        try
        {
            var exeBytes = "fake-portable-exe-payload"u8.ToArray();
            var expectedSha = Convert.ToHexString(SHA256.HashData(exeBytes)).ToLowerInvariant();
            var exeRequested = false;

            var handler = new StubHttpMessageHandler(req =>
            {
                var uri = req.RequestUri!.ToString();
                if (uri.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent($"{expectedSha}  CheckUS.exe\n")
                    };
                }

                if (uri.EndsWith(".badsha", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent($"{new string('0', 64)}  CheckUS.exe\n")
                    };
                }

                exeRequested = true;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(exeBytes)
                };
            });

            using var http = new HttpClient(handler);
            var paths = new PortablePaths(tempDir);
            var logger = new ActivityLogService(paths);
            var updater = new GitHubUpdateService(http, paths, logger);

            // 1. Missing SHA-256 URL must fail-closed without downloading binary
            var missingSha = await updater.DownloadAndVerifyUpdateAsync(new UpdateCheckResult
            {
                Success = true,
                UpdateAvailable = true,
                LatestVersion = "2.0.0",
                ExeDownloadUrl = "https://example.invalid/CheckUS.exe",
                Sha256DownloadUrl = null
            });

            Assert.False(missingSha.Success);
            Assert.Null(missingSha.StagedExePath);
            Assert.Contains("fail-closed", missingSha.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(exeRequested);

            // 2. Mismatched SHA-256 must fail and clean up staged file
            var mismatch = await updater.DownloadAndVerifyUpdateAsync(new UpdateCheckResult
            {
                Success = true,
                UpdateAvailable = true,
                LatestVersion = "2.0.0",
                ExeDownloadUrl = "https://example.invalid/CheckUS.exe",
                Sha256DownloadUrl = "https://example.invalid/CheckUS.exe.badsha"
            });

            Assert.False(mismatch.Success);
            Assert.Null(mismatch.StagedExePath);
            Assert.Contains("verification failed", mismatch.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(File.Exists(Path.Combine(paths.UpdatesDirectory, "CheckUS-2.0.0.exe.new")));

            // 3. Matching SHA-256 succeeds and stages file
            var ok = await updater.DownloadAndVerifyUpdateAsync(new UpdateCheckResult
            {
                Success = true,
                UpdateAvailable = true,
                LatestVersion = "2.0.0",
                ExeDownloadUrl = "https://example.invalid/CheckUS.exe",
                Sha256DownloadUrl = "https://example.invalid/CheckUS.exe.sha256"
            });

            Assert.True(ok.Success, ok.Message);
            Assert.NotNull(ok.StagedExePath);
            Assert.True(File.Exists(ok.StagedExePath));
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private static string CreateTempDir()
    {
        var path = Path.Combine(Path.GetTempPath(), "CheckUS_Test_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(path);
        return path;
    }

    private static void TryDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }
}
