using System.Collections.Concurrent;
using System.Diagnostics;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Network;
using CheckUS.Core.Services.Security;

namespace CheckUS.Core.Services.Validation;

/// <summary>
/// Orkestrator validasi bulk email multi-layer (Syntax -> DNS MX -> SMTP Port 25 Zero-Send)
/// dengan concurrency terkontrol, per-domain rate limit, cache MX/Catch-All, rotasi SOCKS5 proxy,
/// retry greylisting, dan kontrol Pause/Resume/Stop real-time.
/// </summary>
public sealed class BulkValidationEngine
{
    private readonly DnsMxResolver _dnsResolver;
    private readonly SmtpProbeClient _smtpClient;
    private readonly DpapiSecretProtector _protector;
    private readonly ActivityLogService _logger;

    private readonly object _pauseLock = new();
    private TaskCompletionSource<bool>? _pauseTcs;
    private volatile bool _isPaused;
    private int _proxyRotationIndex;

    public bool IsPaused => _isPaused;

    public BulkValidationEngine(
        DnsMxResolver dnsResolver,
        SmtpProbeClient smtpClient,
        DpapiSecretProtector protector,
        ActivityLogService logger)
    {
        _dnsResolver = dnsResolver;
        _smtpClient = smtpClient;
        _protector = protector;
        _logger = logger;
    }

    public void Pause()
    {
        lock (_pauseLock)
        {
            if (_isPaused)
            {
                return;
            }
            _isPaused = true;
            _pauseTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        _logger.Warn("Engine", "Bulk validation paused by user.");
    }

    public void Resume()
    {
        TaskCompletionSource<bool>? toRelease = null;
        lock (_pauseLock)
        {
            if (!_isPaused)
            {
                return;
            }
            _isPaused = false;
            toRelease = _pauseTcs;
            _pauseTcs = null;
        }
        toRelease?.TrySetResult(true);
        _logger.Info("Engine", "Bulk validation resumed.");
    }

    private async Task WaitIfPausedAsync(CancellationToken ct)
    {
        Task? waitTask = null;
        lock (_pauseLock)
        {
            if (_isPaused && _pauseTcs is not null)
            {
                waitTask = _pauseTcs.Task;
            }
        }

        if (waitTask is not null)
        {
            await waitTask.WaitAsync(ct);
        }
    }

    /// <summary>
    /// Membangun daftar endpoint SOCKS5 proxy aktif dari AppSettings (mendekripsi DPAPI &amp; mendaftarkan secret ke logger).
    /// </summary>
    public List<Socks5ProxyEndpoint> ResolveConfiguredProxies(AppSettings settings)
    {
        var list = new List<Socks5ProxyEndpoint>();

        if (settings.ProxyMode == Socks5ProxyMode.Disabled)
        {
            return list;
        }

        if (settings.ProxyMode == Socks5ProxyMode.SingleProxy)
        {
            if (!string.IsNullOrWhiteSpace(settings.Socks5Host) && settings.Socks5Port is >= 1 and <= 65535)
            {
                var password = _protector.Unprotect(settings.Socks5PasswordEncrypted);
                _logger.RegisterSecret(password);

                list.Add(new Socks5ProxyEndpoint
                {
                    Host = settings.Socks5Host.Trim(),
                    Port = settings.Socks5Port,
                    Username = string.IsNullOrWhiteSpace(settings.Socks5Username) ? null : settings.Socks5Username.Trim(),
                    Password = string.IsNullOrEmpty(password) ? null : password,
                    ResolveHostnameRemotely = settings.Socks5ResolveHostnameRemotely
                });
            }
            return list;
        }

        if (settings.ProxyMode == Socks5ProxyMode.RotatePool)
        {
            var rawPool = _protector.Unprotect(settings.Socks5ProxyPoolEncrypted);
            var lineNumber = 0;
            foreach (var line in rawPool.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                lineNumber++;
                var trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#'))
                {
                    continue;
                }

                if (Socks5ProxyEndpoint.TryParse(trimmed, settings.Socks5ResolveHostnameRemotely, out var ep, out var parseErr) && ep is not null)
                {
                    _logger.RegisterSecret(ep.Password);
                    list.Add(ep);
                }
                else
                {
                    _logger.Warn("Proxy", $"Skipped invalid SOCKS5 pool entry on line {lineNumber}: {parseErr ?? "Malformed syntax"}");
                }
            }
        }

        return list;
    }

    public async Task RunBulkAsync(
        IReadOnlyList<EmailValidationResult> items,
        AppSettings settings,
        Action<EmailValidationResult>? onItemUpdated,
        Action<BulkValidationStats>? onStatsUpdated,
        CancellationToken ct)
    {
        Resume(); // Pastikan tidak tertinggal dalam status pause dari sesi sebelumnya

        var customDisposables = EmailSyntaxValidator.ParseDomainList(settings.CustomDisposableDomains);
        var whitelistedDomains = EmailSyntaxValidator.ParseDomainList(settings.WhitelistedDomains);
        var proxies = ResolveConfiguredProxies(settings);

        if (settings.ProxyMode != Socks5ProxyMode.Disabled)
        {
            if (proxies.Count > 0)
            {
                _logger.Proxy("Engine", $"SOCKS5 proxy mode '{settings.ProxyMode}' active with {proxies.Count} endpoint(s).");
            }
            else
            {
                _logger.Warn("Engine", $"SOCKS5 proxy mode '{settings.ProxyMode}' enabled, but no valid proxy endpoints configured. Falling back to Direct TCP.");
            }
        }

        var maxWorkers = Math.Clamp(settings.MaxConcurrency, 1, 64);
        var perDomainLimit = Math.Clamp(settings.PerDomainConcurrency, 1, 16);

        var domainGates = new ConcurrentDictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);
        var domainLastHit = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        var globalSw = Stopwatch.StartNew();
        var processed = 0;
        var valid = 0;
        var invalid = 0;
        var catchAll = 0;
        var disposable = 0;
        var roleBased = 0;
        var risky = 0;
        var unknown = 0;
        var uncheckedCount = 0;

        using var workerSemaphore = new SemaphoreSlim(maxWorkers, maxWorkers);
        var tasks = new List<Task>(items.Count);

        void EmitStats()
        {
            var elapsedSec = Math.Max(0.05, globalSw.Elapsed.TotalSeconds);
            var p = Volatile.Read(ref processed);
            onStatsUpdated?.Invoke(new BulkValidationStats
            {
                Total = items.Count,
                Processed = p,
                Valid = Volatile.Read(ref valid),
                Invalid = Volatile.Read(ref invalid),
                CatchAll = Volatile.Read(ref catchAll),
                Disposable = Volatile.Read(ref disposable),
                RoleBased = Volatile.Read(ref roleBased),
                Risky = Volatile.Read(ref risky),
                Unknown = Volatile.Read(ref unknown),
                Unchecked = Volatile.Read(ref uncheckedCount),
                EmailsPerSecond = Math.Round(p / elapsedSec, 2)
            });
        }

        _logger.Info("Engine", $"Starting bulk validation: {items.Count} email(s), depth={settings.ValidationDepth}, workers={maxWorkers}, port={settings.SmtpPort}.");
        EmitStats();

        try
        {
            foreach (var item in items)
            {
                await WaitIfPausedAsync(ct);
                await workerSemaphore.WaitAsync(ct);

                var currentItem = item;
                var task = Task.Run(async () =>
                {
                    try
                    {
                        await WaitIfPausedAsync(ct);
                        await ValidateSingleAsync(
                            currentItem,
                            settings,
                            customDisposables,
                            whitelistedDomains,
                            proxies,
                            domainGates,
                            domainLastHit,
                            perDomainLimit,
                            onItemUpdated,
                            ct);

                        Interlocked.Increment(ref processed);
                        switch (currentItem.Status)
                        {
                            case ValidationStatus.Valid:
                                Interlocked.Increment(ref valid);
                                break;
                            case ValidationStatus.Invalid:
                                Interlocked.Increment(ref invalid);
                                break;
                            case ValidationStatus.CatchAll:
                                Interlocked.Increment(ref catchAll);
                                break;
                            case ValidationStatus.Disposable:
                                Interlocked.Increment(ref disposable);
                                break;
                            case ValidationStatus.RoleBased:
                                Interlocked.Increment(ref roleBased);
                                break;
                            case ValidationStatus.Risky:
                                Interlocked.Increment(ref risky);
                                break;
                            case var s when ValidationStatusClassifier.IsUnknown(s):
                                Interlocked.Increment(ref unknown);
                                break;
                            case var s when ValidationStatusClassifier.IsUnchecked(s):
                                Interlocked.Increment(ref uncheckedCount);
                                break;
                            default:
                                Interlocked.Increment(ref unknown);
                                break;
                        }

                        onItemUpdated?.Invoke(currentItem);
                        EmitStats();
                    }
                    catch (OperationCanceledException)
                    {
                        // Biarkan blok catch pembatalan utama menandai seluruh item Pending/Running menjadi Unchecked
                    }
                    finally
                    {
                        workerSemaphore.Release();
                    }
                }, ct);

                tasks.Add(task);
            }

            await Task.WhenAll(tasks);
        }
        catch (OperationCanceledException)
        {
            try
            {
                await Task.WhenAll(tasks);
            }
            catch
            {
                // Abaikan pengecualian pembatalan dari worker aktif
            }

            // Semua email yang belum diperiksa atau terhenti saat berjalan masuk ke output Uncheck
            foreach (var item in items)
            {
                if (item.Status is ValidationStatus.Pending or ValidationStatus.Running)
                {
                    item.Status = ValidationStatus.Unchecked;
                    item.Reason = "Not checked (stopped by user)";
                    item.ConfidenceScore = 0;
                    item.Transcript.Add("[Engine] Unchecked: validation stopped before check completed.");
                    Interlocked.Increment(ref uncheckedCount);
                    onItemUpdated?.Invoke(item);
                }
            }

            EmitStats();
            _logger.Warn("Engine", $"Bulk validation stopped by cancellation ({Volatile.Read(ref uncheckedCount)} email(s) marked Uncheck).");
            throw;
        }
        finally
        {
            foreach (var gate in domainGates.Values)
            {
                gate.Dispose();
            }
        }

        globalSw.Stop();
        EmitStats();
        _logger.Ok("Engine", $"Completed {processed}/{items.Count} email(s) in {globalSw.Elapsed.TotalSeconds:0.1}s (Valid={valid}, Invalid={invalid}, CatchAll={catchAll}, Disposable={disposable}, Role={roleBased}, Risky={risky}, Unknown={unknown}, Uncheck={uncheckedCount}).");
    }

    private async Task ValidateSingleAsync(
        EmailValidationResult item,
        AppSettings settings,
        ISet<string> customDisposables,
        ISet<string> whitelistedDomains,
        IReadOnlyList<Socks5ProxyEndpoint> proxies,
        ConcurrentDictionary<string, SemaphoreSlim> domainGates,
        ConcurrentDictionary<string, long> domainLastHit,
        int perDomainLimit,
        Action<EmailValidationResult>? onItemUpdated,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        item.Status = ValidationStatus.Running;
        item.Reason = "Analyzing syntax...";
        item.Transcript.Clear();
        onItemUpdated?.Invoke(item);

        // === LAYER 1: Syntax & Hygiene ===
        var syntax = EmailSyntaxValidator.Analyze(item.OriginalInput, customDisposables, whitelistedDomains);
        item.SyntaxValid = syntax.IsValid;
        item.Email = string.IsNullOrEmpty(syntax.NormalizedEmail) ? item.OriginalInput : syntax.NormalizedEmail;
        item.LocalPart = syntax.LocalPart;
        item.Domain = syntax.AsciiDomain;
        item.IsDisposable = syntax.IsDisposable;
        item.IsRoleBased = syntax.IsRoleBased;
        item.TypoSuggestion = syntax.TypoSuggestion;

        if (!syntax.IsValid)
        {
            item.Status = ValidationStatus.Invalid;
            item.Reason = syntax.Reason;
            item.ConfidenceScore = 0;
            item.Transcript.Add($"[L1 Syntax] INVALID: {syntax.Reason}");
            FinalizeTiming(item, sw);
            return;
        }

        item.Transcript.Add($"[L1 Syntax] OK: {syntax.NormalizedEmail} (Disposable={syntax.IsDisposable}, Role={syntax.IsRoleBased})");
        if (!string.IsNullOrEmpty(syntax.TypoSuggestion))
        {
            item.Transcript.Add($"[L1 Hygiene] Possible domain typo -> {syntax.TypoSuggestion}");
        }

        if (settings.FlagDisposableDomains && syntax.IsDisposable && settings.SkipSmtpForDisposable)
        {
            item.Status = ValidationStatus.Disposable;
            item.Reason = "Disposable / temporary email domain";
            item.ConfidenceScore = 15;
            FinalizeTiming(item, sw);
            return;
        }

        if (settings.ValidationDepth == ValidationDepth.SyntaxOnly)
        {
            item.Status = DeterminePreSmtpStatus(syntax, settings);
            item.Reason = item.Status == ValidationStatus.Valid ? "Valid RFC syntax (Syntax-Only mode)" : item.Reason;
            if (item.Status == ValidationStatus.RoleBased) item.Reason = "Role-based address (Syntax-Only mode)";
            if (item.Status == ValidationStatus.Disposable) item.Reason = "Disposable email domain";
            item.ConfidenceScore = item.Status == ValidationStatus.Valid ? 60 : 35;
            FinalizeTiming(item, sw);
            return;
        }

        // === LAYER 2: Native DNS MX Lookup ===
        item.Reason = "Resolving DNS MX...";
        var mxResult = await _dnsResolver.ResolveMxAsync(
            syntax.AsciiDomain,
            settings.CustomDnsServers,
            TimeSpan.FromSeconds(Math.Clamp(settings.DnsTimeoutSeconds, 2, 30)),
            settings.FallbackToARecord,
            settings.MxCacheTtlMinutes,
            ct);

        item.MxFound = mxResult.Found;
        item.UsedFallbackARecord = mxResult.UsedFallbackARecord;
        item.MxRecords = mxResult.Records.Select(r => $"{r.Preference} {r.Exchange}").ToList();
        item.MxHost = mxResult.Records.FirstOrDefault()?.Exchange ?? string.Empty;

        if (!mxResult.Found || mxResult.Records.Count == 0)
        {
            if (mxResult.TimedOut || mxResult.LookupFailed)
            {
                item.Status = ValidationStatus.Unchecked;
                item.Reason = mxResult.TimedOut
                    ? "DNS lookup timed out (not checked)"
                    : $"DNS lookup failed (not checked): {mxResult.ErrorMessage ?? "unreachable"}";
                item.ConfidenceScore = 0;
                item.Transcript.Add($"[L2 DNS] UNCHECK: {item.Reason}");
            }
            else
            {
                item.Status = ValidationStatus.Invalid;
                item.Reason = mxResult.ErrorMessage ?? "Domain has no MX/A mail exchanger";
                item.ConfidenceScore = 5;
                item.Transcript.Add($"[L2 DNS] NO MX via {mxResult.ServerUsed}: {item.Reason}");
            }

            FinalizeTiming(item, sw);
            return;
        }

        item.Transcript.Add($"[L2 DNS] MX found via {mxResult.ServerUsed} ({(mxResult.FromCache ? "cached" : "live")}): {string.Join(", ", item.MxRecords.Take(3))}");

        if (settings.ValidationDepth == ValidationDepth.SyntaxAndMx)
        {
            item.Status = DeterminePreSmtpStatus(syntax, settings);
            item.Reason = item.Status switch
            {
                ValidationStatus.Disposable => "Disposable domain (MX active)",
                ValidationStatus.RoleBased => "Role-based address (MX active)",
                _ => $"MX verified ({item.MxHost})"
            };
            item.ConfidenceScore = item.Status == ValidationStatus.Valid ? 80 : 45;
            FinalizeTiming(item, sw);
            return;
        }

        // === LAYER 3: Non-Sending SMTP Port 25 Probe (Direct atau via SOCKS5 Proxy) ===
        var gate = domainGates.GetOrAdd(syntax.AsciiDomain, _ => new SemaphoreSlim(perDomainLimit, perDomainLimit));
        await gate.WaitAsync(ct);
        try
        {
            await ApplyPerDomainDelayAsync(syntax.AsciiDomain, settings.PerDomainDelayMs, domainLastHit, ct);
            await WaitIfPausedAsync(ct);

            var cachedCatchAll = settings.EnableCatchAllDetection
                ? _dnsResolver.GetCachedCatchAll(syntax.AsciiDomain, settings.MxCacheTtlMinutes)
                : null;
            var shouldProbeCatchAll = settings.EnableCatchAllDetection && cachedCatchAll is null;

            item.SmtpAttempted = true;
            item.Reason = $"Probing SMTP {item.MxHost}:{settings.SmtpPort}...";

            var probeResult = await ProbeWithFailoverAsync(
                mxResult.Records,
                syntax.NormalizedEmail,
                syntax.AsciiDomain,
                settings,
                proxies,
                shouldProbeCatchAll,
                ct);

            // Retry otomatis jika terkena Greylisting (4xx) dan opsi diaktifkan
            if (settings.RetryGreylisted && probeResult.SuggestedStatus == ValidationStatus.Greylisted)
            {
                var delayMs = Math.Clamp(settings.GreylistRetryDelayMs, 300, 15000);
                item.Transcript.Add($"[L3 SMTP] Greylisted ({probeResult.SmtpCode}), retrying after {delayMs} ms...");
                await Task.Delay(delayMs, ct);
                probeResult = await ProbeWithFailoverAsync(
                    mxResult.Records,
                    syntax.NormalizedEmail,
                    syntax.AsciiDomain,
                    settings,
                    proxies,
                    shouldProbeCatchAll,
                    ct);
            }

            if (!string.IsNullOrWhiteSpace(probeResult.MxHostUsed))
            {
                item.MxHost = probeResult.MxHostUsed;
            }
            item.SmtpConnected = probeResult.Connected;
            item.SmtpStatusCode = probeResult.SmtpCode;
            item.SmtpResponse = probeResult.SmtpResponse;
            item.SmtpBanner = probeResult.Banner;
            item.UsedStartTls = probeResult.UsedStartTls;
            item.ProxyUsed = probeResult.ProxyUsed;
            item.Transcript.AddRange(probeResult.Transcript);

            var effectiveCatchAll = probeResult.IsCatchAll ?? cachedCatchAll;
            item.IsCatchAll = effectiveCatchAll;
            if (probeResult.IsCatchAll.HasValue)
            {
                _dnsResolver.SetCachedCatchAll(syntax.AsciiDomain, probeResult.IsCatchAll.Value);
            }

            // Penentuan status akhir + skor keyakinan
            var finalStatus = probeResult.SuggestedStatus;
            var finalReason = probeResult.Reason;

            // Timeout, gagal terhubung, atau error sebelum RCPT TO sempat diperiksa masuk output Uncheck
            if (finalStatus is ValidationStatus.Timeout or ValidationStatus.Error || !probeResult.Connected)
            {
                finalStatus = ValidationStatus.Unchecked;
            }

            if (finalStatus == ValidationStatus.Valid && effectiveCatchAll == true)
            {
                finalStatus = ValidationStatus.CatchAll;
                finalReason = "Catch-All / Accept-All domain (cached)";
            }

            if (settings.FlagDisposableDomains && syntax.IsDisposable && finalStatus is ValidationStatus.Valid or ValidationStatus.CatchAll)
            {
                finalStatus = ValidationStatus.Disposable;
                finalReason = "Disposable domain (SMTP accepted)";
            }
            else if (settings.FlagRoleBasedAddresses && syntax.IsRoleBased && finalStatus == ValidationStatus.Valid)
            {
                finalStatus = ValidationStatus.RoleBased;
                finalReason = $"Role-based mailbox accepted (SMTP {probeResult.SmtpCode})";
            }

            item.Status = finalStatus;
            item.Reason = finalReason;
            item.ConfidenceScore = ComputeScore(finalStatus, item.MxFound, item.SmtpConnected, item.UsedStartTls);

            _logger.Smtp(
                "SMTP",
                $"{item.Email} -> {item.StatusBadgeText} (code={item.SmtpStatusCode?.ToString() ?? "-"}, mx={item.MxHost}, route={item.ProxyUsed})");
        }
        finally
        {
            gate.Release();
        }

        FinalizeTiming(item, sw);
    }

    private async Task<SmtpProbeResult> ProbeWithFailoverAsync(
        List<MxRecordEntry> mxRecords,
        string email,
        string domain,
        AppSettings settings,
        IReadOnlyList<Socks5ProxyEndpoint> proxies,
        bool checkCatchAll,
        CancellationToken ct)
    {
        SmtpProbeResult? lastResult = null;
        // Coba hingga 2 MX host teratas jika MX utama gagal terhubung atau ditolak sebelum tahap RCPT TO (mis. banner 421 / gagal STARTTLS)
        var hostsToTry = mxRecords.Take(2).ToList();

        foreach (var mx in hostsToTry)
        {
            var selectedProxy = SelectNextProxy(proxies);
            var options = new SmtpProbeOptions
            {
                Port = Math.Clamp(settings.SmtpPort, 1, 65535),
                Timeout = TimeSpan.FromSeconds(Math.Clamp(
                    selectedProxy is not null ? Math.Max(settings.SmtpTimeoutSeconds, settings.Socks5TimeoutSeconds) : settings.SmtpTimeoutSeconds,
                    3, 60)),
                HeloDomain = settings.HeloDomain,
                MailFromAddress = settings.MailFromAddress,
                UseStartTls = settings.UseStartTls,
                AllowInvalidTlsCertificate = settings.AllowInvalidTlsCertificate,
                CheckCatchAll = checkCatchAll,
                Socks5Proxy = selectedProxy
            };

            var result = await _smtpClient.ProbeAsync(mx.Exchange, email, domain, options, ct);
            lastResult = result;

            if (result.ReachedRcptStage)
            {
                return result;
            }

            // Jika SOCKS5 gagal terhubung / timeout / error pra-RCPT dan user mengizinkan fallback direct, coba 1x direct pada MX yang sama
            if (selectedProxy is not null &&
                settings.Socks5FallbackToDirectOnError &&
                (!result.Connected || result.SuggestedStatus is ValidationStatus.Error or ValidationStatus.Timeout))
            {
                _logger.Warn("Proxy", $"Proxy {selectedProxy.ToSafeDisplayString()} failed for {mx.Exchange} ({result.Reason}); falling back to Direct TCP.");
                var directOptions = new SmtpProbeOptions
                {
                    Port = options.Port,
                    Timeout = TimeSpan.FromSeconds(Math.Clamp(settings.SmtpTimeoutSeconds, 3, 60)),
                    HeloDomain = options.HeloDomain,
                    MailFromAddress = options.MailFromAddress,
                    UseStartTls = options.UseStartTls,
                    AllowInvalidTlsCertificate = options.AllowInvalidTlsCertificate,
                    CheckCatchAll = checkCatchAll,
                    Socks5Proxy = null
                };

                var directRes = await _smtpClient.ProbeAsync(mx.Exchange, email, domain, directOptions, ct);
                lastResult = directRes;
                if (directRes.ReachedRcptStage)
                {
                    return directRes;
                }
            }
        }

        return lastResult ?? new SmtpProbeResult
        {
            Connected = false,
            SuggestedStatus = ValidationStatus.Error,
            Reason = "No MX host reachable"
        };
    }

    private Socks5ProxyEndpoint? SelectNextProxy(IReadOnlyList<Socks5ProxyEndpoint> proxies)
    {
        if (proxies.Count == 0)
        {
            return null;
        }

        if (proxies.Count == 1)
        {
            return proxies[0];
        }

        var idx = unchecked((uint)(Interlocked.Increment(ref _proxyRotationIndex) - 1));
        var normalized = (int)(idx % (uint)proxies.Count);
        return proxies[normalized];
    }

    private static async Task ApplyPerDomainDelayAsync(
        string domain,
        int delayMs,
        ConcurrentDictionary<string, long> domainNextAllowedTick,
        CancellationToken ct)
    {
        if (delayMs <= 0)
        {
            return;
        }

        long waitMs;
        while (true)
        {
            var now = Environment.TickCount64;
            if (domainNextAllowedTick.TryGetValue(domain, out var currentNext))
            {
                var scheduled = Math.Max(now, currentNext);
                var updatedNext = scheduled + delayMs;
                if (domainNextAllowedTick.TryUpdate(domain, updatedNext, currentNext))
                {
                    waitMs = scheduled - now;
                    break;
                }
            }
            else if (domainNextAllowedTick.TryAdd(domain, now + delayMs))
            {
                waitMs = 0;
                break;
            }
        }

        if (waitMs > 0)
        {
            await Task.Delay((int)Math.Min(waitMs, 30_000), ct);
        }
    }

    private static ValidationStatus DeterminePreSmtpStatus(SyntaxAnalysisResult syntax, AppSettings settings)
    {
        if (settings.FlagDisposableDomains && syntax.IsDisposable)
        {
            return ValidationStatus.Disposable;
        }

        if (settings.FlagRoleBasedAddresses && syntax.IsRoleBased)
        {
            return ValidationStatus.RoleBased;
        }

        return ValidationStatus.Valid;
    }

    private static int ComputeScore(ValidationStatus status, bool mxFound, bool smtpConnected, bool usedStartTls) => status switch
    {
        ValidationStatus.Valid => usedStartTls ? 100 : 95,
        ValidationStatus.RoleBased => 78,
        ValidationStatus.CatchAll => 65,
        ValidationStatus.Greylisted => 55,
        ValidationStatus.Risky => 45,
        ValidationStatus.Unknown => mxFound ? 40 : 20,
        ValidationStatus.Unchecked => 0,
        ValidationStatus.Timeout => 0,
        ValidationStatus.Disposable => 15,
        ValidationStatus.Invalid => 0,
        ValidationStatus.Error => 0,
        _ => 0
    };

    private static void FinalizeTiming(EmailValidationResult item, Stopwatch sw)
    {
        sw.Stop();
        item.DurationMs = sw.ElapsedMilliseconds;
        item.CheckedAtUtc = DateTimeOffset.UtcNow;
    }
}
