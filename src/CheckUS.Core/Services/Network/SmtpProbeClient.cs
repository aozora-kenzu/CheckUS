using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using CheckUS.Core.Models;

namespace CheckUS.Core.Services.Network;

/// <summary>
/// Parameter konfigurasi untuk satu kali probe SMTP tanpa pengiriman pesan.
/// </summary>
public sealed class SmtpProbeOptions
{
    public int Port { get; init; } = 25;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(12);
    public string HeloDomain { get; init; } = "mail.checkus.local";
    public string MailFromAddress { get; init; } = "verify@checkus.local";
    public bool UseStartTls { get; init; } = true;
    public bool AllowInvalidTlsCertificate { get; init; } = true;
    public bool CheckCatchAll { get; init; } = false;
    public Socks5ProxyEndpoint? Socks5Proxy { get; init; }
}

/// <summary>
/// Hasil probe SMTP non-sending (EHLO -> STARTTLS -> MAIL FROM -> RCPT TO -> RSET -> QUIT).
/// </summary>
public sealed class SmtpProbeResult
{
    public bool Connected { get; init; }
    public bool ReachedRcptStage { get; init; }
    public string MxHostUsed { get; init; } = string.Empty;
    public ValidationStatus SuggestedStatus { get; init; } = ValidationStatus.Unknown;
    public int? SmtpCode { get; init; }
    public string SmtpResponse { get; init; } = string.Empty;
    public string Banner { get; init; } = string.Empty;
    public bool UsedStartTls { get; init; }
    public bool? IsCatchAll { get; init; }
    public string Reason { get; init; } = string.Empty;
    public string ProxyUsed { get; init; } = "Direct";
    public List<string> Transcript { get; init; } = [];
}

/// <summary>
/// Hasil diagnostik konektivitas outbound Port 25 (langsung atau melalui SOCKS5 proxy).
/// </summary>
public sealed class Port25DiagnosticResult
{
    public bool Reachable { get; init; }
    public string TargetHost { get; init; } = string.Empty;
    public int Port { get; init; } = 25;
    public string Route { get; init; } = "Direct";
    public string Banner { get; init; } = string.Empty;
    public long LatencyMs { get; init; }
    public string Message { get; init; } = string.Empty;
}

/// <summary>
/// Klien SMTP probe khusus verifikasi keberadaan mailbox tanpa pernah mengirim pesan.
/// Dijamin TIDAK PERNAH mengeluarkan perintah DATA maupun body email (hanya EHLO/HELO, STARTTLS, MAIL FROM, RCPT TO, RSET, QUIT).
/// </summary>
public sealed partial class SmtpProbeClient
{
    [GeneratedRegex(@"<[^>\s]*@[^>\s]*>", RegexOptions.Compiled)]
    private static partial Regex AngleBracketEmailRegex();

    [GeneratedRegex(@"\b(spamhaus|blocklist|blacklist|rbl|dnsbl|fcrdns|ptr|reputation|policy)\b|reverse\s+dns|client\s+host|blocked\s+using|helo\s+command\s+rejected", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex PolicyBlockKeywordRegex();
    public async Task<SmtpProbeResult> ProbeAsync(
        string mxHost,
        string targetEmail,
        string domain,
        SmtpProbeOptions options,
        CancellationToken ct)
    {
        var transcript = new List<string>();
        var proxyLabel = options.Socks5Proxy is not null
            ? options.Socks5Proxy.ToSafeDisplayString()
            : "Direct";

        TcpClient? tcp = null;
        Stream? activeStream = null;

        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            opCts.CancelAfter(options.Timeout);
            var token = opCts.Token;

            if (options.Socks5Proxy is not null)
            {
                transcript.Add($"* Connecting via {proxyLabel} -> {mxHost}:{options.Port}");
                tcp = await Socks5TcpConnector.ConnectWithDiagnosticsAsync(
                    options.Socks5Proxy,
                    mxHost,
                    options.Port,
                    options.Timeout,
                    token);
            }
            else
            {
                transcript.Add($"* Connecting directly to {mxHost}:{options.Port}");
                tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(mxHost, options.Port, token);
            }

            activeStream = tcp.GetStream();
            var reader = CreateReader(activeStream);
            var writer = CreateWriter(activeStream);

            // 1. Baca Banner Greeting (220)
            var (greetCode, greetLines) = await ReadSmtpResponseAsync(reader, token);
            var banner = string.Join(" | ", greetLines);
            transcript.Add($"S: {banner}");

            if (greetCode != 220)
            {
                return BuildResult(true, false, mxHost, ClassifyNonDeliverable(greetCode, banner), greetCode, banner, banner, false, null,
                    $"Unexpected SMTP greeting ({greetCode})", proxyLabel, transcript);
            }

            // 2. Kirim EHLO (fallback HELO jika server menolak EHLO)
            var heloHost = string.IsNullOrWhiteSpace(options.HeloDomain) ? "mail.checkus.local" : options.HeloDomain.Trim();
            await SendCommandAsync(writer, $"EHLO {heloHost}", transcript, token);
            var (ehloCode, ehloLines) = await ReadSmtpResponseAsync(reader, token);
            transcript.Add($"S: {string.Join(" | ", ehloLines)}");

            var supportsStartTls = ehloLines.Any(l => l.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase));

            if (ehloCode is 500 or 502 or 504)
            {
                await SendCommandAsync(writer, $"HELO {heloHost}", transcript, token);
                (ehloCode, ehloLines) = await ReadSmtpResponseAsync(reader, token);
                transcript.Add($"S: {string.Join(" | ", ehloLines)}");
                supportsStartTls = false;
            }

            if (ehloCode is < 200 or >= 300)
            {
                await TryQuitAsync(writer, transcript);
                return BuildResult(true, false, mxHost, ClassifyNonDeliverable(ehloCode, string.Join(" ", ehloLines)), ehloCode,
                    string.Join(" ", ehloLines), banner, false, null, $"HELO/EHLO rejected ({ehloCode})", proxyLabel, transcript);
            }

            // 3. Opsional upgrade STARTTLS bila server mendukung
            var usedStartTls = false;
            if (options.UseStartTls && supportsStartTls)
            {
                await SendCommandAsync(writer, "STARTTLS", transcript, token);
                var (tlsCode, tlsLines) = await ReadSmtpResponseAsync(reader, token);
                transcript.Add($"S: {string.Join(" | ", tlsLines)}");

                if (tlsCode == 220)
                {
                    var ssl = new SslStream(
                        activeStream,
                        leaveInnerStreamOpen: false,
                        userCertificateValidationCallback: options.AllowInvalidTlsCertificate
                            ? (_, _, _, _) => true
                            : null);

                    try
                    {
                        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                        {
                            TargetHost = mxHost
                        }, token);

                        activeStream = ssl;
                        reader = CreateReader(activeStream);
                        writer = CreateWriter(activeStream);
                        usedStartTls = true;
                        transcript.Add($"* TLS established ({ssl.SslProtocol})");

                        // RFC 3207 mewajibkan EHLO ulang setelah STARTTLS
                        await SendCommandAsync(writer, $"EHLO {heloHost}", transcript, token);
                        var (ehlo2Code, ehlo2Lines) = await ReadSmtpResponseAsync(reader, token);
                        transcript.Add($"S: {string.Join(" | ", ehlo2Lines)}");
                        if (ehlo2Code is < 200 or >= 300)
                        {
                            await TryQuitAsync(writer, transcript);
                            return BuildResult(true, false, mxHost, ValidationStatus.Unknown, ehlo2Code, string.Join(" ", ehlo2Lines),
                                banner, true, null, $"Post-TLS EHLO failed ({ehlo2Code})", proxyLabel, transcript);
                        }
                    }
                    catch (Exception tlsEx)
                    {
                        ssl.Dispose();
                        transcript.Add($"* STARTTLS handshake failed: {tlsEx.Message}");
                        return BuildResult(true, false, mxHost, ValidationStatus.Error, null, tlsEx.Message, banner, false, null,
                            $"STARTTLS failed: {tlsEx.Message}", proxyLabel, transcript);
                    }
                }
            }

            // 4. MAIL FROM (hanya untuk tahap envelope — TIDAK PERNAH dilanjutkan ke DATA)
            var mailFrom = string.IsNullOrWhiteSpace(options.MailFromAddress) ? "verify@checkus.local" : options.MailFromAddress.Trim();
            await SendCommandAsync(writer, $"MAIL FROM:<{mailFrom}>", transcript, token);
            var (mailCode, mailLines) = await ReadSmtpResponseAsync(reader, token);
            var mailResp = string.Join(" ", mailLines);
            transcript.Add($"S: {mailResp}");

            if (mailCode is < 200 or >= 300)
            {
                await TryQuitAsync(writer, transcript);
                return BuildResult(true, false, mxHost, ClassifyNonDeliverable(mailCode, mailResp), mailCode, mailResp, banner,
                    usedStartTls, null, $"MAIL FROM rejected ({mailCode})", proxyLabel, transcript);
            }

            // 5. RCPT TO target utama
            await SendCommandAsync(writer, $"RCPT TO:<{targetEmail}>", transcript, token);
            var (rcptCode, rcptLines) = await ReadSmtpResponseAsync(reader, token);
            var rcptResp = string.Join(" ", rcptLines);
            transcript.Add($"S: {rcptResp}");

            // 6. Opsional Catch-All probe di koneksi yang sama sebelum RSET & QUIT (jika target diterima 250/251)
            bool? isCatchAll = null;
            if (options.CheckCatchAll && rcptCode is 250 or 251)
            {
                var randomLocal = $"checkus-probe-{Guid.NewGuid():N}"[..26];
                var probeEmail = $"{randomLocal}@{domain}";
                await SendCommandAsync(writer, $"RCPT TO:<{probeEmail}>", transcript, token);
                var (catchCode, catchLines) = await ReadSmtpResponseAsync(reader, token);
                transcript.Add($"S: {string.Join(" ", catchLines)}");
                isCatchAll = catchCode is 250 or 251;
            }

            // 7. WAJIB RSET lalu QUIT — dilarang keras mengirim DATA!
            await TryResetAndQuitAsync(writer, reader, transcript, token);

            var (status, reason) = ClassifyRcptResult(rcptCode, rcptResp, isCatchAll);
            return BuildResult(true, true, mxHost, status, rcptCode, rcptResp, banner, usedStartTls, isCatchAll, reason, proxyLabel, transcript);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            transcript.Add($"* Timed out after {options.Timeout.TotalSeconds:0.#}s");
            return BuildResult(false, false, mxHost, ValidationStatus.Timeout, null, "Connection or SMTP command timed out",
                string.Empty, false, null, "SMTP timeout (Port 25 may be blocked or unresponsive)", proxyLabel, transcript);
        }
        catch (Exception ex)
        {
            transcript.Add($"* Error: {ex.Message}");
            var isBlockedHint = ex is SocketException se &&
                                (se.SocketErrorCode == SocketError.TimedOut ||
                                 se.SocketErrorCode == SocketError.ConnectionRefused ||
                                 se.SocketErrorCode == SocketError.NetworkUnreachable);
            return BuildResult(false, false, mxHost, ValidationStatus.Error, null, ex.Message, string.Empty, false, null,
                isBlockedHint ? $"Connection failed: {ex.Message}" : ex.Message, proxyLabel, transcript);
        }
        finally
        {
            if (activeStream is not null && activeStream is not NetworkStream)
            {
                try { activeStream.Dispose(); } catch { }
            }
            try { tcp?.Dispose(); } catch { }
        }
    }

    /// <summary>
    /// Menguji apakah jaringan lokal atau SOCKS5 proxy dapat menjangkau SMTP Port 25 ke mail server publik.
    /// </summary>
    public async Task<Port25DiagnosticResult> TestPort25ConnectivityAsync(
        string targetHost,
        int port,
        Socks5ProxyEndpoint? socks5Proxy,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var route = socks5Proxy is not null ? socks5Proxy.ToSafeDisplayString() : "Direct";
        var sw = Stopwatch.StartNew();
        TcpClient? tcp = null;

        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            opCts.CancelAfter(timeout);

            if (socks5Proxy is not null)
            {
                tcp = await Socks5TcpConnector.ConnectWithDiagnosticsAsync(socks5Proxy, targetHost, port, timeout, opCts.Token);
            }
            else
            {
                tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(targetHost, port, opCts.Token);
            }

            var stream = tcp.GetStream();
            var reader = CreateReader(stream);
            var writer = CreateWriter(stream);
            var (code, lines) = await ReadSmtpResponseAsync(reader, opCts.Token);
            var banner = string.Join(" | ", lines);

            try
            {
                await writer.WriteLineAsync("QUIT".AsMemory(), opCts.Token);
            }
            catch
            {
                // Abaikan error saat QUIT
            }

            sw.Stop();
            var ok = code == 220;
            return new Port25DiagnosticResult
            {
                Reachable = ok,
                TargetHost = targetHost,
                Port = port,
                Route = route,
                Banner = banner,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = ok
                    ? $"Port {port} is OPEN via {route} ({sw.ElapsedMilliseconds} ms)"
                    : $"Connected to {targetHost}:{port} via {route}, but received code {code}"
            };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sw.Stop();
            return new Port25DiagnosticResult
            {
                Reachable = false,
                TargetHost = targetHost,
                Port = port,
                Route = route,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"Timed out reaching {targetHost}:{port} via {route}. Your ISP/firewall likely blocks outbound Port {port}; try enabling a SOCKS5 proxy."
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new Port25DiagnosticResult
            {
                Reachable = false,
                TargetHost = targetHost,
                Port = port,
                Route = route,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"Failed via {route}: {ex.Message}"
            };
        }
        finally
        {
            try { tcp?.Dispose(); } catch { }
        }
    }

    internal static (ValidationStatus Status, string Reason) ClassifyRcptResult(int code, string response, bool? isCatchAll)
    {
        if (code is 250 or 251)
        {
            if (isCatchAll == true)
            {
                return (ValidationStatus.CatchAll, "Server accepts arbitrary addresses (Catch-All / Accept-All)");
            }

            return (ValidationStatus.Valid, $"SMTP {code} mailbox accepted (no message sent)");
        }

        if (code == 252)
        {
            return (ValidationStatus.Unknown, "SMTP 252 cannot VRFY/verify user unambiguously");
        }

        if (code is 421 or 450 or 451 or 452)
        {
            return (ValidationStatus.Greylisted, $"SMTP {code} temporary deferral / greylisted");
        }

        if (code == 552)
        {
            return (ValidationStatus.Risky, "SMTP 552 mailbox full / storage allocation exceeded");
        }

        if (code is 550 or 551 or 553)
        {
            if (IsPolicyBlockMessage(response))
            {
                return (ValidationStatus.Unknown, $"SMTP {code} sender/IP policy block (not necessarily invalid mailbox)");
            }

            return (ValidationStatus.Invalid, $"SMTP {code} mailbox does not exist or rejected");
        }

        if (code == 554)
        {
            if (IsPolicyBlockMessage(response))
            {
                return (ValidationStatus.Unknown, "SMTP 554 transaction/IP policy block");
            }

            return (ValidationStatus.Invalid, "SMTP 554 recipient rejected");
        }

        if (code is >= 500 and <= 599)
        {
            return (ValidationStatus.Invalid, $"SMTP {code} permanent negative completion");
        }

        if (code is >= 400 and <= 499)
        {
            return (ValidationStatus.Greylisted, $"SMTP {code} temporary failure");
        }

        return (ValidationStatus.Unknown, $"SMTP {code} inconclusive response");
    }

    private static ValidationStatus ClassifyNonDeliverable(int code, string response)
    {
        if (code is >= 400 and <= 499)
        {
            return ValidationStatus.Greylisted;
        }

        if (IsPolicyBlockMessage(response))
        {
            return ValidationStatus.Unknown;
        }

        return ValidationStatus.Unknown;
    }

    internal static bool IsPolicyBlockMessage(string response)
    {
        if (string.IsNullOrWhiteSpace(response))
        {
            return false;
        }

        // Hapus alamat email dalam kurung sudut (<petra@...>, <policy@...>) agar local-part tidak memicu false-positive
        var cleaned = AngleBracketEmailRegex().Replace(response, " ");
        return PolicyBlockKeywordRegex().IsMatch(cleaned);
    }

    private static StreamReader CreateReader(Stream stream)
        => new(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 2048, leaveOpen: true);

    private static StreamWriter CreateWriter(Stream stream)
        => new(stream, Encoding.ASCII, bufferSize: 1024, leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };

    private static async Task SendCommandAsync(StreamWriter writer, string command, List<string> transcript, CancellationToken ct)
    {
        // Guard keras: dilarang keras mengirim perintah DATA dalam situasi apa pun
        if (command.TrimStart().StartsWith("DATA", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("CheckUS strictly prohibits sending SMTP DATA commands.");
        }

        transcript.Add($"C: {command}");
        await writer.WriteLineAsync(command.AsMemory(), ct);
    }

    private static async Task TryResetAndQuitAsync(StreamWriter writer, StreamReader reader, List<string> transcript, CancellationToken ct)
    {
        try
        {
            using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            closeCts.CancelAfter(TimeSpan.FromSeconds(3));
            await SendCommandAsync(writer, "RSET", transcript, closeCts.Token);
            var (_, rsetLines) = await ReadSmtpResponseAsync(reader, closeCts.Token);
            if (rsetLines.Count > 0)
            {
                transcript.Add($"S: {string.Join(" ", rsetLines)}");
            }

            await SendCommandAsync(writer, "QUIT", transcript, closeCts.Token);
            var (_, quitLines) = await ReadSmtpResponseAsync(reader, closeCts.Token);
            if (quitLines.Count > 0)
            {
                transcript.Add($"S: {string.Join(" ", quitLines)}");
            }
        }
        catch
        {
            // Abaikan error ketika menutup koneksi secara bersih
        }
    }

    private static async Task TryQuitAsync(StreamWriter writer, List<string> transcript)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await SendCommandAsync(writer, "QUIT", transcript, cts.Token);
        }
        catch
        {
            // Abaikan error saat QUIT
        }
    }

    /// <summary>
    /// Membaca respons SMTP satu baris maupun multi-baris (contoh: "250-SIZE..." sampai "250 OK").
    /// </summary>
    internal static async Task<(int Code, List<string> Lines)> ReadSmtpResponseAsync(StreamReader reader, CancellationToken ct)
    {
        var lines = new List<string>();
        var code = 0;

        for (var i = 0; i < 64; i++)
        {
            var line = await reader.ReadLineAsync(ct);
            if (line is null)
            {
                if (lines.Count == 0)
                {
                    throw new IOException("SMTP server closed connection without response.");
                }
                break;
            }

            lines.Add(line);

            if (line.Length >= 3 && int.TryParse(line.AsSpan(0, 3), out var parsedCode))
            {
                code = parsedCode;
                // Jika panjang 3 atau karakter ke-4 bukan '-', maka ini baris terakhir respons
                if (line.Length == 3 || line[3] != '-')
                {
                    break;
                }
            }
            else
            {
                break;
            }
        }

        return (code, lines);
    }

    private static SmtpProbeResult BuildResult(
        bool connected,
        bool reachedRcptStage,
        string mxHostUsed,
        ValidationStatus status,
        int? code,
        string resp,
        string banner,
        bool usedTls,
        bool? isCatchAll,
        string reason,
        string proxyUsed,
        List<string> transcript)
    {
        return new SmtpProbeResult
        {
            Connected = connected,
            ReachedRcptStage = reachedRcptStage,
            MxHostUsed = mxHostUsed,
            SuggestedStatus = status,
            SmtpCode = code,
            SmtpResponse = resp,
            Banner = banner,
            UsedStartTls = usedTls,
            IsCatchAll = isCatchAll,
            Reason = reason,
            ProxyUsed = proxyUsed,
            Transcript = transcript
        };
    }
}
