using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CheckUS.Core.Models;

namespace CheckUS.Core.Services.Network;

/// <summary>
/// Hasil uji koneksi diagnostik SOCKS5 proxy (termasuk pengujian tunnel ke target Port 25 opsional).
/// </summary>
public sealed class Socks5TestResult
{
    public bool Success { get; init; }
    public string ProxyDisplay { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
    public long LatencyMs { get; init; }
    public string? SmtpBanner { get; init; }
}

/// <summary>
/// Klien konektor TCP melalui SOCKS5 Proxy sesuai RFC 1928 &amp; RFC 1929.
/// Mendukung metode No-Auth (0x00), Username/Password (0x02), IPv4, IPv6, dan remote DNS hostname (ATYP 0x03).
/// </summary>
public static class Socks5TcpConnector
{
    private const byte SocksVersion5 = 0x05;
    private const byte AuthSubnegotiationVersion = 0x01;
    private const byte AuthNone = 0x00;
    private const byte AuthUsernamePassword = 0x02;
    private const byte AuthNoAcceptable = 0xFF;
    private const byte CmdConnect = 0x01;
    private const byte AtypIpv4 = 0x01;
    private const byte AtypDomainName = 0x03;
    private const byte AtypIpv6 = 0x04;

    /// <summary>
    /// Membuka koneksi TCP ke targetHost:targetPort melalui SOCKS5 proxy.
    /// Pemanggil bertanggung jawab men-dispose TcpClient yang dikembalikan.
    /// </summary>
    public static Task<TcpClient> ConnectAsync(
        Socks5ProxyEndpoint proxy,
        string targetHost,
        int targetPort,
        TimeSpan timeout,
        CancellationToken ct)
        => ConnectWithDiagnosticsAsync(proxy, targetHost, targetPort, timeout, ct);

    /// <summary>
    /// Versi ConnectAsync yang memberikan pesan error RFC 1928 yang sangat jelas untuk diagnostik &amp; log.
    /// </summary>
    public static async Task<TcpClient> ConnectWithDiagnosticsAsync(
        Socks5ProxyEndpoint proxy,
        string targetHost,
        int targetPort,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(proxy.Host))
        {
            throw new ArgumentException("SOCKS5 proxy host is required.", nameof(proxy));
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        var token = timeoutCts.Token;

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(proxy.Host, proxy.Port, token);
            var stream = tcp.GetStream();

            byte[] greeting = proxy.HasCredentials
                ? [SocksVersion5, 0x02, AuthNone, AuthUsernamePassword]
                : [SocksVersion5, 0x01, AuthNone];

            await stream.WriteAsync(greeting, token);
            await stream.FlushAsync(token);

            var methodReply = new byte[2];
            await ReadExactAsync(stream, methodReply, token);
            if (methodReply[0] != SocksVersion5)
            {
                throw new IOException($"Invalid SOCKS version from proxy: 0x{methodReply[0]:X2}.");
            }

            var selectedMethod = methodReply[1];
            if (selectedMethod == AuthNoAcceptable)
            {
                throw new UnauthorizedAccessException("SOCKS5 proxy rejected authentication methods (0xFF).");
            }

            if (selectedMethod == AuthUsernamePassword)
            {
                if (!proxy.HasCredentials)
                {
                    throw new UnauthorizedAccessException("SOCKS5 proxy requires Username/Password authentication.");
                }

                var userBytes = Encoding.UTF8.GetBytes(proxy.Username ?? string.Empty);
                var passBytes = Encoding.UTF8.GetBytes(proxy.Password ?? string.Empty);
                if (userBytes.Length > 255 || passBytes.Length > 255)
                {
                    throw new ArgumentException("SOCKS5 username or password exceeds 255 bytes.");
                }

                var authPacket = new byte[3 + userBytes.Length + passBytes.Length];
                authPacket[0] = AuthSubnegotiationVersion;
                authPacket[1] = (byte)userBytes.Length;
                Buffer.BlockCopy(userBytes, 0, authPacket, 2, userBytes.Length);
                authPacket[2 + userBytes.Length] = (byte)passBytes.Length;
                Buffer.BlockCopy(passBytes, 0, authPacket, 3 + userBytes.Length, passBytes.Length);

                await stream.WriteAsync(authPacket, token);
                await stream.FlushAsync(token);

                var authReply = new byte[2];
                await ReadExactAsync(stream, authReply, token);
                if (authReply[0] != AuthSubnegotiationVersion)
                {
                    throw new IOException($"Invalid SOCKS5 auth reply version: 0x{authReply[0]:X2}.");
                }
                if (authReply[1] != 0x00)
                {
                    throw new UnauthorizedAccessException($"SOCKS5 username/password authentication rejected (0x{authReply[1]:X2}).");
                }
            }
            else if (selectedMethod != AuthNone)
            {
                throw new NotSupportedException($"Unsupported SOCKS5 auth method: 0x{selectedMethod:X2}.");
            }

            var connectPacket = await BuildConnectRequestAsync(targetHost, targetPort, proxy.ResolveHostnameRemotely, token);
            await stream.WriteAsync(connectPacket, token);
            await stream.FlushAsync(token);

            var respHeader = new byte[4];
            await ReadExactAsync(stream, respHeader, token);
            if (respHeader[0] != SocksVersion5)
            {
                throw new IOException($"Unexpected SOCKS5 reply version: 0x{respHeader[0]:X2}.");
            }

            if (respHeader[1] != 0x00)
            {
                throw new IOException($"SOCKS5 CONNECT to {targetHost}:{targetPort} failed: {DescribeReplyCode(respHeader[1])} (0x{respHeader[1]:X2}).");
            }

            await ConsumeBoundAddressAsync(stream, respHeader[3], token);
            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Menguji SOCKS5 proxy sekaligus memverifikasi apakah proxy bisa meneruskan koneksi SMTP Port 25.
    /// </summary>
    public static async Task<Socks5TestResult> TestProxyPort25Async(
        Socks5ProxyEndpoint proxy,
        string probeTargetHost,
        int probeTargetPort,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = await ConnectWithDiagnosticsAsync(proxy, probeTargetHost, probeTargetPort, timeout, ct);
            var stream = tcp.GetStream();
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(timeout);

            using var reader = new StreamReader(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
            using var writer = new StreamWriter(stream, Encoding.ASCII, bufferSize: 512, leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };

            var banner = await reader.ReadLineAsync(readCts.Token) ?? string.Empty;
            try
            {
                await writer.WriteLineAsync("QUIT".AsMemory(), readCts.Token);
            }
            catch
            {
                // Abaikan error saat menutup QUIT
            }

            sw.Stop();
            return new Socks5TestResult
            {
                Success = banner.StartsWith("220", StringComparison.Ordinal),
                ProxyDisplay = proxy.ToSafeDisplayString(),
                LatencyMs = sw.ElapsedMilliseconds,
                SmtpBanner = banner,
                Message = banner.StartsWith("220", StringComparison.Ordinal)
                    ? $"SOCKS5 tunnel to {probeTargetHost}:{probeTargetPort} succeeded ({sw.ElapsedMilliseconds} ms)"
                    : $"Connected via SOCKS5 but unexpected banner: {banner}"
            };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sw.Stop();
            return new Socks5TestResult
            {
                Success = false,
                ProxyDisplay = proxy.ToSafeDisplayString(),
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"Timed out connecting via {proxy.ToSafeDisplayString()} to {probeTargetHost}:{probeTargetPort}"
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new Socks5TestResult
            {
                Success = false,
                ProxyDisplay = proxy.ToSafeDisplayString(),
                LatencyMs = sw.ElapsedMilliseconds,
                Message = ex.Message
            };
        }
    }

    internal static async Task<byte[]> BuildConnectRequestAsync(
        string targetHost,
        int targetPort,
        bool resolveRemotely,
        CancellationToken ct)
    {
        using var ms = new MemoryStream(64);
        ms.WriteByte(SocksVersion5);
        ms.WriteByte(CmdConnect);
        ms.WriteByte(0x00); // RSV

        if (IPAddress.TryParse(targetHost, out var ip))
        {
            WriteIpAddress(ms, ip);
        }
        else if (!resolveRemotely)
        {
            var resolved = await Dns.GetHostAddressesAsync(targetHost, ct);
            var preferred = resolved.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                            ?? resolved.FirstOrDefault();
            if (preferred is not null)
            {
                WriteIpAddress(ms, preferred);
            }
            else
            {
                WriteDomainAddress(ms, targetHost);
            }
        }
        else
        {
            WriteDomainAddress(ms, targetHost);
        }

        Span<byte> portBytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(portBytes, (ushort)targetPort);
        ms.Write(portBytes);
        return ms.ToArray();
    }

    private static void WriteIpAddress(MemoryStream ms, IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            ms.WriteByte(AtypIpv4);
            ms.Write(bytes, 0, 4);
        }
        else
        {
            ms.WriteByte(AtypIpv6);
            ms.Write(bytes, 0, 16);
        }
    }

    private static void WriteDomainAddress(MemoryStream ms, string host)
    {
        var hostBytes = Encoding.ASCII.GetBytes(host);
        if (hostBytes.Length > 255)
        {
            throw new ArgumentException($"Target hostname exceeds 255 bytes: {host}");
        }

        ms.WriteByte(AtypDomainName);
        ms.WriteByte((byte)hostBytes.Length);
        ms.Write(hostBytes, 0, hostBytes.Length);
    }

    private static async Task ConsumeBoundAddressAsync(Stream stream, byte atyp, CancellationToken ct)
    {
        switch (atyp)
        {
            case AtypIpv4:
                await ReadExactAsync(stream, new byte[4 + 2], ct);
                break;
            case AtypIpv6:
                await ReadExactAsync(stream, new byte[16 + 2], ct);
                break;
            case AtypDomainName:
                var lenBuf = new byte[1];
                await ReadExactAsync(stream, lenBuf, ct);
                await ReadExactAsync(stream, new byte[lenBuf[0] + 2], ct);
                break;
            default:
                throw new IOException($"Unknown SOCKS5 ATYP in reply: 0x{atyp:X2}.");
        }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (n == 0)
            {
                throw new IOException("SOCKS5 proxy closed connection unexpectedly.");
            }
            offset += n;
        }
    }

    public static string DescribeReplyCode(byte rep) => rep switch
    {
        0x00 => "Succeeded",
        0x01 => "General SOCKS server failure",
        0x02 => "Connection not allowed by ruleset (Port 25 may be blocked by proxy policy)",
        0x03 => "Network unreachable",
        0x04 => "Host unreachable",
        0x05 => "Connection refused by destination",
        0x06 => "TTL expired",
        0x07 => "Command not supported",
        0x08 => "Address type not supported",
        _ => $"Unknown error code 0x{rep:X2}"
    };
}
