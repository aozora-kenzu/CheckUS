using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CheckUS.Core.Models;

namespace CheckUS.Core.Services.Network;

/// <summary>
/// Hasil lookup DNS MX (atau fallback A/AAAA) untuk satu domain.
/// </summary>
public sealed class DnsMxLookupResult
{
    public bool Found { get; init; }
    public List<MxRecordEntry> Records { get; init; } = [];
    public bool UsedFallbackARecord { get; init; }
    public string ServerUsed { get; init; } = string.Empty;
    public bool FromCache { get; init; }
    public bool TimedOut { get; init; }
    public bool LookupFailed { get; init; }
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Resolver DNS MX murni berbasis protokol RFC 1035 (UDP + fallback TCP untuk respons terpotong)
/// tanpa bergantung pada library pihak ketiga. Mendukung custom DNS server dan cache per domain.
/// </summary>
public sealed class DnsMxResolver
{
    private const ushort TypeA = 1;
    private const ushort TypeMx = 15;
    private const ushort TypeAaaa = 28;
    private const ushort ClassIn = 1;

    private readonly ConcurrentDictionary<string, DomainLookupCacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public void LoadCache(IEnumerable<DomainLookupCacheEntry> entries)
    {
        foreach (var entry in entries)
        {
            if (!string.IsNullOrWhiteSpace(entry.Domain))
            {
                _cache[entry.Domain] = entry;
            }
        }
    }

    public List<DomainLookupCacheEntry> ExportCache()
        => _cache.Values.ToList();

    public void ClearCache() => _cache.Clear();

    public bool? GetCachedCatchAll(string domain, int cacheTtlMinutes = 120)
    {
        if (!_cache.TryGetValue(domain, out var entry) || !entry.IsCatchAll.HasValue)
        {
            return null;
        }

        var stampedAt = entry.CatchAllCachedAtUtc ?? entry.CachedAtUtc;
        var ttl = TimeSpan.FromMinutes(Math.Max(1, cacheTtlMinutes));
        return (DateTimeOffset.UtcNow - stampedAt) < ttl ? entry.IsCatchAll : null;
    }

    public void SetCachedCatchAll(string domain, bool isCatchAll)
    {
        var now = DateTimeOffset.UtcNow;
        _cache.AddOrUpdate(
            domain,
            _ => new DomainLookupCacheEntry
            {
                Domain = domain,
                MxResolved = false,
                IsCatchAll = isCatchAll,
                CachedAtUtc = now,
                CatchAllCachedAtUtc = now
            },
            (_, existing) => new DomainLookupCacheEntry
            {
                Domain = existing.Domain,
                MxRecords = existing.MxRecords.ToList(),
                UsedFallbackARecord = existing.UsedFallbackARecord,
                HasNullMx = existing.HasNullMx,
                MxResolved = existing.MxResolved,
                IsCatchAll = isCatchAll,
                CachedAtUtc = existing.CachedAtUtc,
                CatchAllCachedAtUtc = now
            });
    }

    public async Task<DnsMxLookupResult> ResolveMxAsync(
        string asciiDomain,
        string? customDnsServers,
        TimeSpan timeout,
        bool fallbackToARecord,
        int cacheTtlMinutes,
        CancellationToken ct)
    {
        var domain = asciiDomain.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(domain))
        {
            return new DnsMxLookupResult { Found = false, ErrorMessage = "Empty domain" };
        }

        if (_cache.TryGetValue(domain, out var cached) &&
            cached.MxResolved &&
            (DateTimeOffset.UtcNow - cached.CachedAtUtc) < TimeSpan.FromMinutes(Math.Max(1, cacheTtlMinutes)))
        {
            return new DnsMxLookupResult
            {
                Found = cached.MxRecords.Count > 0,
                Records = cached.MxRecords.ToList(),
                UsedFallbackARecord = cached.UsedFallbackARecord,
                ServerUsed = "cache",
                FromCache = true,
                ErrorMessage = cached.MxRecords.Count > 0
                    ? null
                    : (cached.HasNullMx
                        ? "Domain explicitly rejects email (RFC 7505 Null MX)"
                        : "No MX or A/AAAA records found for domain")
            };
        }

        var servers = ParseDnsServers(customDnsServers);
        string? lastError = null;
        var anyTimedOut = false;

        foreach (var server in servers)
        {
            try
            {
                var mxPacket = await QueryMxPacketFromServerAsync(domain, server, timeout, ct);

                // NXDOMAIN (RCODE 3): domain secara otoritatif tidak ada, tidak perlu fallback A/AAAA maupun failover DNS lain
                if (mxPacket.Rcode == 3)
                {
                    SaveCache(domain, [], usedFallbackA: false, hasNullMx: false);
                    return new DnsMxLookupResult
                    {
                        Found = false,
                        Records = [],
                        ServerUsed = server.ToString(),
                        ErrorMessage = "Domain does not exist (NXDOMAIN)"
                    };
                }

                // RFC 7505 Null MX ("0 ."): domain eksplisit menolak email, dilarang fallback ke A/AAAA
                if (mxPacket.HasNullMx && mxPacket.Records.Count == 0)
                {
                    SaveCache(domain, [], usedFallbackA: false, hasNullMx: true);
                    return new DnsMxLookupResult
                    {
                        Found = false,
                        Records = [],
                        ServerUsed = server.ToString(),
                        ErrorMessage = "Domain explicitly rejects email (RFC 7505 Null MX)"
                    };
                }

                if (mxPacket.Records.Count > 0)
                {
                    mxPacket.Records.Sort((a, b) => a.Preference.CompareTo(b.Preference));
                    SaveCache(domain, mxPacket.Records, usedFallbackA: false, hasNullMx: false);
                    return new DnsMxLookupResult
                    {
                        Found = true,
                        Records = mxPacket.Records,
                        UsedFallbackARecord = false,
                        ServerUsed = server.ToString()
                    };
                }

                // RFC 5321 Section 5.1: Jika NOERROR tetapi tidak ada MX (NODATA), cek fallback A / AAAA record
                if (fallbackToARecord)
                {
                    var hasHostRecord = await HasAddressRecordAsync(domain, server, timeout, ct);
                    if (hasHostRecord)
                    {
                        var fallbackList = new List<MxRecordEntry> { new(0, domain) };
                        SaveCache(domain, fallbackList, usedFallbackA: true, hasNullMx: false);
                        return new DnsMxLookupResult
                        {
                            Found = true,
                            Records = fallbackList,
                            UsedFallbackARecord = true,
                            ServerUsed = server.ToString()
                        };
                    }
                }

                // Server menjawab NOERROR bersih tetapi domain tidak punya MX/A (NODATA)
                SaveCache(domain, [], usedFallbackA: false, hasNullMx: false);
                return new DnsMxLookupResult
                {
                    Found = false,
                    Records = [],
                    ServerUsed = server.ToString(),
                    ErrorMessage = "No MX or A/AAAA records found for domain"
                };
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                anyTimedOut = true;
                lastError = $"{server}: DNS query timed out";
            }
            catch (Exception ex)
            {
                lastError = $"{server}: {ex.Message}";
            }
        }

        // Fallback terakhir ke OS resolver jika semua custom DNS gagal diakses (mis. firewall blok UDP 53 eksternal)
        if (fallbackToARecord)
        {
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(timeout);
                var addrs = await Dns.GetHostAddressesAsync(domain, timeoutCts.Token);
                if (addrs.Length > 0)
                {
                    var fallbackList = new List<MxRecordEntry> { new(0, domain) };
                    SaveCache(domain, fallbackList, usedFallbackA: true, hasNullMx: false);
                    return new DnsMxLookupResult
                    {
                        Found = true,
                        Records = fallbackList,
                        UsedFallbackARecord = true,
                        ServerUsed = "OS-Fallback"
                    };
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                anyTimedOut = true;
                lastError = "DNS lookup timed out (OS fallback)";
            }
            catch (SocketException se) when (se.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData)
            {
                // OS DNS menjawab bersih bahwa domain tidak ditemukan (NXDOMAIN / NODATA)
                SaveCache(domain, [], usedFallbackA: false, hasNullMx: false);
                return new DnsMxLookupResult
                {
                    Found = false,
                    Records = [],
                    ServerUsed = "OS-Fallback",
                    ErrorMessage = "No MX or A/AAAA records found for domain"
                };
            }
            catch (Exception ex)
            {
                lastError ??= $"OS-Fallback: {ex.Message}";
            }
        }

        return new DnsMxLookupResult
        {
            Found = false,
            TimedOut = anyTimedOut,
            LookupFailed = true,
            ErrorMessage = lastError ?? "DNS lookup failed"
        };
    }

    private void SaveCache(string domain, List<MxRecordEntry> records, bool usedFallbackA, bool hasNullMx)
    {
        var now = DateTimeOffset.UtcNow;
        var copy = records.ToList();
        _cache.AddOrUpdate(
            domain,
            _ => new DomainLookupCacheEntry
            {
                Domain = domain,
                MxRecords = copy,
                UsedFallbackARecord = usedFallbackA,
                HasNullMx = hasNullMx,
                MxResolved = true,
                CachedAtUtc = now
            },
            (_, existing) => new DomainLookupCacheEntry
            {
                Domain = existing.Domain,
                MxRecords = copy,
                UsedFallbackARecord = usedFallbackA,
                HasNullMx = hasNullMx,
                MxResolved = true,
                IsCatchAll = existing.IsCatchAll,
                CachedAtUtc = now,
                CatchAllCachedAtUtc = existing.CatchAllCachedAtUtc
            });
    }

    internal readonly record struct ParsedMxPacket(int Rcode, List<MxRecordEntry> Records, bool HasNullMx);

    private static async Task<ParsedMxPacket> QueryMxPacketFromServerAsync(
        string domain,
        IPAddress server,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var txId = (ushort)Random.Shared.Next(1, 65535);
        var query = BuildDnsQueryPacket(txId, domain, TypeMx);
        var response = await SendDnsQueryAsync(query, server, timeout, ct);
        return ParseMxPacket(response, txId);
    }

    private static async Task<bool> HasAddressRecordAsync(
        string domain,
        IPAddress server,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var txIdA = (ushort)Random.Shared.Next(1, 65535);
        var queryA = BuildDnsQueryPacket(txIdA, domain, TypeA);
        var respA = await SendDnsQueryAsync(queryA, server, timeout, ct);
        if (HasAnswerOfTypeOrThrowOnServerError(respA, txIdA, TypeA))
        {
            return true;
        }

        var txIdAaaa = (ushort)Random.Shared.Next(1, 65535);
        var queryAaaa = BuildDnsQueryPacket(txIdAaaa, domain, TypeAaaa);
        var respAaaa = await SendDnsQueryAsync(queryAaaa, server, timeout, ct);
        return HasAnswerOfTypeOrThrowOnServerError(respAaaa, txIdAaaa, TypeAaaa);
    }

    private static async Task<byte[]> SendDnsQueryAsync(
        byte[] query,
        IPAddress server,
        TimeSpan timeout,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        using var udp = new UdpClient(server.AddressFamily);
        udp.Connect(server, 53);
        await udp.SendAsync(query, timeoutCts.Token);
        var result = await udp.ReceiveAsync(timeoutCts.Token);
        var resp = result.Buffer;

        // Jika flag TC (Truncated, bit 0x0200 pada bytes 2-3) aktif, ulangi lewat DNS over TCP
        if (resp.Length >= 4 && (resp[2] & 0x02) != 0)
        {
            return await SendDnsQueryTcpAsync(query, server, timeoutCts.Token);
        }

        return resp;
    }

    private static async Task<byte[]> SendDnsQueryTcpAsync(byte[] query, IPAddress server, CancellationToken ct)
    {
        using var tcp = new TcpClient(server.AddressFamily);
        await tcp.ConnectAsync(server, 53, ct);
        await using var stream = tcp.GetStream();

        var lenBuf = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)query.Length);
        await stream.WriteAsync(lenBuf, ct);
        await stream.WriteAsync(query, ct);
        await stream.FlushAsync(ct);

        await ReadExactAsync(stream, lenBuf, ct);
        var respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        var respBuf = new byte[respLen];
        await ReadExactAsync(stream, respBuf, ct);
        return respBuf;
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (read == 0)
            {
                throw new IOException("Unexpected EOF while reading DNS TCP response.");
            }
            offset += read;
        }
    }

    /// <summary>
    /// Membangun paket pertanyaan DNS RFC 1035 standar.
    /// </summary>
    internal static byte[] BuildDnsQueryPacket(ushort transactionId, string domain, ushort qType)
    {
        using var ms = new MemoryStream(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0100); // Standard query, RD=1
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 1);      // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], 0);
        ms.Write(header);

        foreach (var label in domain.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var labelBytes = Encoding.ASCII.GetBytes(label);
            if (labelBytes.Length > 63)
            {
                throw new ArgumentException($"DNS label exceeds 63 bytes: {label}");
            }
            ms.WriteByte((byte)labelBytes.Length);
            ms.Write(labelBytes, 0, labelBytes.Length);
        }
        ms.WriteByte(0); // Terminator root label

        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail[0..2], qType);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..4], ClassIn);
        ms.Write(tail);

        return ms.ToArray();
    }

    /// <summary>
    /// Mem-parsing paket respons DNS untuk mengambil seluruh record MX beserta prioritasnya.
    /// Melempar <see cref="IOException"/> bila server DNS mengembalikan RCODE error (mis. SERVFAIL/REFUSED).
    /// </summary>
    internal static List<MxRecordEntry> ParseMxResponse(byte[] response, ushort expectedTxId)
        => ParseMxPacket(response, expectedTxId).Records;

    internal static ParsedMxPacket ParseMxPacket(byte[] response, ushort expectedTxId)
    {
        var list = new List<MxRecordEntry>();
        if (response.Length < 12)
        {
            throw new InvalidDataException("Truncated DNS response header (< 12 bytes).");
        }

        var txId = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2));
        if (txId != expectedTxId)
        {
            throw new InvalidDataException("DNS transaction ID mismatch.");
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
        var rcode = flags & 0x000F;
        if (rcode == 3)
        {
            // RCODE 3 = NXDOMAIN (domain definitif tidak ditemukan)
            return new ParsedMxPacket(rcode, list, HasNullMx: false);
        }

        if (rcode != 0)
        {
            // RCODE 1=FORMERR, 2=SERVFAIL, 4=NOTIMP, 5=REFUSED -> lempar exception agar failover ke DNS server berikutnya
            throw new IOException($"DNS server returned error RCODE {rcode} ({DescribeRcode(rcode)}).");
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(6, 2));

        var offset = 12;
        for (var i = 0; i < qdCount; i++)
        {
            ReadDomainName(response, ref offset);
            offset += 4; // QTYPE + QCLASS
            if (offset > response.Length)
            {
                return new ParsedMxPacket(rcode, list, HasNullMx: false);
            }
        }

        var hasNullMx = false;
        for (var i = 0; i < anCount; i++)
        {
            if (offset >= response.Length)
            {
                break;
            }

            ReadDomainName(response, ref offset);
            if (offset + 10 > response.Length)
            {
                break;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset, 2));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > response.Length)
            {
                break;
            }

            var rdataStart = offset;
            if (type == TypeMx && rdLength >= 3)
            {
                var preference = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset, 2));
                var exchangeOffset = offset + 2;
                var exchange = ReadDomainName(response, ref exchangeOffset).TrimEnd('.');
                // RFC 7505 Null MX (".") berarti domain eksplisit tidak menerima email
                if (string.IsNullOrWhiteSpace(exchange))
                {
                    hasNullMx = true;
                }
                else
                {
                    list.Add(new MxRecordEntry(preference, exchange.ToLowerInvariant()));
                }
            }

            offset = rdataStart + rdLength;
        }

        list.Sort((a, b) => a.Preference.CompareTo(b.Preference));
        return new ParsedMxPacket(rcode, list, hasNullMx);
    }

    private static string DescribeRcode(int rcode) => rcode switch
    {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "ERROR"
    };

    private static bool HasAnswerOfTypeOrThrowOnServerError(byte[] response, ushort expectedTxId, ushort expectedType)
    {
        if (response.Length < 12)
        {
            throw new InvalidDataException("Truncated DNS address response header.");
        }

        var txId = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2));
        if (txId != expectedTxId)
        {
            throw new InvalidDataException("DNS transaction ID mismatch.");
        }

        var rcode = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2)) & 0x000F;
        if (rcode is not (0 or 3))
        {
            throw new IOException($"DNS server returned error RCODE {rcode} ({DescribeRcode(rcode)}).");
        }

        return HasAnswerOfType(response, expectedTxId, expectedType);
    }

    internal static bool HasAnswerOfType(byte[] response, ushort expectedTxId, ushort expectedType)
    {
        if (response.Length < 12)
        {
            return false;
        }

        var txId = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2));
        if (txId != expectedTxId)
        {
            return false;
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
        if ((flags & 0x000F) != 0)
        {
            return false;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(6, 2));
        var offset = 12;

        for (var i = 0; i < qdCount; i++)
        {
            ReadDomainName(response, ref offset);
            offset += 4;
            if (offset > response.Length)
            {
                return false;
            }
        }

        for (var i = 0; i < anCount; i++)
        {
            if (offset >= response.Length)
            {
                break;
            }

            ReadDomainName(response, ref offset);
            if (offset + 10 > response.Length)
            {
                break;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset, 2));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset + 8, 2));
            offset += 10 + rdLength;

            if (type == expectedType && rdLength > 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Membaca nama domain DNS dengan dukungan penuh compression pointer (RFC 1035 Section 4.1.4).
    /// </summary>
    internal static string ReadDomainName(byte[] packet, ref int offset)
    {
        var labels = new List<string>();
        var current = offset;
        var jumped = false;
        var guard = 0;

        while (current < packet.Length && guard++ < 128)
        {
            var len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    offset = current + 1;
                }
                break;
            }

            // Compression pointer: 2 bit teratas = 11 (0xC0)
            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length)
                {
                    break;
                }

                var pointer = ((len & 0x3F) << 8) | packet[current + 1];
                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }
                current = pointer;
                continue;
            }

            current++;
            if (current + len > packet.Length)
            {
                break;
            }

            labels.Add(Encoding.ASCII.GetString(packet, current, len));
            current += len;
            if (!jumped)
            {
                offset = current;
            }
        }

        return string.Join('.', labels);
    }

    public static List<IPAddress> ParseDnsServers(string? raw)
    {
        var servers = new List<IPAddress>();
        if (!string.IsNullOrWhiteSpace(raw))
        {
            foreach (var part in raw.Split([',', ';', ' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (IPAddress.TryParse(part.Trim(), out var ip))
                {
                    servers.Add(ip);
                }
            }
        }

        if (servers.Count == 0)
        {
            servers.Add(IPAddress.Parse("1.1.1.1"));
            servers.Add(IPAddress.Parse("8.8.8.8"));
        }

        return servers;
    }
}
