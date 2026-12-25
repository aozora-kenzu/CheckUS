using System.Buffers.Binary;
using System.Text;
using CheckUS.Core.Services.Network;
using Xunit;

namespace CheckUS.Core.Tests;

public sealed class DnsMxResolverTests
{
    [Fact]
    public void BuildDnsQueryPacket_CreatesValidRfc1035HeaderAndQuestion()
    {
        var packet = DnsMxResolver.BuildDnsQueryPacket(0x1234, "example.com", 15);

        Assert.True(packet.Length > 12);
        Assert.Equal(0x1234, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(0, 2)));
        Assert.Equal(0x0100, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2))); // RD=1
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2)));      // QDCOUNT=1

        var offset = 12;
        var qname = DnsMxResolver.ReadDomainName(packet, ref offset);
        Assert.Equal("example.com", qname);
        Assert.Equal(15, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset, 2))); // MX
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset + 2, 2))); // IN
    }

    [Fact]
    public void ParseMxResponse_HandlesCompressionPointersAndSortsByPreference()
    {
        const ushort txId = 0x4321;
        using var ms = new MemoryStream();

        // Header: ID, Flags (QR=1, NOERROR), QD=1, AN=2, NS=0, AR=0
        WriteU16(ms, txId);
        WriteU16(ms, 0x8180);
        WriteU16(ms, 1);
        WriteU16(ms, 2);
        WriteU16(ms, 0);
        WriteU16(ms, 0);

        // Question at offset 12: example.com MX IN
        var qnameOffset = (int)ms.Position;
        WriteDomainLabels(ms, "example.com");
        WriteU16(ms, 15);
        WriteU16(ms, 1);

        // Answer 1 (preference 20): mx2.example.com (using compression pointer to example.com at offset 12)
        WriteCompressionPointer(ms, qnameOffset);
        WriteU16(ms, 15); // TYPE=MX
        WriteU16(ms, 1);  // CLASS=IN
        WriteU32(ms, 300); // TTL
        // RDATA: pref(2) + "mx2" label (4) + pointer(2) = 8 bytes
        WriteU16(ms, 8);
        WriteU16(ms, 20);
        ms.WriteByte(3);
        ms.Write(Encoding.ASCII.GetBytes("mx2"));
        WriteCompressionPointer(ms, qnameOffset);

        // Answer 2 (preference 10): mx1.example.com
        WriteCompressionPointer(ms, qnameOffset);
        WriteU16(ms, 15);
        WriteU16(ms, 1);
        WriteU32(ms, 300);
        WriteU16(ms, 8);
        WriteU16(ms, 10);
        ms.WriteByte(3);
        ms.Write(Encoding.ASCII.GetBytes("mx1"));
        WriteCompressionPointer(ms, qnameOffset);

        var records = DnsMxResolver.ParseMxResponse(ms.ToArray(), txId);

        Assert.Equal(2, records.Count);
        Assert.Equal(10, records[0].Preference);
        Assert.Equal("mx1.example.com", records[0].Exchange);
        Assert.Equal(20, records[1].Preference);
        Assert.Equal("mx2.example.com", records[1].Exchange);
    }

    [Fact]
    public void ParseDnsServers_ParsesValidIpsAndFallsBackToDefaults()
    {
        var custom = DnsMxResolver.ParseDnsServers("9.9.9.9, invalid-ip, 1.1.1.1");
        Assert.Equal(2, custom.Count);
        Assert.Equal("9.9.9.9", custom[0].ToString());
        Assert.Equal("1.1.1.1", custom[1].ToString());

        var defaults = DnsMxResolver.ParseDnsServers("");
        Assert.Equal(2, defaults.Count);
        Assert.Equal("1.1.1.1", defaults[0].ToString());
    }

    [Fact]
    public void ParseMxPacket_DistinguishesServFailNxDomainAndRfc7505NullMx()
    {
        const ushort txId = 0x55AA;

        // 1. SERVFAIL (RCODE 2) -> harus melempar IOException agar failover ke DNS berikutnya
        using (var servFailMs = new MemoryStream())
        {
            WriteU16(servFailMs, txId);
            WriteU16(servFailMs, 0x8182); // QR=1, RCODE=2 (SERVFAIL)
            WriteU16(servFailMs, 1);
            WriteU16(servFailMs, 0);
            WriteU16(servFailMs, 0);
            WriteU16(servFailMs, 0);
            WriteDomainLabels(servFailMs, "example.com");
            WriteU16(servFailMs, 15);
            WriteU16(servFailMs, 1);

            Assert.Throws<IOException>(() => DnsMxResolver.ParseMxPacket(servFailMs.ToArray(), txId));
        }

        // 2. NXDOMAIN (RCODE 3) -> bukan exception, Rcode=3 dan list kosong
        using (var nxMs = new MemoryStream())
        {
            WriteU16(nxMs, txId);
            WriteU16(nxMs, 0x8183); // QR=1, RCODE=3 (NXDOMAIN)
            WriteU16(nxMs, 1);
            WriteU16(nxMs, 0);
            WriteU16(nxMs, 0);
            WriteU16(nxMs, 0);
            WriteDomainLabels(nxMs, "nonexistent.invalid");
            WriteU16(nxMs, 15);
            WriteU16(nxMs, 1);

            var nxParsed = DnsMxResolver.ParseMxPacket(nxMs.ToArray(), txId);
            Assert.Equal(3, nxParsed.Rcode);
            Assert.Empty(nxParsed.Records);
            Assert.False(nxParsed.HasNullMx);
        }

        // 3. RFC 7505 Null MX ("0 .") -> Rcode=0, Records kosong, HasNullMx=true
        using (var nullMxMs = new MemoryStream())
        {
            WriteU16(nullMxMs, txId);
            WriteU16(nullMxMs, 0x8180); // QR=1, NOERROR
            WriteU16(nullMxMs, 1);
            WriteU16(nullMxMs, 1);
            WriteU16(nullMxMs, 0);
            WriteU16(nullMxMs, 0);
            var qOffset = (int)nullMxMs.Position;
            WriteDomainLabels(nullMxMs, "nomail.example");
            WriteU16(nullMxMs, 15);
            WriteU16(nullMxMs, 1);

            WriteCompressionPointer(nullMxMs, qOffset);
            WriteU16(nullMxMs, 15);
            WriteU16(nullMxMs, 1);
            WriteU32(nullMxMs, 300);
            WriteU16(nullMxMs, 3); // pref (2) + root label 0x00 (1)
            WriteU16(nullMxMs, 0);
            nullMxMs.WriteByte(0);

            var nullParsed = DnsMxResolver.ParseMxPacket(nullMxMs.ToArray(), txId);
            Assert.Equal(0, nullParsed.Rcode);
            Assert.Empty(nullParsed.Records);
            Assert.True(nullParsed.HasNullMx);
        }
    }

    [Fact]
    public void CatchAllCache_RespectsTtlExpiration()
    {
        var resolver = new DnsMxResolver();
        resolver.SetCachedCatchAll("fresh.example", true);
        Assert.Equal(true, resolver.GetCachedCatchAll("fresh.example", cacheTtlMinutes: 60));

        resolver.LoadCache(
        [
            new CheckUS.Core.Models.DomainLookupCacheEntry
            {
                Domain = "expired.example",
                IsCatchAll = true,
                CachedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-180),
                CatchAllCachedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-180)
            }
        ]);

        Assert.Null(resolver.GetCachedCatchAll("expired.example", cacheTtlMinutes: 120));
    }

    private static void WriteU16(Stream s, ushort val)
    {
        Span<byte> buf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(buf, val);
        s.Write(buf);
    }

    private static void WriteU32(Stream s, uint val)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, val);
        s.Write(buf);
    }

    private static void WriteDomainLabels(Stream s, string domain)
    {
        foreach (var label in domain.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            s.WriteByte((byte)bytes.Length);
            s.Write(bytes);
        }
        s.WriteByte(0);
    }

    private static void WriteCompressionPointer(Stream s, int offset)
    {
        WriteU16(s, (ushort)(0xC000 | offset));
    }
}
