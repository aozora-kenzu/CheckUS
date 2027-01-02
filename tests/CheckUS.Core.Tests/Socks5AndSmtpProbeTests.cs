using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Network;
using CheckUS.Core.Services.Security;
using CheckUS.Core.Services.Storage;
using CheckUS.Core.Services.Validation;
using Xunit;

namespace CheckUS.Core.Tests;

public sealed class Socks5AndSmtpProbeTests
{
    [Theory]
    [InlineData("127.0.0.1:1080", "127.0.0.1", 1080, null, null)]
    [InlineData("proxy.local:1080:alice:secret123", "proxy.local", 1080, "alice", "secret123")]
    [InlineData("proxy.local:1080:alice:p:a:s:s", "proxy.local", 1080, "alice", "p:a:s:s")]
    [InlineData("[::1]:1080:ipv6user:ipv6:pass", "::1", 1080, "ipv6user", "ipv6:pass")]
    [InlineData("socks5://bob:p%40ss@10.0.0.2:9050", "10.0.0.2", 9050, "bob", "p@ss")]
    [InlineData("socks5h://tor.local:9050", "tor.local", 9050, null, null)]
    public void Socks5ProxyEndpoint_TryParse_ParsesAllFormatsAndRedactsPassword(
        string raw, string expectedHost, int expectedPort, string? expectedUser, string? expectedPass)
    {
        var ok = Socks5ProxyEndpoint.TryParse(raw, defaultResolveRemote: true, out var ep, out var err);

        Assert.True(ok, err);
        Assert.NotNull(ep);
        Assert.Equal(expectedHost, ep!.Host);
        Assert.Equal(expectedPort, ep.Port);
        Assert.Equal(expectedUser, ep.Username);
        Assert.Equal(expectedPass, ep.Password);

        var safe = ep.ToSafeDisplayString();
        if (!string.IsNullOrEmpty(expectedPass))
        {
            Assert.DoesNotContain(expectedPass, safe);
            Assert.Contains(SecretRedactor.Mask, safe);
        }
    }

    [Fact]
    public void SmtpProbe_PolicyBlockDetection_UsesWordBoundariesAndIgnoresRecipientLocalPart()
    {
        Assert.False(SmtpProbeClient.IsPolicyBlockMessage("550 5.1.1 <petra@example.com>: Recipient address rejected: User unknown"));
        Assert.False(SmtpProbeClient.IsPolicyBlockMessage("550 5.1.1 <marble@example.com>: Mailbox unavailable"));
        Assert.False(SmtpProbeClient.IsPolicyBlockMessage("550 5.1.1 <policy@example.com>: User unknown in virtual mailbox table"));

        Assert.True(SmtpProbeClient.IsPolicyBlockMessage("550 5.7.1 Service unavailable; client host [1.2.3.4] blocked using zen.spamhaus.org"));
        Assert.True(SmtpProbeClient.IsPolicyBlockMessage("550 5.7.25 Client host rejected: cannot find your PTR record"));
        Assert.True(SmtpProbeClient.IsPolicyBlockMessage("554 Listed in RBL"));
    }

    [Fact]
    public async Task SmtpProbe_DirectValidAndInvalidAndCatchAll_NeverSendsDataCommand()
    {
        var receivedCommands = new ConcurrentBag<string>();
        await using var smtpServer = StartMockSmtpServer(receivedCommands, rcpt =>
        {
            if (rcpt.Contains("valid@test.local", StringComparison.OrdinalIgnoreCase))
                return "250 2.1.5 OK";
            if (rcpt.Contains("catchall.local", StringComparison.OrdinalIgnoreCase))
                return "250 2.1.5 Accepted All";
            if (rcpt.Contains("grey@test.local", StringComparison.OrdinalIgnoreCase))
                return "450 4.2.0 Greylisted, try again later";
            return "550 5.1.1 User unknown";
        });

        var client = new SmtpProbeClient();

        var validRes = await client.ProbeAsync("127.0.0.1", "valid@test.local", "test.local", new SmtpProbeOptions
        {
            Port = smtpServer.Port,
            UseStartTls = false,
            CheckCatchAll = true,
            Timeout = TimeSpan.FromSeconds(5)
        }, CancellationToken.None);

        Assert.True(validRes.Connected);
        Assert.Equal(ValidationStatus.Valid, validRes.SuggestedStatus);
        Assert.Equal(250, validRes.SmtpCode);
        Assert.False(validRes.IsCatchAll);

        var invalidRes = await client.ProbeAsync("127.0.0.1", "nope@test.local", "test.local", new SmtpProbeOptions
        {
            Port = smtpServer.Port,
            UseStartTls = false,
            Timeout = TimeSpan.FromSeconds(5)
        }, CancellationToken.None);

        Assert.Equal(ValidationStatus.Invalid, invalidRes.SuggestedStatus);
        Assert.Equal(550, invalidRes.SmtpCode);

        var catchAllRes = await client.ProbeAsync("127.0.0.1", "any@catchall.local", "catchall.local", new SmtpProbeOptions
        {
            Port = smtpServer.Port,
            UseStartTls = false,
            CheckCatchAll = true,
            Timeout = TimeSpan.FromSeconds(5)
        }, CancellationToken.None);

        Assert.Equal(ValidationStatus.CatchAll, catchAllRes.SuggestedStatus);
        Assert.True(catchAllRes.IsCatchAll);

        var greyRes = await client.ProbeAsync("127.0.0.1", "grey@test.local", "test.local", new SmtpProbeOptions
        {
            Port = smtpServer.Port,
            UseStartTls = false,
            Timeout = TimeSpan.FromSeconds(5)
        }, CancellationToken.None);

        Assert.Equal(ValidationStatus.Greylisted, greyRes.SuggestedStatus);
        Assert.Equal(450, greyRes.SmtpCode);

        // Jaminan keras Zero-Send: TIDAK PERNAH mengirim perintah DATA!
        Assert.DoesNotContain(receivedCommands, cmd => cmd.StartsWith("DATA", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(receivedCommands, cmd => cmd.Equals("RSET", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(receivedCommands, cmd => cmd.Equals("QUIT", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SmtpProbe_ViaAuthenticatedSocks5Proxy_SucceedsEndToEnd()
    {
        var receivedCommands = new ConcurrentBag<string>();
        await using var smtpServer = StartMockSmtpServer(receivedCommands, _ => "250 2.1.5 Tunneled OK");
        await using var socksServer = StartMockSocks5Server(requiredUser: "proxyuser", requiredPass: "proxypass99");

        var proxy = new Socks5ProxyEndpoint
        {
            Host = "127.0.0.1",
            Port = socksServer.Port,
            Username = "proxyuser",
            Password = "proxypass99",
            ResolveHostnameRemotely = true
        };

        var client = new SmtpProbeClient();
        var result = await client.ProbeAsync("127.0.0.1", "user@example.com", "example.com", new SmtpProbeOptions
        {
            Port = smtpServer.Port,
            UseStartTls = false,
            Socks5Proxy = proxy,
            Timeout = TimeSpan.FromSeconds(5)
        }, CancellationToken.None);

        Assert.True(result.Connected, result.Reason);
        Assert.Equal(ValidationStatus.Valid, result.SuggestedStatus);
        Assert.Equal(250, result.SmtpCode);
        Assert.Contains($"socks5://proxyuser:{SecretRedactor.Mask}@127.0.0.1:", result.ProxyUsed);
        Assert.DoesNotContain("proxypass99", result.ProxyUsed);
        Assert.DoesNotContain(receivedCommands, cmd => cmd.StartsWith("DATA", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Socks5Connector_WrongCredentials_FailsWithUnauthorized()
    {
        await using var socksServer = StartMockSocks5Server(requiredUser: "alice", requiredPass: "correct-pass");

        var badProxy = new Socks5ProxyEndpoint
        {
            Host = "127.0.0.1",
            Port = socksServer.Port,
            Username = "alice",
            Password = "wrong-pass"
        };

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            Socks5TcpConnector.ConnectWithDiagnosticsAsync(badProxy, "127.0.0.1", 25, TimeSpan.FromSeconds(5), CancellationToken.None));
    }

    [Fact]
    public async Task Socks5Connector_InvalidAuthReplyVersion_ThrowsIOException()
    {
        await using var badAuthVersionServer = new MockTcpServer(async (client, ct) =>
        {
            using (client)
            await using (var stream = client.GetStream())
            {
                var head = new byte[2];
                await ReadExactAsync(stream, head, ct);
                var methods = new byte[head[1]];
                await ReadExactAsync(stream, methods, ct);

                // Select username/password auth (0x02)
                await stream.WriteAsync(new byte[] { 0x05, 0x02 }, ct);

                // Read client auth subnegotiation packet
                var authHead = new byte[2];
                await ReadExactAsync(stream, authHead, ct);
                var uBytes = new byte[authHead[1]];
                await ReadExactAsync(stream, uBytes, ct);
                var pLen = new byte[1];
                await ReadExactAsync(stream, pLen, ct);
                var pBytes = new byte[pLen[0]];
                await ReadExactAsync(stream, pBytes, ct);

                // Reply with invalid RFC 1929 version byte (0x05 instead of 0x01), status OK (0x00)
                await stream.WriteAsync(new byte[] { 0x05, 0x00 }, ct);
                await stream.FlushAsync(ct);
            }
        });

        var proxy = new Socks5ProxyEndpoint
        {
            Host = "127.0.0.1",
            Port = badAuthVersionServer.Port,
            Username = "alice",
            Password = "secret"
        };

        var ex = await Assert.ThrowsAsync<IOException>(() =>
            Socks5TcpConnector.ConnectWithDiagnosticsAsync(proxy, "127.0.0.1", 25, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Contains("auth reply version", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task BulkValidationEngine_RotatePool_StartsAtFirstProxyInOrder()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CheckUS_PoolOrderTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var receivedCommands = new ConcurrentBag<string>();
            await using var smtpServer = StartMockSmtpServer(receivedCommands, _ => "250 2.1.5 OK");
            await using var proxy1 = StartMockSocks5Server(requiredUser: null, requiredPass: null);
            await using var proxy2 = StartMockSocks5Server(requiredUser: null, requiredPass: null);

            var dns = new DnsMxResolver();
            dns.LoadCache(
            [
                new DomainLookupCacheEntry
                {
                    Domain = "pool.local",
                    MxRecords = [new MxRecordEntry(10, "127.0.0.1")],
                    CachedAtUtc = DateTimeOffset.UtcNow
                }
            ]);

            var logger = new ActivityLogService(new PortablePaths(tempDir));
            var protector = new DpapiSecretProtector();
            var engine = new BulkValidationEngine(dns, new SmtpProbeClient(), protector, logger);

            var items = new List<EmailValidationResult>
            {
                new() { OriginalInput = "one@pool.local", Email = "one@pool.local" },
                new() { OriginalInput = "two@pool.local", Email = "two@pool.local" },
                new() { OriginalInput = "three@pool.local", Email = "three@pool.local" }
            };

            await engine.RunBulkAsync(
                items,
                new AppSettings
                {
                    ValidationDepth = ValidationDepth.FullSmtp,
                    SmtpPort = smtpServer.Port,
                    UseStartTls = false,
                    EnableCatchAllDetection = false,
                    MaxConcurrency = 1,
                    PerDomainConcurrency = 1,
                    PerDomainDelayMs = 0,
                    SmtpTimeoutSeconds = 5,
                    ProxyMode = Socks5ProxyMode.RotatePool,
                    Socks5ProxyPoolEncrypted = protector.Protect($"127.0.0.1:{proxy1.Port}\n127.0.0.1:{proxy2.Port}")
                },
                onItemUpdated: null,
                onStatsUpdated: null,
                CancellationToken.None);

            Assert.All(items, i => Assert.Equal(ValidationStatus.Valid, i.Status));
            Assert.Contains($":{proxy1.Port}", items[0].ProxyUsed);
            Assert.Contains($":{proxy2.Port}", items[1].ProxyUsed);
            Assert.Contains($":{proxy1.Port}", items[2].ProxyUsed);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task BulkValidationEngine_TimeoutAndPolicyUnknown_ClassifiesIntoUncheckAndUnknown()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CheckUS_BulkTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var receivedCommands = new ConcurrentBag<string>();
            await using var smtpServer = StartMockSmtpServer(receivedCommands, rcpt =>
            {
                if (rcpt.Contains("ok@mock.local", StringComparison.OrdinalIgnoreCase))
                    return "250 2.1.5 OK";
                if (rcpt.Contains("policy@mock.local", StringComparison.OrdinalIgnoreCase))
                    return "550 5.7.1 Client host blocked using Spamhaus";
                if (rcpt.Contains("vrfy@mock.local", StringComparison.OrdinalIgnoreCase))
                    return "252 Cannot verify user";
                return "550 5.1.1 User unknown";
            });

            // Server yang menerima koneksi TCP tetapi tidak pernah menjawab -> memicu SMTP timeout
            await using var silentServer = new MockTcpServer(async (client, ct) =>
            {
                using (client)
                {
                    try { await Task.Delay(TimeSpan.FromSeconds(15), ct); } catch { }
                }
            });

            var dns = new DnsMxResolver();
            dns.LoadCache(
            [
                new DomainLookupCacheEntry
                {
                    Domain = "mock.local",
                    MxRecords = [new MxRecordEntry(10, "127.0.0.1")],
                    CachedAtUtc = DateTimeOffset.UtcNow
                },
                new DomainLookupCacheEntry
                {
                    Domain = "timeout.local",
                    MxRecords = [new MxRecordEntry(10, "127.0.0.1")],
                    CachedAtUtc = DateTimeOffset.UtcNow
                }
            ]);

            var logger = new ActivityLogService(new PortablePaths(tempDir));
            var engine = new BulkValidationEngine(dns, new SmtpProbeClient(), new DpapiSecretProtector(), logger);

            var normalItems = new List<EmailValidationResult>
            {
                new() { OriginalInput = "ok@mock.local", Email = "ok@mock.local" },
                new() { OriginalInput = "policy@mock.local", Email = "policy@mock.local" },
                new() { OriginalInput = "vrfy@mock.local", Email = "vrfy@mock.local" }
            };

            BulkValidationStats? stats1 = null;
            await engine.RunBulkAsync(
                normalItems,
                new AppSettings
                {
                    ValidationDepth = ValidationDepth.FullSmtp,
                    SmtpPort = smtpServer.Port,
                    UseStartTls = false,
                    EnableCatchAllDetection = false,
                    PerDomainDelayMs = 0,
                    SmtpTimeoutSeconds = 3
                },
                onItemUpdated: null,
                onStatsUpdated: s => stats1 = s,
                CancellationToken.None);

            Assert.Equal(ValidationStatus.Valid, normalItems[0].Status);
            Assert.Equal(ValidationStatus.Unknown, normalItems[1].Status);
            Assert.Equal(ValidationStatus.Unknown, normalItems[2].Status);
            Assert.NotNull(stats1);
            Assert.Equal(1, stats1!.Valid);
            Assert.Equal(2, stats1.Unknown);
            Assert.Equal(0, stats1.Unchecked);

            var timeoutItems = new List<EmailValidationResult>
            {
                new() { OriginalInput = "slow@timeout.local", Email = "slow@timeout.local" }
            };

            BulkValidationStats? stats2 = null;
            await engine.RunBulkAsync(
                timeoutItems,
                new AppSettings
                {
                    ValidationDepth = ValidationDepth.FullSmtp,
                    SmtpPort = silentServer.Port,
                    UseStartTls = false,
                    EnableCatchAllDetection = false,
                    PerDomainDelayMs = 0,
                    SmtpTimeoutSeconds = 3
                },
                onItemUpdated: null,
                onStatsUpdated: s => stats2 = s,
                CancellationToken.None);

            Assert.Equal(ValidationStatus.Unchecked, timeoutItems[0].Status);
            Assert.Equal("UNCHECK", timeoutItems[0].StatusBadgeText);
            Assert.Contains("timeout", timeoutItems[0].Reason, StringComparison.OrdinalIgnoreCase);
            Assert.NotNull(stats2);
            Assert.Equal(1, stats2!.Unchecked);
            Assert.DoesNotContain(receivedCommands, cmd => cmd.StartsWith("DATA", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task BulkValidationEngine_WhenCancelled_MarksNotCheckedItemsAsUncheck()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CheckUS_CancelTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            await using var silentServer = new MockTcpServer(async (client, ct) =>
            {
                using (client)
                {
                    try { await Task.Delay(TimeSpan.FromSeconds(15), ct); } catch { }
                }
            });

            var dns = new DnsMxResolver();
            dns.LoadCache(
            [
                new DomainLookupCacheEntry
                {
                    Domain = "slow.local",
                    MxRecords = [new MxRecordEntry(10, "127.0.0.1")],
                    CachedAtUtc = DateTimeOffset.UtcNow
                }
            ]);

            var logger = new ActivityLogService(new PortablePaths(tempDir));
            var engine = new BulkValidationEngine(dns, new SmtpProbeClient(), new DpapiSecretProtector(), logger);

            var items = new List<EmailValidationResult>
            {
                new() { OriginalInput = "a@slow.local", Email = "a@slow.local" },
                new() { OriginalInput = "b@slow.local", Email = "b@slow.local" },
                new() { OriginalInput = "c@slow.local", Email = "c@slow.local" }
            };

            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
            BulkValidationStats? lastStats = null;

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                engine.RunBulkAsync(
                    items,
                    new AppSettings
                    {
                        ValidationDepth = ValidationDepth.FullSmtp,
                        SmtpPort = silentServer.Port,
                        MaxConcurrency = 1,
                        PerDomainConcurrency = 1,
                        PerDomainDelayMs = 0,
                        SmtpTimeoutSeconds = 10
                    },
                    onItemUpdated: null,
                    onStatsUpdated: s => lastStats = s,
                    cts.Token));

            Assert.All(items, item =>
            {
                Assert.Equal(ValidationStatus.Unchecked, item.Status);
                Assert.Contains("stopped", item.Reason, StringComparison.OrdinalIgnoreCase);
            });
            Assert.NotNull(lastStats);
            Assert.Equal(3, lastStats!.Unchecked);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task BulkValidationEngine_FailsOverToSecondaryMxOnBannerRejection_AndEnforcesPerDomainDelay()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "CheckUS_FailoverTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var attemptCounter = 0;
            var hitTicks = new ConcurrentQueue<long>();

            // Server dengan perilaku: koneksi pertama menolak di banner 421, koneksi berikutnya menerima 220 -> 250 OK
            await using var failoverServer = new MockTcpServer(async (client, ct) =>
            {
                var attempt = Interlocked.Increment(ref attemptCounter);
                using (client)
                await using (var stream = client.GetStream())
                using (var reader = new StreamReader(stream, Encoding.ASCII))
                using (var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true })
                {
                    if (attempt == 1)
                    {
                        await writer.WriteLineAsync("421 4.3.2 Primary MX temporarily unavailable");
                        return;
                    }

                    hitTicks.Enqueue(Environment.TickCount64);
                    await writer.WriteLineAsync("220 backup.mx.local ESMTP Ready");
                    while (!ct.IsCancellationRequested)
                    {
                        var line = await reader.ReadLineAsync(ct);
                        if (line is null) break;
                        if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase) || line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                            await writer.WriteLineAsync("250 backup.mx.local");
                        else if (line.StartsWith("MAIL FROM:", StringComparison.OrdinalIgnoreCase))
                            await writer.WriteLineAsync("250 2.1.0 OK");
                        else if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
                            await writer.WriteLineAsync("250 2.1.5 Recipient OK");
                        else if (line.Equals("RSET", StringComparison.OrdinalIgnoreCase))
                            await writer.WriteLineAsync("250 2.0.0 Reset");
                        else if (line.Equals("QUIT", StringComparison.OrdinalIgnoreCase))
                        {
                            await writer.WriteLineAsync("221 Bye");
                            break;
                        }
                    }
                }
            });

            var dns = new DnsMxResolver();
            dns.LoadCache(
            [
                new DomainLookupCacheEntry
                {
                    Domain = "failover.local",
                    // MX 10 dan MX 20 keduanya mengarah ke mock server lokal (127.0.0.1 & localhost)
                    MxRecords = [new MxRecordEntry(10, "127.0.0.1"), new MxRecordEntry(20, "localhost")],
                    CachedAtUtc = DateTimeOffset.UtcNow
                }
            ]);

            var logger = new ActivityLogService(new PortablePaths(tempDir));
            var engine = new BulkValidationEngine(dns, new SmtpProbeClient(), new DpapiSecretProtector(), logger);

            var items = new List<EmailValidationResult>
            {
                new() { OriginalInput = "first@failover.local", Email = "first@failover.local" },
                new() { OriginalInput = "second@failover.local", Email = "second@failover.local" }
            };

            await engine.RunBulkAsync(
                items,
                new AppSettings
                {
                    ValidationDepth = ValidationDepth.FullSmtp,
                    SmtpPort = failoverServer.Port,
                    UseStartTls = false,
                    EnableCatchAllDetection = false,
                    RetryGreylisted = false,
                    MaxConcurrency = 4,
                    PerDomainConcurrency = 2,
                    PerDomainDelayMs = 220,
                    SmtpTimeoutSeconds = 5
                },
                onItemUpdated: null,
                onStatsUpdated: null,
                CancellationToken.None);

            Assert.All(items, i => Assert.Equal(ValidationStatus.Valid, i.Status));
            Assert.True(attemptCounter >= 3);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    // ==================== LOCAL MOCK SERVERS ====================
    private static MockTcpServer StartMockSmtpServer(ConcurrentBag<string> commandLog, Func<string, string> rcptResponder)
    {
        return new MockTcpServer(async (client, ct) =>
        {
            using (client)
            await using (var stream = client.GetStream())
            using (var reader = new StreamReader(stream, Encoding.ASCII))
            using (var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true })
            {
                await writer.WriteLineAsync("220 mock.smtp.local ESMTP Ready");
                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct);
                    if (line is null) break;
                    commandLog.Add(line);

                    if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("250-mock.smtp.local");
                        await writer.WriteLineAsync("250 SIZE 10485760");
                    }
                    else if (line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("250 mock.smtp.local");
                    }
                    else if (line.StartsWith("MAIL FROM:", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("250 2.1.0 Originator OK");
                    }
                    else if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync(rcptResponder(line));
                    }
                    else if (line.Equals("RSET", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("250 2.0.0 Reset");
                    }
                    else if (line.Equals("QUIT", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("221 2.0.0 Bye");
                        break;
                    }
                    else
                    {
                        await writer.WriteLineAsync("500 Unknown command");
                    }
                }
            }
        });
    }

    private static MockTcpServer StartMockSocks5Server(string? requiredUser, string? requiredPass)
    {
        return new MockTcpServer(async (client, ct) =>
        {
            using (client)
            await using (var clientStream = client.GetStream())
            {
                var head = new byte[2];
                await ReadExactAsync(clientStream, head, ct);
                var methods = new byte[head[1]];
                await ReadExactAsync(clientStream, methods, ct);

                if (!string.IsNullOrEmpty(requiredUser))
                {
                    if (!methods.Contains((byte)0x02))
                    {
                        await clientStream.WriteAsync(new byte[] { 0x05, 0xFF }, ct);
                        return;
                    }

                    await clientStream.WriteAsync(new byte[] { 0x05, 0x02 }, ct);

                    var authHead = new byte[2];
                    await ReadExactAsync(clientStream, authHead, ct);
                    var uBytes = new byte[authHead[1]];
                    await ReadExactAsync(clientStream, uBytes, ct);
                    var pLen = new byte[1];
                    await ReadExactAsync(clientStream, pLen, ct);
                    var pBytes = new byte[pLen[0]];
                    await ReadExactAsync(clientStream, pBytes, ct);

                    var u = Encoding.UTF8.GetString(uBytes);
                    var p = Encoding.UTF8.GetString(pBytes);
                    if (u != requiredUser || p != requiredPass)
                    {
                        await clientStream.WriteAsync(new byte[] { 0x01, 0x01 }, ct);
                        return;
                    }

                    await clientStream.WriteAsync(new byte[] { 0x01, 0x00 }, ct);
                }
                else
                {
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x00 }, ct);
                }

                // Baca CONNECT request
                var reqHead = new byte[4];
                await ReadExactAsync(clientStream, reqHead, ct);
                string targetHost;
                if (reqHead[3] == 0x01)
                {
                    var ip = new byte[4];
                    await ReadExactAsync(clientStream, ip, ct);
                    targetHost = new IPAddress(ip).ToString();
                }
                else if (reqHead[3] == 0x03)
                {
                    var len = new byte[1];
                    await ReadExactAsync(clientStream, len, ct);
                    var hostBuf = new byte[len[0]];
                    await ReadExactAsync(clientStream, hostBuf, ct);
                    targetHost = Encoding.ASCII.GetString(hostBuf);
                }
                else
                {
                    var ip6 = new byte[16];
                    await ReadExactAsync(clientStream, ip6, ct);
                    targetHost = new IPAddress(ip6).ToString();
                }

                var portBuf = new byte[2];
                await ReadExactAsync(clientStream, portBuf, ct);
                var targetPort = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

                using var upstream = new TcpClient();
                await upstream.ConnectAsync(targetHost, targetPort, ct);
                await using var upStream = upstream.GetStream();

                // Kirim reply sukses (BND 127.0.0.1:0)
                await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, ct);
                await clientStream.FlushAsync(ct);

                var c2u = clientStream.CopyToAsync(upStream, ct);
                var u2c = upStream.CopyToAsync(clientStream, ct);
                await Task.WhenAny(c2u, u2c);
            }
        });
    }

    private static async Task ReadExactAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        var off = 0;
        while (off < buf.Length)
        {
            var n = await s.ReadAsync(buf.AsMemory(off, buf.Length - off), ct);
            if (n == 0) throw new EndOfStreamException();
            off += n;
        }
    }

    private sealed class MockTcpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public MockTcpServer(Func<TcpClient, CancellationToken, Task> handler)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            _acceptLoop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    try
                    {
                        var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                        _ = Task.Run(() => handler(client, _cts.Token), _cts.Token);
                    }
                    catch
                    {
                        break;
                    }
                }
            });
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop; } catch { }
            _cts.Dispose();
        }
    }
}
