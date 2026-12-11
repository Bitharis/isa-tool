using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using IsaTool.App.Features.ServiceDiscovery;

namespace IsaTool.Tests;

public class ServiceDiscoveryTests
{
    [Fact]
    public void ScanOutput_QueuesResultsBeforeCompletion()
    {
        var queued = new Queue<Action>();
        var output = new List<string>();
        var progress = new ServiceDiscoveryView.ScanOutput(queued.Enqueue, output.Add, CancellationToken.None);

        progress.Report(new ServiceResult(80, "tcp", "open - HTTP"));
        progress.Report(new ServiceResult(443, "tcp", "open - HTTPS", ["TLS protocol: Tls13"]));
        progress.Enqueue("Done.\n");

        Assert.Empty(output);
        Assert.Single(queued)();
        Assert.Equal(["   80/tcp open - HTTP\n", "  443/tcp open - HTTPS\n          TLS protocol: Tls13\n", "Done.\n"], output);
    }

    [Fact]
    public void ScanOutput_DiscardsQueuedAndFutureUpdatesAfterCancellation()
    {
        var queued = new Queue<Action>();
        var output = new List<string>();
        using var stop = new CancellationTokenSource();
        var oldScan = new ServiceDiscoveryView.ScanOutput(queued.Enqueue, output.Add, stop.Token);
        var newScan = new ServiceDiscoveryView.ScanOutput(queued.Enqueue, output.Add, CancellationToken.None);

        oldScan.Report(new ServiceResult(80, "tcp", "old"));
        stop.Cancel();
        oldScan.Enqueue("Done.\n");
        newScan.Report(new ServiceResult(443, "tcp", "new"));
        while (queued.TryDequeue(out var action)) action();

        Assert.Equal(["  443/tcp new\n"], output);
    }

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_9.0\r\n", "SSH")]
    [InlineData("INFO {\"server_id\":\"test\"}\r\n", "NATS")]
    [InlineData("* OK IMAP ready\r\n", "IMAP")]
    [InlineData("+OK POP3 ready\r\n", "POP3")]
    [InlineData("220 example ESMTP ready\r\n", "SMTP")]
    [InlineData("220-example ready\r\n220 ESMTP ready\r\n", "SMTP")]
    [InlineData("220-Welcome\r\nWelcome to our server\r\n123 other\r\n220 FTP ready\r\n", "FTP")]
    [InlineData("220 example FTP ready\r\n", "FTP")]
    [InlineData("220 example ready\r\n", "unknown")]
    public async Task PassiveTcp_IdentifiesOnlyRecognizableBanners(string banner, string expected)
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(banner), ct);
        });

        var result = await ScanAsync(server.Port, "tcp", false);

        Assert.Contains(expected, Assert.Single(result).Description);
    }

    [Fact]
    public async Task PassiveTcp_ReportsSanitizedBannerWithoutSendingData()
    {
        var received = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            await stream.WriteAsync("SSH-2.0-OpenSSH_9.0\u001b[31m\r\n"u8.ToArray(), ct);
            received.TrySetResult(await stream.ReadAsync(new byte[1], ct));
        });

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", false));

        Assert.Contains("Banner: SSH-2.0-OpenSSH_9.0[31m", result.Details!);
        Assert.DoesNotContain(result.Details!, detail => detail.Contains('\u001b'));
        Assert.Equal(0, await received.Task.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public async Task PassiveTcp_ReportsNatsNameAndVersion()
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
            await stream.WriteAsync("INFO {\"server_id\":\"id\",\"server_name\":\"node-a\",\"version\":\"2.10.0\"}\r\n"u8.ToArray(), ct));

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", false));

        Assert.Contains("NATS server: node-a", result.Details!);
        Assert.Contains("NATS version: 2.10.0", result.Details!);
    }

    [Fact]
    public async Task ActiveTcp_IdentifiesHttpOnANonstandardPort()
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            if ((await ReadLineAsync(stream, ct)).StartsWith("HEAD ", StringComparison.Ordinal))
            {
                await stream.WriteAsync("HTTP/1.1 200 OK\r\nServer: example/1.2\r\nContent-Type: text/plain\r\nSet-Cookie: secret=value\r\n\r\n"u8.ToArray(), ct);
            }
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        var found = Assert.Single(result);
        Assert.Equal("open - HTTP", found.Description);
        Assert.Contains("HTTP status: HTTP/1.1 200 OK", found.Details!);
        Assert.Contains("HTTP Server: example/1.2", found.Details!);
        Assert.Contains("HTTP Content-Type: text/plain", found.Details!);
        Assert.DoesNotContain(found.Details!, detail => detail.Contains("secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ActiveTcp_PreservesHttpStatusWhenHeadersTimeOut()
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            if ((await ReadLineAsync(stream, ct)).StartsWith("HEAD ", StringComparison.Ordinal))
            {
                await stream.WriteAsync("HTTP/1.1 200 OK\r\nServer: example\r\n"u8.ToArray(), ct);
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
        });

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", true));

        Assert.Equal("open - HTTP", result.Description);
        Assert.Contains("HTTP Server: example", result.Details!);
        Assert.Contains("HTTP headers: incomplete (timeout)", result.Details!);
    }

    [Fact]
    public async Task ActiveTcp_FormatsIpv6HttpHost()
    {
        if (!Socket.OSSupportsIPv6) return;
        var hostHeader = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            if ((await ReadLineAsync(stream, ct)).StartsWith("HEAD ", StringComparison.Ordinal))
            {
                hostHeader.TrySetResult(await ReadLineAsync(stream, ct));
                await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            }
        }, IPAddress.IPv6Loopback);
        var results = new List<ServiceResult>();

        await ServiceDiscovery.ScanAsync(IPAddress.IPv6Loopback, [server.Port], "tcp", true, TimeSpan.FromSeconds(1),
            new InlineProgress<ServiceResult>(results.Add));

        Assert.Equal("open - HTTP", Assert.Single(results).Description);
        Assert.Equal("Host: [::1]", await hostHeader.Task.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public async Task ActiveTcp_IdentifiesRedis()
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            if (await ReadLineAsync(stream, ct) == "*1")
            {
                await stream.WriteAsync("+PONG\r\n"u8.ToArray(), ct);
            }
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        Assert.Equal("open - Redis", Assert.Single(result).Description);
    }

    [Theory]
    [InlineData("SMTP", false)]
    [InlineData("SMTP", true)]
    [InlineData("FTP", false)]
    [InlineData("FTP", true)]
    public async Task ActiveTcp_IdentifiesGeneric220Greetings(string protocol, bool multiline)
    {
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            var greeting = multiline
                ? "220-Welcome\r\nWelcome to our server\r\n123 other\r\n220 Ready\r\n"
                : "220 server ready\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(greeting), ct);
            var command = await ReadLineAsync(stream, ct);
            if (protocol == "SMTP" && command.StartsWith("EHLO", StringComparison.Ordinal))
            {
                await stream.WriteAsync("250 server\r\n"u8.ToArray(), ct);
                command = await ReadLineAsync(stream, ct);
                if (command.StartsWith("EHLO", StringComparison.Ordinal))
                {
                    await stream.WriteAsync("250 server\r\n"u8.ToArray(), ct);
                }
            }
            else if (protocol == "FTP" && command == "SYST")
            {
                var reply = multiline
                    ? "215-UNIX\r\nAdditional information\r\n215 UNIX Type: L8\r\n"
                    : "215 UNIX Type: L8\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), ct);
                await ReadLineAsync(stream, ct);
                await stream.WriteAsync("500 unsupported\r\n"u8.ToArray(), ct);
            }
            else
            {
                await stream.WriteAsync("500 unknown command\r\n"u8.ToArray(), ct);
            }
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        var found = Assert.Single(result);
        Assert.Equal($"open - {protocol}", found.Description);
        if (protocol == "SMTP") Assert.Contains("SMTP EHLO: 250 server", found.Details!);
    }

    [Theory]
    [InlineData(100)]
    [InlineData(200)]
    [InlineData(300)]
    [InlineData(1000)]
    public async Task ActiveTcp_IdentifiesHttpsWithAnUntrustedCertificate(int timeoutMilliseconds)
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            if ((await ReadLineAsync(ssl, ct)).StartsWith("HEAD ", StringComparison.Ordinal))
            {
                await Task.Delay(30, ct);
                await ssl.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            }
        });

        var result = await ScanAsync(server.Port, "tcp", true, TimeSpan.FromMilliseconds(timeoutMilliseconds));

        var found = Assert.Single(result);
        Assert.Contains("HTTPS (implicit TLS, certificate untrusted:", found.Description);
        Assert.Contains(found.Details!, detail => detail.StartsWith("TLS protocol: Tls", StringComparison.Ordinal));
        Assert.Contains("Certificate subject: CN=localhost", found.Details!);
        Assert.Contains("Certificate issuer: CN=localhost", found.Details!);
        Assert.Contains(found.Details!, detail => detail.StartsWith("Certificate expires (UTC): ", StringComparison.Ordinal));
        Assert.Contains("HTTP status: HTTP/1.1 200 OK", found.Details!);
    }

    [Fact]
    public async Task ActiveTcp_IdentifiesRedisOverTls()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            if (await ReadLineAsync(ssl, ct) == "*1")
            {
                await ssl.WriteAsync("+PONG\r\n"u8.ToArray(), ct);
            }
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        var found = Assert.Single(result);
        Assert.Contains("Redis (implicit TLS, certificate untrusted:", found.Description);
        Assert.Contains("Certificate subject: CN=localhost", found.Details!);
    }

    [Fact]
    public async Task ActiveTcp_ReportsSmtpCapabilitiesOverImplicitTls()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            await ssl.WriteAsync("220 example ESMTP ready\r\n"u8.ToArray(), ct);
            if ((await ReadLineAsync(ssl, ct)).StartsWith("EHLO", StringComparison.Ordinal))
            {
                await ssl.WriteAsync("250-example\r\n250 SIZE 1024\r\n"u8.ToArray(), ct);
            }
        });

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", true));

        Assert.Contains("SMTP (implicit TLS", result.Description);
        Assert.Contains("SMTP EHLO: 250 SIZE 1024", result.Details!);
        Assert.Contains("Certificate subject: CN=localhost", result.Details!);
    }

    [Fact]
    public async Task ActiveTcp_IdentifiesMultilineFtpGreetingOverImplicitTls()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            await ssl.WriteAsync("220-Welcome\r\nWelcome to our server\r\n123 other\r\n220 FTP ready\r\n"u8.ToArray(), ct);
        });

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", true));

        Assert.Contains("FTP (implicit TLS", result.Description);
        Assert.Contains("Banner: 220 FTP ready", result.Details!);
    }

    [Fact]
    public async Task ActiveTcp_GivesTlsGreetingAndSmtpExchangeSeparateTimeouts()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            await Task.Delay(180, ct);
            await ssl.WriteAsync("220 example ESMTP ready\r\n"u8.ToArray(), ct);
            if ((await ReadLineAsync(ssl, ct)).StartsWith("EHLO", StringComparison.Ordinal))
            {
                await Task.Delay(180, ct);
                await ssl.WriteAsync("250 SIZE 1024\r\n"u8.ToArray(), ct);
            }
        });

        var result = Assert.Single(await ScanAsync(server.Port, "tcp", true, TimeSpan.FromMilliseconds(300)));

        Assert.Contains("SMTP (implicit TLS", result.Description);
        Assert.Contains("SMTP EHLO: 250 SIZE 1024", result.Details!);
    }

    [Fact]
    public async Task ActiveTcp_IdentifiesNatsTlsAfterInfo()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            await stream.WriteAsync("INFO {\"server_id\":\"test\",\"tls_required\":true}\r\n"u8.ToArray(), ct);
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        var found = Assert.Single(result);
        Assert.Contains("NATS (TLS after INFO, certificate untrusted:", found.Description);
        Assert.Contains("Certificate subject: CN=localhost", found.Details!);
    }

    [Fact]
    public async Task ActiveTcp_ReportsTlsEvenWhenApplicationProtocolIsUnknown()
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
            await ReadLineAsync(ssl, ct);
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        Assert.Contains("unknown service (implicit TLS, certificate untrusted:", Assert.Single(result).Description);
    }

    [Theory]
    [InlineData("SMTP", "220 example ESMTP ready\r\n", "EHLO", "250-example\r\n250 STARTTLS\r\n", "STARTTLS", "220 Ready\r\n")]
    [InlineData("FTP", "220 example FTP ready\r\n", "AUTH TLS", "234 Ready\r\n", null, null)]
    [InlineData("FTP", "220 example FTP ready\r\n", "AUTH TLS", "234-Starting TLS\r\nAdditional information\r\n234 Ready\r\n", null, null)]
    [InlineData("FTP", "220-Welcome to FTP\r\nWelcome to our server\r\n123 other\r\n220 Ready\r\n", "AUTH TLS", "234-Starting TLS\r\nAdditional information\r\n234 Ready\r\n", null, null)]
    [InlineData("IMAP", "* OK IMAP ready\r\n", "a001 STARTTLS", "* OK notice\r\na001 OK Ready\r\n", null, null)]
    [InlineData("POP3", "+OK POP3 ready\r\n", "STLS", "+OK Ready\r\n", null, null)]
    public async Task ActiveTcp_IdentifiesStartTls(
        string service, string greeting, string firstCommand, string firstReply, string? secondCommand, string? secondReply)
    {
        using var certificate = CreateCertificate();
        await using var server = new TcpTestServer(async (stream, ct) =>
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(greeting), ct);
            if (!(await ReadLineAsync(stream, ct)).StartsWith(firstCommand, StringComparison.OrdinalIgnoreCase)) return;
            await stream.WriteAsync(Encoding.ASCII.GetBytes(firstReply), ct);
            if (secondCommand is not null)
            {
                if (!(await ReadLineAsync(stream, ct)).StartsWith(secondCommand, StringComparison.OrdinalIgnoreCase)) return;
                await stream.WriteAsync(Encoding.ASCII.GetBytes(secondReply!), ct);
            }

            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
            }, ct);
        });

        var result = await ScanAsync(server.Port, "tcp", true);

        var found = Assert.Single(result);
        Assert.Contains($"{service} (STARTTLS, certificate untrusted:", found.Description);
        Assert.Contains("Certificate subject: CN=localhost", found.Details!);
        if (service == "SMTP") Assert.Contains("SMTP EHLO: 250 STARTTLS", found.Details!);
    }

    [Theory]
    [InlineData("DNS")]
    [InlineData("NTP")]
    public async Task ActiveUdp_IdentifiesMatchingResponses(string protocol)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var server = Task.Run(async () =>
        {
            while (true)
            {
                var request = await udp.ReceiveAsync(stop.Token);
                byte[]? response = null;
                if (protocol == "DNS" && request.Buffer.Length == 17)
                {
                    response = (byte[])request.Buffer.Clone();
                    response[2] |= 0x80;
                }
                else if (protocol == "NTP" && request.Buffer.Length == 48)
                {
                    response = new byte[48];
                    response[0] = 0x24;
                    response[1] = 2;
                    request.Buffer.AsSpan(40, 8).CopyTo(response.AsSpan(24, 8));
                }

                if (response is not null) await udp.SendAsync(response, request.RemoteEndPoint, stop.Token);
            }
        });

        try
        {
            var result = await ScanAsync(port, "udp", true);
            var found = Assert.Single(result);
            Assert.Equal(protocol, found.Description);
            if (protocol == "NTP")
            {
                Assert.Contains("NTP version: 4", found.Details!);
                Assert.Contains("NTP stratum: 2", found.Details!);
            }
        }
        finally
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server);
        }
    }

    [Fact]
    public async Task PassiveUdp_IsRejected()
    {
        await Assert.ThrowsAsync<ArgumentException>(() =>
            ServiceDiscovery.ScanAsync(IPAddress.Loopback, [53], "udp", false, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task ActiveUdp_IgnoresUnmatchedResponses()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var server = Task.Run(async () =>
        {
            while (true)
            {
                var request = await udp.ReceiveAsync(stop.Token);
                var response = new byte[48];
                response[0] = 0x24;
                await udp.SendAsync(response, request.RemoteEndPoint, stop.Token);
            }
        });

        try
        {
            var result = await ScanAsync(port, "udp", true);
            Assert.Empty(result);
        }
        finally
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server);
        }
    }

    [Fact]
    public async Task Discovery_PropagatesCancellation()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ServiceDiscovery.ScanAsync(IPAddress.Loopback, [12345], "both", true, TimeSpan.FromSeconds(1), ct: stop.Token));
    }

    private static async Task<List<ServiceResult>> ScanAsync(int port, string transport, bool active, TimeSpan? timeout = null)
    {
        var results = new List<ServiceResult>();
        await ServiceDiscovery.ScanAsync(IPAddress.Loopback, [port], transport, active, timeout ?? TimeSpan.FromSeconds(1),
            new InlineProgress<ServiceResult>(results.Add));
        return results;
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null);
    }

    private static async Task<string> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[1];
        var text = new StringBuilder();
        while (await stream.ReadAsync(buffer, ct) > 0)
        {
            if (buffer[0] == '\n') break;
            text.Append((char)buffer[0]);
        }

        return text.ToString().TrimEnd('\r');
    }

    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }

    private sealed class TcpTestServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly ConcurrentBag<Task> _connections = [];
        private readonly Task _accept;

        public TcpTestServer(Func<Stream, CancellationToken, Task> handle, IPAddress? address = null)
        {
            _listener = new TcpListener(address ?? IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _accept = AcceptAsync(handle);
        }

        public int Port { get; }

        private async Task AcceptAsync(Func<Stream, CancellationToken, Task> handle)
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _connections.Add(HandleAsync(client, handle));
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        }

        private async Task HandleAsync(TcpClient client, Func<Stream, CancellationToken, Task> handle)
        {
            using (client)
            {
                var stream = client.GetStream();
                try { await handle(stream, _stop.Token); }
                catch (Exception ex) when (ex is IOException or AuthenticationException or OperationCanceledException) { }
                try
                {
                    client.Client.Shutdown(SocketShutdown.Send);
                    using var drain = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                    drain.CancelAfter(TimeSpan.FromSeconds(2));
                    var buffer = new byte[256];
                    while (await stream.ReadAsync(buffer.AsMemory(), drain.Token) > 0) { }
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _accept;
            await Task.WhenAll(_connections);
            _listener.Stop();
            _stop.Dispose();
        }
    }
}
