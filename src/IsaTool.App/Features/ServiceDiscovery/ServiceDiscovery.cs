using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IsaTool.App.Features.ServiceDiscovery;

/// <summary>A service identified on a port, or an open TCP port whose service is unknown.</summary>
public sealed record ServiceResult(int Port, string Transport, string Description);

/// <summary>Counts the conclusive results of a discovery run.</summary>
public sealed record ServiceSummary(int TcpOpen, int UdpIdentified);

/// <summary>Identifies services using bounded, content-based network probes.</summary>
public static class ServiceDiscovery
{
    private const int Concurrency = 64;
    private const int MaxLineLength = 4096;

    /// <summary>Scans the selected ports, reporting open TCP ports and identified UDP services.</summary>
    public static async Task<ServiceSummary> ScanAsync(
        IPAddress address, IReadOnlyList<int> ports, string transport, bool active, TimeSpan timeout,
        IProgress<ServiceResult>? progress = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(ports);
        if (transport is not ("tcp" or "udp" or "both") || (!active && transport != "tcp"))
        {
            throw new ArgumentException("Invalid transport or mode.", nameof(transport));
        }

        if (timeout < TimeSpan.FromMilliseconds(100) || timeout > TimeSpan.FromSeconds(60))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        if (ports.Any(port => port is < 1 or > 65535))
        {
            throw new ArgumentOutOfRangeException(nameof(ports));
        }

        var tcpOpen = 0;
        var udpIdentified = 0;
        await Parallel.ForEachAsync(ports, new ParallelOptions
        {
            MaxDegreeOfParallelism = Concurrency,
            CancellationToken = ct,
        }, async (port, token) =>
        {
            if (transport is "tcp" or "both")
            {
                var result = await ProbeTcpAsync(address, port, active, timeout, token).ConfigureAwait(false);
                if (result is not null)
                {
                    Interlocked.Increment(ref tcpOpen);
                    progress?.Report(result);
                }
            }

            if (transport is "udp" or "both")
            {
                var result = await ProbeUdpAsync(address, port, timeout, token).ConfigureAwait(false);
                if (result is not null)
                {
                    Interlocked.Increment(ref udpIdentified);
                    progress?.Report(result);
                }
            }
        }).ConfigureAwait(false);

        return new ServiceSummary(tcpOpen, udpIdentified);
    }

    private static async Task<ServiceResult?> ProbeTcpAsync(
        IPAddress address, int port, bool active, TimeSpan timeout, CancellationToken ct)
    {
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectTimeout.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, connectTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.TimedOut)
        {
            return null;
        }

        var stream = client.GetStream();
        var bannerTimeout = active ? TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300)) : timeout;
        var banner = await ReadLineWithTimeoutAsync(stream, bannerTimeout, ct).ConfigureAwait(false);
        if (banner?.StartsWith("220-", StringComparison.Ordinal) == true)
        {
            var continuation = await ReadReplyWithTimeoutAsync(stream, "220", bannerTimeout, ct).ConfigureAwait(false);
            banner += "\n" + continuation;
        }

        var service = IdentifyBanner(banner);
        if (!active)
        {
            var natsTls = service == "NATS" && TryNatsInfo(banner, out var advertised) && advertised
                ? " (TLS advertised, not tested)"
                : string.Empty;
            return new ServiceResult(port, "tcp", service is null ? "open - unknown (no recognizable banner)" : $"open - {service}{natsTls}");
        }

        if (service is "SMTP" or "FTP" or "IMAP" or "POP3")
        {
            var upgrade = await TryStartTlsAsync(stream, address, service, timeout, ct).ConfigureAwait(false);
            return new ServiceResult(port, "tcp", $"open - {service}{upgrade}");
        }

        if (service is not null)
        {
            if (service == "NATS" && TryNatsInfo(banner, out var tlsAdvertised) && tlsAdvertised)
            {
                var upgrade = await TryNatsTlsAsync(stream, address, timeout, ct).ConfigureAwait(false);
                return new ServiceResult(port, "tcp", $"open - NATS{upgrade}");
            }

            return new ServiceResult(port, "tcp", $"open - {service}");
        }

        client.Dispose();
        if (banner?.StartsWith("220", StringComparison.Ordinal) == true)
        {
            var greetingService = await ProbeGreetingAsync(address, port, timeout, ct).ConfigureAwait(false);
            if (greetingService is not null)
            {
                return new ServiceResult(port, "tcp", $"open - {greetingService}");
            }
        }

        var http = await ProbeHttpOrRedisAsync(address, port, timeout, ct).ConfigureAwait(false);
        if (http is not null)
        {
            return new ServiceResult(port, "tcp", $"open - {http}");
        }

        var tls = await ProbeTlsAsync(address, port, timeout, ct).ConfigureAwait(false);
        return new ServiceResult(port, "tcp", tls is null ? "open - unknown" : $"open - {tls}");
    }

    private static async Task<string?> ProbeGreetingAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        foreach (var protocol in new[] { "SMTP", "FTP" })
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            using var client = new TcpClient(address.AddressFamily);
            try
            {
                await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
                var stream = client.GetStream();
                var greeting = await ReadReplyAsync(stream, "220", limit.Token).ConfigureAwait(false);
                if (!greeting.StartsWith("220", StringComparison.Ordinal)) continue;
                await WriteAsync(stream, protocol == "SMTP" ? "EHLO isatool.invalid\r\n" : "SYST\r\n", limit.Token).ConfigureAwait(false);
                var reply = await ReadReplyAsync(stream, protocol == "SMTP" ? "250" : "215", limit.Token).ConfigureAwait(false);
                if (!reply.StartsWith(protocol == "SMTP" ? "250" : "215", StringComparison.Ordinal)) continue;
                var upgrade = await TryStartTlsAsync(stream, address, protocol, timeout, ct).ConfigureAwait(false);
                return protocol + upgrade;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (Exception ex) when (ex is SocketException or IOException) { }
        }

        return null;
    }

    private static string? IdentifyBanner(string? line)
    {
        if (line is null) return null;
        if (line.StartsWith("SSH-", StringComparison.Ordinal)) return "SSH";
        if (TryNatsInfo(line, out _)) return "NATS";
        if (line.StartsWith("* OK", StringComparison.OrdinalIgnoreCase)) return "IMAP";
        if (line.StartsWith("+OK", StringComparison.OrdinalIgnoreCase)) return "POP3";
        if (line.StartsWith("220", StringComparison.Ordinal))
        {
            if (line.Contains("SMTP", StringComparison.OrdinalIgnoreCase)) return "SMTP";
            if (line.Contains("FTP", StringComparison.OrdinalIgnoreCase)) return "FTP";
        }

        return null;
    }

    private static bool TryNatsInfo(string? line, out bool tlsAdvertised)
    {
        tlsAdvertised = false;
        if (line?.StartsWith("INFO ", StringComparison.Ordinal) != true) return false;
        try
        {
            using var info = JsonDocument.Parse(line.AsMemory(5));
            var root = info.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("server_id", out var id)
                || id.ValueKind != JsonValueKind.String) return false;
            tlsAdvertised = (root.TryGetProperty("tls_required", out var required) && required.ValueKind == JsonValueKind.True)
                || (root.TryGetProperty("tls_available", out var available) && available.ValueKind == JsonValueKind.True);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static async Task<string> TryNatsTlsAsync(Stream stream, IPAddress address, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(stream, true, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            return $" ({TlsDescription("TLS after INFO", errors)})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return " (TLS probe timed out)"; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException)
        {
            return $" (TLS probe failed: {ex.Message})";
        }
    }

    private static async Task<string?> ProbeHttpOrRedisAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        var http = await ExchangeAsync(address, port, HttpRequest(address), timeout, ct).ConfigureAwait(false);
        if (http?.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) == true) return "HTTP";
        var redis = await ExchangeAsync(address, port, "*1\r\n$4\r\nPING\r\n", timeout, ct).ConfigureAwait(false);
        return IsRedisResponse(redis) ? "Redis" : null;
    }

    private static async Task<string?> ExchangeAsync(IPAddress address, int port, string request, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request), limit.Token).ConfigureAwait(false);
            return await ReadLineAsync(stream, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is SocketException or IOException) { return null; }
    }

    private static async Task<string?> ProbeTlsAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            var security = TlsDescription("implicit TLS", errors);
            try
            {
                var bannerTimeout = TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300));
                var banner = await ReadLineWithTimeoutAsync(ssl, bannerTimeout, limit.Token).ConfigureAwait(false);
                var service = IdentifyBanner(banner);
                if (service is not null) return $"{service} ({security})";

                await WriteAsync(ssl, HttpRequest(address), limit.Token).ConfigureAwait(false);
                var response = await ReadLineAsync(ssl, limit.Token).ConfigureAwait(false);
                if (response?.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) == true) return $"HTTPS ({security})";
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (IOException) { }

            var redisErrors = await ProbeTlsRedisAsync(address, port, timeout, ct).ConfigureAwait(false);
            if (redisErrors is { } redisCertificateErrors)
            {
                return $"Redis ({TlsDescription("implicit TLS", redisCertificateErrors)})";
            }

            return $"unknown service ({security})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }

    private static async Task<SslPolicyErrors?> ProbeTlsRedisAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            await WriteAsync(ssl, "*1\r\n$4\r\nPING\r\n", limit.Token).ConfigureAwait(false);
            return IsRedisResponse(await ReadLineAsync(ssl, limit.Token).ConfigureAwait(false)) ? errors : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }

    private static bool IsRedisResponse(string? response) =>
        response == "+PONG" || response?.StartsWith("-NOAUTH ", StringComparison.Ordinal) == true;

    private static string HttpRequest(IPAddress address) =>
        $"HEAD / HTTP/1.0\r\nHost: {(address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString())}\r\n\r\n";

    private static async Task<string> TryStartTlsAsync(
        Stream stream, IPAddress address, string service, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            string command;
            string success;
            switch (service)
            {
                case "SMTP":
                    await WriteAsync(stream, "EHLO isatool.invalid\r\n", limit.Token).ConfigureAwait(false);
                    var capabilities = await ReadReplyAsync(stream, "250", limit.Token).ConfigureAwait(false);
                    if (!capabilities.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase)) return string.Empty;
                    command = "STARTTLS\r\n"; success = "220"; break;
                case "FTP":
                    command = "AUTH TLS\r\n"; success = "234"; break;
                case "IMAP":
                    command = "a001 STARTTLS\r\n"; success = "a001 OK"; break;
                default:
                    command = "STLS\r\n"; success = "+OK"; break;
            }

            await WriteAsync(stream, command, limit.Token).ConfigureAwait(false);
            var reply = service == "IMAP"
                ? await ReadTaggedReplyAsync(stream, "a001 ", limit.Token).ConfigureAwait(false)
                : await ReadLineAsync(stream, limit.Token).ConfigureAwait(false);
            if (reply?.StartsWith(success, StringComparison.OrdinalIgnoreCase) != true) return string.Empty;

            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(stream, true, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            return $" ({TlsDescription("STARTTLS", errors)})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return " (TLS probe timed out)"; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException)
        {
            return $" (TLS probe failed: {ex.Message})";
        }
    }

    private static string TlsDescription(string mode, SslPolicyErrors errors) =>
        errors == SslPolicyErrors.None ? $"{mode}, certificate valid" : $"{mode}, certificate untrusted: {errors}";

    private static async Task<string> ReadReplyAsync(Stream stream, string code, CancellationToken ct)
    {
        var reply = new StringBuilder();
        for (var i = 0; i < 100; i++)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is null) break;
            reply.AppendLine(line);
            if (!line.StartsWith(code + "-", StringComparison.Ordinal)) break;
        }

        return reply.ToString();
    }

    private static async Task<string?> ReadTaggedReplyAsync(Stream stream, string tag, CancellationToken ct)
    {
        for (var i = 0; i < 100; i++)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is null || line.StartsWith(tag, StringComparison.OrdinalIgnoreCase)) return line;
        }

        return null;
    }

    private static Task WriteAsync(Stream stream, string data, CancellationToken ct) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(data), ct).AsTask();

    private static async Task<string?> ReadLineWithTimeoutAsync(Stream stream, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try { return await ReadLineAsync(stream, limit.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (IOException) { return null; }
    }

    private static async Task<string> ReadReplyWithTimeoutAsync(Stream stream, string code, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try { return await ReadReplyAsync(stream, code, limit.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return string.Empty; }
        catch (IOException) { return string.Empty; }
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new byte[MaxLineLength];
        var count = 0;
        while (count < bytes.Length)
        {
            var read = await stream.ReadAsync(bytes.AsMemory(count, 1), ct).ConfigureAwait(false);
            if (read == 0) break;
            if (bytes[count++] == '\n') break;
        }

        return count == 0 ? null : Encoding.ASCII.GetString(bytes, 0, count).TrimEnd('\r', '\n');
    }

    private static async Task<ServiceResult?> ProbeUdpAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken ct)
    {
        var dns = new byte[] { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1 };
        RandomNumberGenerator.Fill(dns.AsSpan(0, 2));
        var response = await ExchangeUdpAsync(address, port, dns, timeout, ct).ConfigureAwait(false);
        if (response is { Length: >= 12 } && response[0] == dns[0] && response[1] == dns[1] && (response[2] & 0x80) != 0)
        {
            return new ServiceResult(port, "udp", "DNS");
        }

        var ntp = new byte[48];
        ntp[0] = 0x23;
        RandomNumberGenerator.Fill(ntp.AsSpan(40, 8));
        response = await ExchangeUdpAsync(address, port, ntp, timeout, ct).ConfigureAwait(false);
        if (response is { Length: >= 48 } && (response[0] & 7) == 4 && ((response[0] >> 3) & 7) is 3 or 4
            && response.AsSpan(24, 8).SequenceEqual(ntp.AsSpan(40, 8)))
        {
            return new ServiceResult(port, "udp", "NTP");
        }

        return null;
    }

    private static async Task<byte[]?> ExchangeUdpAsync(
        IPAddress address, int port, byte[] request, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new UdpClient(address.AddressFamily);
        client.Connect(address, port);
        try
        {
            await client.SendAsync(request, limit.Token).ConfigureAwait(false);
            var result = await client.ReceiveAsync(limit.Token).ConfigureAwait(false);
            return result.Buffer;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.TimedOut)
        {
            return null;
        }
    }
}
