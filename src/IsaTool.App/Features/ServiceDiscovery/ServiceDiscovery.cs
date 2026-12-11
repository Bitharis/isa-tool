using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace IsaTool.App.Features.ServiceDiscovery;

/// <summary>A service identified on a port, or an open TCP port whose service is unknown.</summary>
public sealed record ServiceResult(int Port, string Transport, string Description, IReadOnlyList<string>? Details = null);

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
        catch (SocketException)
        {
            return null;
        }

        var stream = client.GetStream();
        var details = new List<string>();
        var bannerTimeout = active ? TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300)) : timeout;
        var banner = await ReadLineWithTimeoutAsync(stream, bannerTimeout, ct).ConfigureAwait(false);
        if (banner?.StartsWith("220-", StringComparison.Ordinal) == true)
        {
            var continuation = await ReadReplyWithTimeoutAsync(stream, "220", bannerTimeout, ct).ConfigureAwait(false);
            banner += "\n" + continuation;
        }

        var service = IdentifyBanner(banner);
        AddBannerDetails(banner, service, details);
        if (!active)
        {
            var natsTls = service == "NATS" && TryNatsInfo(banner, out var advertised) && advertised
                ? " (TLS advertised, not tested)"
                : string.Empty;
            return new ServiceResult(port, "tcp", service is null ? "open - unknown (no recognizable banner)" : $"open - {service}{natsTls}", details);
        }

        if (service is "SMTP" or "FTP" or "IMAP" or "POP3")
        {
            var upgrade = await TryStartTlsAsync(stream, address, service, details, timeout, ct).ConfigureAwait(false);
            return new ServiceResult(port, "tcp", $"open - {service}{upgrade}", details);
        }

        if (service is not null)
        {
            if (service == "NATS" && TryNatsInfo(banner, out var tlsAdvertised) && tlsAdvertised)
            {
                var upgrade = await TryNatsTlsAsync(stream, address, details, timeout, ct).ConfigureAwait(false);
                return new ServiceResult(port, "tcp", $"open - NATS{upgrade}", details);
            }

            return new ServiceResult(port, "tcp", $"open - {service}", details);
        }

        client.Dispose();
        if (banner?.StartsWith("220", StringComparison.Ordinal) == true)
        {
            var greetingService = await ProbeGreetingAsync(address, port, details, timeout, ct).ConfigureAwait(false);
            if (greetingService is not null)
            {
                return new ServiceResult(port, "tcp", $"open - {greetingService}", details);
            }
        }

        var tls = await ProbeTlsAsync(address, port, details, timeout, ct).ConfigureAwait(false);
        if (tls is not null)
        {
            return new ServiceResult(port, "tcp", $"open - {tls}", details);
        }

        var http = await ProbeHttpOrRedisAsync(address, port, details, timeout, ct).ConfigureAwait(false);
        return new ServiceResult(port, "tcp", http is null ? "open - unknown" : $"open - {http}", details);
    }

    private static async Task<string?> ProbeGreetingAsync(IPAddress address, int port, List<string> details, TimeSpan timeout, CancellationToken ct)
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
                var upgrade = await TryStartTlsAsync(stream, address, protocol, details, timeout, ct).ConfigureAwait(false);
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

    private static void AddBannerDetails(string? banner, string? service, List<string> details)
    {
        if (banner is null) return;
        if (service == "NATS")
        {
            using var info = JsonDocument.Parse(banner.AsMemory(5));
            foreach (var (property, label) in new[] { ("server_name", "NATS server"), ("version", "NATS version") })
            {
                if (info.RootElement.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String)
                {
                    AddDetail(details, label, value.GetString() ?? string.Empty);
                }
            }

            return;
        }

        foreach (var line in banner.Split('\n', StringSplitOptions.RemoveEmptyEntries).Take(10))
        {
            AddDetail(details, "Banner", line.TrimEnd('\r'));
        }
    }

    private static void AddDetail(List<string> details, string label, string value)
    {
        var sanitized = new string(value.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)
            .Take(512).ToArray());
        if (sanitized.Length > 0) details.Add($"{label}: {sanitized}");
    }

    private static void AddTlsDetails(SslStream ssl, List<string> details)
    {
        AddDetail(details, "TLS protocol", ssl.SslProtocol.ToString());
        if (ssl.RemoteCertificate is null)
        {
            details.Add("TLS certificate: unavailable");
            return;
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
            AddDetail(details, "Certificate subject", certificate.Subject);
            AddDetail(details, "Certificate issuer", certificate.Issuer);
            AddDetail(details, "Certificate expires (UTC)", certificate.NotAfter.ToUniversalTime().ToString("u"));
        }
        catch (CryptographicException ex)
        {
            AddDetail(details, "Certificate details unavailable", ex.Message);
        }
    }

    private static async Task<string> TryNatsTlsAsync(Stream stream, IPAddress address, List<string> details, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(stream, true, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            AddTlsDetails(ssl, details);
            return $" ({TlsDescription("TLS after INFO", errors)})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return " (TLS probe timed out)"; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException)
        {
            return $" (TLS probe failed: {ex.Message})";
        }
    }

    private static async Task<string?> ProbeHttpOrRedisAsync(IPAddress address, int port, List<string> details, TimeSpan timeout, CancellationToken ct)
    {
        if (await ProbeHttpAsync(address, port, details, timeout, ct).ConfigureAwait(false)) return "HTTP";
        var redis = await ExchangeAsync(address, port, "*1\r\n$4\r\nPING\r\n", timeout, ct).ConfigureAwait(false);
        return IsRedisResponse(redis) ? "Redis" : null;
    }

    private static async Task<bool> ProbeHttpAsync(IPAddress address, int port, List<string> details, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            await WriteAsync(stream, HttpRequest(address), limit.Token).ConfigureAwait(false);
            return await ReadHttpResponseAsync(stream, details, limit.Token, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return false; }
        catch (Exception ex) when (ex is SocketException or IOException) { return false; }
    }

    private static async Task<bool> ReadHttpResponseAsync(Stream stream, List<string> details, CancellationToken limit, CancellationToken ct)
    {
        var status = await ReadLineAsync(stream, limit).ConfigureAwait(false);
        if (status?.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) != true) return false;
        AddDetail(details, "HTTP status", status);
        try
        {
            for (var i = 0; i < 64; i++)
            {
                var line = await ReadLineAsync(stream, limit).ConfigureAwait(false);
                if (line is null)
                {
                    details.Add("HTTP headers: incomplete (connection closed)");
                    return true;
                }

                if (line.Length == 0) return true;
                var colon = line.IndexOf(':', StringComparison.Ordinal);
                if (colon <= 0) continue;
                var name = line[..colon];
                if (name.Equals("Server", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Date", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("X-Powered-By", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Via", StringComparison.OrdinalIgnoreCase))
                {
                    AddDetail(details, "HTTP " + name, line[(colon + 1)..].Trim());
                }
            }

            details.Add("HTTP headers: truncated after 64 lines");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            details.Add("HTTP headers: incomplete (timeout)");
        }
        catch (IOException)
        {
            details.Add("HTTP headers: incomplete (connection error)");
        }

        return true;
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

    private static async Task<string?> ProbeTlsAsync(IPAddress address, int port, List<string> details, TimeSpan timeout, CancellationToken ct)
    {
        using var handshakeLimit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        handshakeLimit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, handshakeLimit.Token).ConfigureAwait(false);
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, handshakeLimit.Token).ConfigureAwait(false);
            var security = TlsDescription("implicit TLS", errors);
            var tlsDetails = new List<string>();
            AddTlsDetails(ssl, tlsDetails);
            try
            {
                var bannerTimeout = TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300));
                var banner = await ReadLineWithTimeoutAsync(ssl, bannerTimeout, ct).ConfigureAwait(false);
                if (banner?.StartsWith("220-", StringComparison.Ordinal) == true)
                {
                    var continuation = await ReadReplyWithTimeoutAsync(ssl, "220", bannerTimeout, ct).ConfigureAwait(false);
                    banner += "\n" + continuation;
                }
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(timeout);
                var service = IdentifyBanner(banner);
                if (service is not null)
                {
                    details.AddRange(tlsDetails);
                    AddBannerDetails(banner, service, details);
                    if (service == "SMTP")
                    {
                        try
                        {
                            await ReadSmtpCapabilitiesAsync(ssl, details, limit.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        {
                            details.Add("SMTP EHLO: incomplete (timeout)");
                        }
                        catch (IOException)
                        {
                            details.Add("SMTP EHLO: incomplete (connection error)");
                        }
                    }

                    return $"{service} ({security})";
                }

                await WriteAsync(ssl, HttpRequest(address), limit.Token).ConfigureAwait(false);
                if (await ReadHttpResponseAsync(ssl, details, limit.Token, ct).ConfigureAwait(false))
                {
                    details.AddRange(tlsDetails);
                    return $"HTTPS ({security})";
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (IOException) { }

            var redisErrors = await ProbeTlsRedisAsync(address, port, details, timeout, ct).ConfigureAwait(false);
            if (redisErrors is { } redisCertificateErrors)
            {
                return $"Redis ({TlsDescription("implicit TLS", redisCertificateErrors)})";
            }

            details.AddRange(tlsDetails);
            return $"unknown service ({security})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }

    private static async Task<SslPolicyErrors?> ProbeTlsRedisAsync(IPAddress address, int port, List<string> details, TimeSpan timeout, CancellationToken ct)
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
            if (!IsRedisResponse(await ReadLineAsync(ssl, limit.Token).ConfigureAwait(false))) return null;
            AddTlsDetails(ssl, details);
            return errors;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }

    private static bool IsRedisResponse(string? response) =>
        response == "+PONG" || response?.StartsWith("-NOAUTH ", StringComparison.Ordinal) == true;

    private static string HttpRequest(IPAddress address) =>
        $"HEAD / HTTP/1.0\r\nHost: {(address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString())}\r\n\r\n";

    private static async Task<string> TryStartTlsAsync(
        Stream stream, IPAddress address, string service, List<string> details, TimeSpan timeout, CancellationToken ct)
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
                    var capabilities = await ReadSmtpCapabilitiesAsync(stream, details, limit.Token).ConfigureAwait(false);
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
            var reply = service switch
            {
                "IMAP" => await ReadTaggedReplyAsync(stream, "a001 ", limit.Token).ConfigureAwait(false),
                "SMTP" or "FTP" => await ReadReplyAsync(stream, success, limit.Token).ConfigureAwait(false),
                _ => await ReadLineAsync(stream, limit.Token).ConfigureAwait(false),
            };
            if (reply?.StartsWith(success, StringComparison.OrdinalIgnoreCase) != true) return string.Empty;

            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(stream, true, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            AddTlsDetails(ssl, details);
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

    private static async Task<string> ReadSmtpCapabilitiesAsync(Stream stream, List<string> details, CancellationToken ct)
    {
        await WriteAsync(stream, "EHLO isatool.invalid\r\n", ct).ConfigureAwait(false);
        var capabilities = await ReadReplyAsync(stream, "250", ct).ConfigureAwait(false);
        foreach (var line in capabilities.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("250", StringComparison.Ordinal)) AddDetail(details, "SMTP EHLO", line.TrimEnd('\r'));
        }

        return capabilities;
    }

    private static async Task<string> ReadReplyAsync(Stream stream, string code, CancellationToken ct, bool multiline = false)
    {
        var reply = new StringBuilder();
        for (var i = 0; i < 100; i++)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is null) break;
            reply.AppendLine(line);
            if (multiline)
            {
                if (line.StartsWith(code + " ", StringComparison.Ordinal)) break;
            }
            else if (line.StartsWith(code + "-", StringComparison.Ordinal))
            {
                multiline = true;
            }
            else break;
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
        try { return await ReadReplyAsync(stream, code, limit.Token, multiline: true).ConfigureAwait(false); }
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
            return new ServiceResult(port, "udp", "NTP",
                [$"NTP version: {(response[0] >> 3) & 7}",
                    $"NTP stratum: {response[1]}{(response[1] == 0 ? " (unspecified or invalid)" : string.Empty)}"]);
        }

        return null;
    }

    private static async Task<byte[]?> ExchangeUdpAsync(
        IPAddress address, int port, byte[] request, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        using var client = new UdpClient(address.AddressFamily);
        try
        {
            client.Connect(address, port);
            await client.SendAsync(request, limit.Token).ConfigureAwait(false);
            var result = await client.ReceiveAsync(limit.Token).ConfigureAwait(false);
            return result.Buffer;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException)
        {
            return null;
        }
    }
}
