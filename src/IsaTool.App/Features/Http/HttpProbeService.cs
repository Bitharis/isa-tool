using System.Diagnostics;
using System.Net;
using System.Text;

namespace IsaTool.App.Features.Http;

/// <summary>Sends HTTP requests and captures redirects, headers, and a bounded response body.</summary>
public static class HttpProbeService
{
    /// <summary>
    /// The maximum number of redirects allowed.
    /// </summary>
    private const int MaxRedirects = 10;

    /// <summary>
    /// Maximum number of characters to read from an HTTP response body.
    /// </summary>
    private const int MaxBodyChars = 64 * 1024;

    /// <summary>
    /// Sends an HTTP request and returns the observed response chain.
    /// </summary>
    public static async Task<HttpProbeResult> SendAsync(HttpProbeRequest request, CancellationToken ct = default)
    {
        var total = Stopwatch.StartNew();
        var hops = new List<HttpHop>();

        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
        {
            return Failure("Invalid URL (expected http:// or https://).", hops, total.Elapsed);
        }

        using var handler = new SocketsHttpHandler 
        {
            AllowAutoRedirect = false,
        };

        if (request.IgnoreCertificateErrors)
        {
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        }

        using var client = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = request.Timeout ?? TimeSpan.FromSeconds(30),
        };

        var method = new HttpMethod(request.Method.ToUpperInvariant());
        try
        {
            for (var i = 0; i <= MaxRedirects; i++)
            {
                using var message = Build(request, method, uri);
                var hop = Stopwatch.StartNew();
                using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct)
                    .ConfigureAwait(false);
                hops.Add(new HttpHop(uri.ToString(), (int)response.StatusCode,
                    response.ReasonPhrase ?? string.Empty, hop.Elapsed) { ProtocolVersion = response.Version });

                var isRedirect = (int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is not null;
                if (request.FollowRedirects && isRedirect)
                {
                    uri = new Uri(uri, response.Headers.Location!);
                    if ((int)response.StatusCode is 301 or 302 or 303 && method != HttpMethod.Head)
                    {
                        method = HttpMethod.Get;
                    }

                    continue;
                }

                var headers = response.Headers.Concat(response.Content.Headers)
                    .SelectMany(h => h.Value.Select(v => new KeyValuePair<string, string>(h.Key, v)))
                    .ToList();
                var (body, truncated) = await ReadBodyAsync(response, ct).ConfigureAwait(false);
                return new HttpProbeResult(hops, headers, body, truncated, total.Elapsed, null);
            }

            return Failure($"Too many redirects (>{MaxRedirects}).", hops, total.Elapsed);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            var message = ex is TaskCanceledException ? "Request timed out." : ex.InnerException?.Message ?? ex.Message;
            return Failure(message, hops, total.Elapsed);
        }

        
    }

    /// <summary>
    /// Parses newline-separated or semicolon-separated <c>Name: value</c> header entries.
    /// </summary>
    public static IReadOnlyDictionary<string, string> ParseHeaders(string text)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in SplitHeaderEntries(text))
        {
            var line = entry.Trim();
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0)
            {
                result[line[..colon].Trim()] = line[(colon + 1)..].Trim();
            }
        }

        return result;
    }

    private static IEnumerable<string> SplitHeaderEntries(string text)
    {
        var start = 0;
        var commentDepth = 0;
        var quoted = false;
        var escaped = false;

        for (var index = 0; index < text.Length; index++)
        {
            var character = text[index];
            if (character == '\n')
            {
                yield return text[start..index];
                start = index + 1;
                commentDepth = 0;
                quoted = false;
                escaped = false;
            }
            else if (escaped)
            {
                escaped = false;
            }
            else if ((quoted || commentDepth > 0) && character == '\\')
            {
                escaped = true;
            }
            else if (commentDepth > 0)
            {
                if (character == '(') commentDepth++;
                else if (character == ')') commentDepth--;
            }
            else if (character == '"')
            {
                quoted = !quoted;
            }
            else if (!quoted && character == '(')
            {
                commentDepth = 1;
            }
            else if (!quoted && character == ';' && StartsHeader(text.AsSpan(index + 1)))
            {
                yield return text[start..index];
                start = index + 1;
            }
        }

        yield return text[start..];
    }

    private static bool StartsHeader(ReadOnlySpan<char> text)
    {
        var index = 0;
        while (index < text.Length && text[index] is ' ' or '\t') index++;
        var start = index;
        while (index < text.Length && (char.IsAsciiLetterOrDigit(text[index]) ||
               "!#$%&'*+-.^_`|~".Contains(text[index], StringComparison.Ordinal))) index++;
        if (index == start) return false;
        while (index < text.Length && text[index] is ' ' or '\t') index++;
        return index < text.Length && text[index] == ':';
    }

    private static HttpRequestMessage Build(HttpProbeRequest request, HttpMethod method, Uri uri)
    {
        var message = new HttpRequestMessage(method, uri);
        if (uri.Scheme == Uri.UriSchemeHttps &&
            request.Headers?.Any(header =>
                header.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Upgrade", StringComparison.OrdinalIgnoreCase) ||
                (header.Key.Equals("TE", StringComparison.OrdinalIgnoreCase) &&
                 !header.Value.Trim().Equals("trailers", StringComparison.OrdinalIgnoreCase))) != true)
        {
            message.Version = HttpVersion.Version20;
            message.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
        }
        if (!string.IsNullOrEmpty(request.Body) && method != HttpMethod.Get && method != HttpMethod.Head)
        {
            message.Content = new StringContent(request.Body, Encoding.UTF8);
        }

        foreach (var (name, value) in request.Headers ?? new Dictionary<string, string>())
        {
            if (!message.Headers.TryAddWithoutValidation(name, value))
            {
                message.Content?.Headers.TryAddWithoutValidation(name, value);
            }
        }

        return message;
    }

    private static async Task<(string Body, bool Truncated)> ReadBodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var buffer = new char[MaxBodyChars + 1];
        var read = await reader.ReadBlockAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
        return read > MaxBodyChars ? (new string(buffer, 0, MaxBodyChars), true) : (new string(buffer, 0, read), false);
    }

    private static HttpProbeResult Failure(string error, IReadOnlyList<HttpHop> hops, TimeSpan totalElapsed)
    {
        return new HttpProbeResult(hops, [], string.Empty, false, totalElapsed, error);
    }
}
