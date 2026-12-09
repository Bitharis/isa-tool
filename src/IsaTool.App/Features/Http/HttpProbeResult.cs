namespace IsaTool.App.Features.Http;

/// <summary>Contains the response data collected by an HTTP probe.</summary>
public sealed record HttpProbeResult(
    IReadOnlyList<HttpHop> Hops,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string Body,
    bool BodyTruncated,
    TimeSpan Total,
    string? Error)
{
    /// <summary>Gets the final response hop, if one was received.</summary>
    public HttpHop? Final => Hops.Count > 0 ? Hops[^1] : null;
}
