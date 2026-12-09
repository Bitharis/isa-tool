namespace IsaTool.App.Features.Http;

/// <summary>Describes an HTTP request to send through the probe.</summary>
public sealed record HttpProbeRequest(
    string Url,
    string Method = "GET",
    IReadOnlyDictionary<string, string>? Headers = null,
    string? Body = null,
    bool FollowRedirects = true,
    bool IgnoreCertificateErrors = false,
    TimeSpan? Timeout = null);
