namespace IsaTool.App.Features.Http;

/// <summary>Represents one HTTP response in a request or redirect chain.</summary>
public sealed record HttpHop(
    string Url,
    int StatusCode,
    string ReasonPhrase,
    TimeSpan TimeToHeaders)
{
    public Version? ProtocolVersion { get; init; }
}
