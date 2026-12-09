using System.Text;
using IsaTool.App.Shell;

namespace IsaTool.App.Features.Http;

/// <summary>Provides the interactive interface for sending HTTP requests.</summary>
public sealed class HttpView : FeatureView
{
    public HttpView()
    {
        var url = AddField("URL", "https://");
        var method = AddField("Method", "GET");
        var headers = AddField("Headers", "Accept: */*");
        var body = AddField("Body");
        AddButton("Send", async ct =>
        {
            SetOutput("Sending...");
            var request = new HttpProbeRequest(
                url.Text,
                method.Text.Trim(),
                HttpProbeService.ParseHeaders(headers.Text),
                body.Text);
            SetOutput(Format(await HttpProbeService.SendAsync(request, ct)));
        });
        AddButtonSameRow("Send (ignore TLS errors)", async ct =>
        {
            SetOutput("Sending...");
            var request = new HttpProbeRequest(url.Text, method.Text.Trim(),
                HttpProbeService.ParseHeaders(headers.Text), body.Text, IgnoreCertificateErrors: true);
            var result = await HttpProbeService.SendAsync(request, ct);
            SetOutput(Format(result));
        });
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "HTTP client";

    private static string Format(HttpProbeResult r)
    {
        var sb = new StringBuilder();
        foreach (var hop in r.Hops)
        {
            sb.AppendLine($"{hop.StatusCode} {hop.ReasonPhrase,-20} {hop.TimeToHeaders.TotalMilliseconds,7:F0} ms  HTTP/{hop.ProtocolVersion}  {hop.Url}");
        }

        if (r.Error is not null)
        {
            sb.AppendLine($"ERROR: {r.Error}");
        }

        if (r.Final?.StatusCode is 403 or 429)
        {
            sb.AppendLine("The website refused or limited this request. It may require a browser, a login, or a security check.");
            sb.AppendLine("Compare the request using the intercepting proxy, or contact the website owner.");
            sb.AppendLine();
        }

        sb.AppendLine($"Total: {r.Total.TotalMilliseconds:F0} ms").AppendLine();
        foreach (var (name, value) in r.Headers)
        {
            sb.AppendLine($"{name}: {value}");
        }

        sb.AppendLine().Append(r.Body);
        if (r.BodyTruncated)
        {
            sb.AppendLine().Append("[body truncated]");
        }

        return sb.ToString();
    }
}
