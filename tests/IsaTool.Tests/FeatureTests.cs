using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using IsaTool.App.Features.Decoders;
using IsaTool.App.Features.Help;
using IsaTool.App.Features.Http;
using IsaTool.App.Features.LogViewer;
using IsaTool.App.Features.PortScan;
using IsaTool.Core.Hosts;
using IsaTool.Core.Settings;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Terminal.Gui.Drawing;

namespace IsaTool.Tests;

/// <summary>Tests shared feature utility behavior.</summary>
public class FeatureTests
{
    [Fact]
    public void ReadOnlyOutput_UsesReadableThemeColors()
    {
        using var view = new HelpView();
        var output = Assert.Single(view.SubViews);
        var normal = new Terminal.Gui.Drawing.Attribute(ColorName16.White, ColorName16.Black);
        var invisible = new Terminal.Gui.Drawing.Attribute(ColorName16.Gray, ColorName16.Gray);
        output.SetScheme(new Scheme { Normal = normal, ReadOnly = invisible });

        var actual = output.GetAttributeForRole(VisualRole.ReadOnly);

        Assert.Equal(normal, actual);
        Assert.NotEqual(actual.Foreground, actual.Background);
    }

    [Fact]
    public void Base64_RoundTrips()
    {
        Assert.Equal("hello", Codecs.Base64Decode(Codecs.Base64Encode("hello")));
    }

    [Fact]
    public void Jwt_DecodesAndReportsExpiry()
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = $"{B64("{\"alg\":\"none\"}")}.{B64("{\"sub\":\"x\",\"exp\":1000}")}.sig";

        var jwt = Codecs.DecodeJwt(token, DateTimeOffset.FromUnixTimeSeconds(2000));

        Assert.True(jwt.Expired);
        Assert.Contains("\"sub\"", jwt.Payload);
    }

    [Fact]
    public void Jwt_RejectsMalformed() => Assert.Throws<FormatException>(() => Codecs.DecodeJwt("abc"));

    [Fact]
    public void ParsePorts_HandlesRangesAndLists()
    {
        Assert.Equal([22, 80, 81, 82], PortScanner.ParsePorts("22, 80-82"));
        Assert.Throws<FormatException>(() => PortScanner.ParsePorts("70000"));
    }

    [Fact]
    public async Task PortScan_FindsOpenLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var open = ((IPEndPoint)listener.LocalEndpoint).Port;

        var results = await PortScanner.ScanAsync("127.0.0.1", [open], TimeSpan.FromSeconds(2), 4);

        Assert.True(Assert.Single(results).Open);
    }

    [Fact]
    public async Task Http_FollowsRedirectsAndCapturesChain()
    {
        using var server = new HttpListener();
        var port = FreePort();
        server.Prefixes.Add($"http://127.0.0.1:{port}/");
        server.Start();
        _ = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var ctx = await server.GetContextAsync();
                if (ctx.Request.Url!.AbsolutePath == "/a")
                {
                    ctx.Response.StatusCode = 302;
                    ctx.Response.RedirectLocation = "/b";
                }
                else
                {
                    await ctx.Response.OutputStream.WriteAsync("done"u8.ToArray());
                }

                ctx.Response.Close();
            }
        });

        var result = await HttpProbeService.SendAsync(new HttpProbeRequest($"http://127.0.0.1:{port}/a"));

        Assert.Null(result.Error);
        Assert.Equal([302, 200], result.Hops.Select(h => h.StatusCode));
        Assert.All(result.Hops, hop => Assert.Equal(HttpVersion.Version11, hop.ProtocolVersion));
        Assert.Equal("done", result.Body);
    }

    [Fact]
    public async Task Http_ReportsInvalidUrl()
    {
        var result = await HttpProbeService.SendAsync(new HttpProbeRequest("nope"));
        Assert.NotNull(result.Error);
    }

    [Theory]
    [InlineData(HttpProtocols.Http1, 1, 1)]
    [InlineData(HttpProtocols.Http2, 2, 0)]
    public async Task Http_ReportsNegotiatedHttpsVersion(HttpProtocols protocols, int major, int minor)
    {
        using var key = RSA.Create(2048);
        var certificateRequest = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        certificateRequest.CertificateExtensions.Add(names.Build());
        using var created = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = protocols;
            listen.UseHttps(certificate);
        }));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync();

        var result = await HttpProbeService.SendAsync(new HttpProbeRequest(Assert.Single(app.Urls), IgnoreCertificateErrors: true));

        Assert.Null(result.Error);
        Assert.Equal(new Version(major, minor), Assert.Single(result.Hops).ProtocolVersion);
        Assert.Equal("ok", result.Body);
    }

    [Fact]
    public async Task Http_PreservesSemicolonsInCustomHeaders()
    {
        using var server = new HttpListener();
        var port = FreePort();
        server.Prefixes.Add($"http://127.0.0.1:{port}/");
        server.Start();
        var received = Task.Run(async () =>
        {
            var context = await server.GetContextAsync();
            var userAgent = context.Request.Headers["User-Agent"];
            var cookie = context.Request.Headers["Cookie"];
            context.Response.Close();
            return (userAgent, cookie);
        });

        var headers = HttpProbeService.ParseHeaders("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0); Cookie: a=1; b=2; Accept: */*");
        var result = await HttpProbeService.SendAsync(new HttpProbeRequest($"http://127.0.0.1:{port}/", Headers: headers));

        Assert.Null(result.Error);
        var (userAgent, cookie) = await received;
        Assert.Equal("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0)", userAgent);
        Assert.Equal("a=1; b=2", cookie);
    }

    [Theory]
    [InlineData("User-Agent: Mozilla/5.0 (Windows NT 10.0; rv:162.0) Firefox/162.0; Accept: */*", "Mozilla/5.0 (Windows NT 10.0; rv:162.0) Firefox/162.0")]
    [InlineData("User-Agent: agent (outer (inner; rv:162) end); Accept: */*", "agent (outer (inner; rv:162) end)")]
    [InlineData("User-Agent: agent (escaped \\); rv:162); Accept: */*", "agent (escaped \\); rv:162)")]
    [InlineData("User-Agent: \"quoted; rv:162\"; Accept: */*", "\"quoted; rv:162\"")]
    [InlineData("User-Agent: \"quoted \\\"; rv:162\"; Accept: */*", "\"quoted \\\"; rv:162\"")]
    public void Http_ParsesHeaderSeparatorsOutsideQuotesAndComments(string input, string expected)
    {
        var headers = HttpProbeService.ParseHeaders(input);

        Assert.Equal(2, headers.Count);
        Assert.Equal(expected, headers["User-Agent"]);
        Assert.Equal("*/*", headers["Accept"]);
        Assert.False(headers.ContainsKey("rv"));
    }

    [Fact]
    public void Http_ParsesNewlinesAndCookies()
    {
        var headers = HttpProbeService.ParseHeaders("Cookie: a=1; b=2\r\nAccept: */*; X-Test: value");

        Assert.Equal(3, headers.Count);
        Assert.Equal("a=1; b=2", headers["Cookie"]);
        Assert.Equal("*/*", headers["Accept"]);
        Assert.Equal("value", headers["X-Test"]);
    }

    [Fact]
    public void LogFilter_SupportsTextRegexAndInvert()
    {
        Assert.True(new LogFilter("error", false).Matches("An ERROR occurred"));
        Assert.True(new LogFilter(@"\d{3}", true).Matches("code 404"));
        Assert.False(new LogFilter("debug", false, invert: true).Matches("debug line"));
    }

    [Fact]
    public async Task LogReader_ReadsTailAndAppended()
    {
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllLinesAsync(path, ["1", "2", "3", "4"]);
            var (tail, offset) = await LogReader.ReadTailAsync(path, 2);
            Assert.Equal(["3", "4"], tail);

            await File.AppendAllLinesAsync(path, ["5"]);
            var (added, _) = await LogReader.ReadAppendedAsync(path, offset);
            Assert.Equal(["5"], added);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("example.com", 443, "example.com", 443)]
    [InlineData("example.com:8443", 443, "example.com", 8443)]
    [InlineData("https://example.com/x", 0, "example.com", 443)]
    [InlineData("[::1]:80", 443, "::1", 80)]
    public void HostTarget_Parses(string input, int defaultPort, string host, int port)
    {
        Assert.True(HostTarget.TryParse(input, defaultPort, out var h, out var p));
        Assert.Equal((host, port), (h, p));
    }

    [Fact]
    public void SettingsStore_RoundTripsAndDefaultsOnMissing()
    {
        var dir = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var store = new SettingsStore(dir);
        Assert.Equal("", store.Load<Sample>("s").Name);
        store.Save("s", new Sample { Name = "x" });
        Assert.Equal("x", store.Load<Sample>("s").Name);
        Directory.Delete(dir, true);
    }

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private sealed class Sample
    {
        public string Name { get; set; } = "";
    }
}
