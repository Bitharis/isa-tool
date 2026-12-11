using System.Net;
using IsaTool.App.Features.PortScan;
using IsaTool.App.Shell;

namespace IsaTool.App.Features.ServiceDiscovery;

/// <summary>Provides an interface for identifying services on TCP and UDP ports.</summary>
public sealed class ServiceDiscoveryView : FeatureView
{
    public ServiceDiscoveryView()
    {
        var host = AddField("IP address", "127.0.0.1");
        var ports = AddField("Ports", "21-25,53,80,110,143,443,4222,6379");
        var transport = AddField("Transport", "tcp");
        var mode = AddField("Mode", "passive");
        var timeout = AddField("Timeout (ms)", "1000");
        AddButton("Discover", async ct =>
        {
            if (!IPAddress.TryParse(host.Text.Trim(), out var address))
            {
                SetOutput("Enter a valid IPv4 or IPv6 address.");
                return;
            }

            IReadOnlyList<int> portList;
            try
            {
                portList = PortScanner.ParsePorts(ports.Text);
            }
            catch (FormatException ex)
            {
                SetOutput(ex.Message);
                return;
            }

            if (portList.Count == 0)
            {
                SetOutput("Enter at least one port.");
                return;
            }

            var selectedTransport = transport.Text.Trim().ToLowerInvariant();
            var selectedMode = mode.Text.Trim().ToLowerInvariant();
            if (selectedTransport is not ("tcp" or "udp" or "both") || selectedMode is not ("active" or "passive"))
            {
                SetOutput("Transport must be tcp, udp or both; mode must be active or passive.");
                return;
            }

            if (selectedMode == "passive" && selectedTransport != "tcp")
            {
                SetOutput("Passive discovery supports TCP only. Select active mode for UDP.");
                return;
            }

            if (!int.TryParse(timeout.Text, out var milliseconds) || milliseconds is < 100 or > 60000)
            {
                SetOutput("Timeout must be between 100 and 60000 milliseconds.");
                return;
            }

            SetOutput($"Discovering {portList.Count} port(s) on {address} ({selectedTransport}, {selectedMode}).\n");
            var progress = new Progress<ServiceResult>(result =>
            {
                var details = result.Details is { Count: > 0 }
                    ? string.Concat(result.Details.Select(detail => $"          {detail}\n"))
                    : string.Empty;
                AppendOutput($"{result.Port,5}/{result.Transport} {result.Description}\n{details}");
            });
            var summary = await ServiceDiscovery.ScanAsync(address, portList, selectedTransport,
                selectedMode == "active", TimeSpan.FromMilliseconds(milliseconds), progress, ct);
            AppendOutput($"Done. {summary.TcpOpen} TCP port(s) open; {summary.UdpIdentified} UDP service(s) identified.\n");
            if (selectedTransport != "tcp")
            {
                AppendOutput("UDP ports without a recognized response are inconclusive, not necessarily closed.\n");
            }
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Service discovery";
}
