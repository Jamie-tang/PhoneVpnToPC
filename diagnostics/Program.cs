using System.Text.Json.Nodes;
using NetLink;

// Explicit live diagnostic. Never enables TUN or changes routes; never saves credentials.
var source = JsonNode.Parse(File.ReadAllText(args[0]))!.AsObject();
var profile = TunnelConfig.ImportProfile(source.ToJsonString());
var report = Path.GetFullPath(args[1]);
var gate = new object();

void Log(string text)
{
    foreach (var key in new[] { "password", "uuid", "publicKey", "shortId", "host", "peer", "data", "path" })
        if (source[key]?.ToString() is { Length: > 0 } secret)
            text = text.Replace(secret, "[" + key + "]", StringComparison.OrdinalIgnoreCase);
    lock (gate) File.AppendAllText(report, DateTime.Now.ToString("HH:mm:ss ") + text + Environment.NewLine);
}

File.WriteAllText(report, "Live probe: no TUN / no route changes" + Environment.NewLine);
var adapters = NetworkHelper.GetActiveAdapters();
foreach (var a in adapters)
    Log($"Adapter {a.DisplayText} IPv6={a.HasGlobalIpv6} Preferred={a.IsPreferredEgress}");

var chosen = adapters.FirstOrDefault() ?? throw new InvalidOperationException("No active network adapter found.");
var corePath = Path.GetFullPath("release/NetLink-v2.0.0/core/xray.exe");
if (!File.Exists(corePath)) corePath = Path.GetFullPath("release/PhoneVpn-v1.0.3/core/xray.exe");

try
{
    using var session = new TunnelSession(Log, corePath);
    try
    {
        var opts = new BuildOptions
        {
            NetworkInterface = chosen.Name,
            BootstrapDnsServers = chosen.DnsServersIpv4,
            HasGlobalIpv6 = chosen.HasGlobalIpv6,
            SocksPort = 0,
            HttpPort = 0,
            EnableTun = false
        };
        await session.StartAsync(profile.Outbound, opts);
        var tcpMs = await session.ProbeTcpAsync();
        Log($"PASS TCP ({tcpMs} ms) via {chosen.Name} ({profile.TransportSummary})");
        var udpMs = await session.ProbeUdpAsync();
        Log($"PASS UDP DNS ({udpMs} ms) via {chosen.Name} ({profile.TransportSummary})");
    }
    finally { await session.StopAsync(); }
}
catch (Exception e) { Log("FAIL probe: " + e.GetType().Name + " " + e.Message); }
