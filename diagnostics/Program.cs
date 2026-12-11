using System.Text.Json.Nodes;
using PhoneVpn;

// Explicit live diagnostic. Never enables TUN or changes routes; never saves credentials.
var source = JsonNode.Parse(File.ReadAllText(args[0]))!.AsObject();
var imported = TunnelConfig.Import(source.ToJsonString());
var report = Path.GetFullPath(args[1]);
var gate = new object();
void Log(string text)
{
    foreach (var key in new[] { "password", "uuid", "publicKey", "shortId", "host", "peer", "data", "path" })
        if (source[key]?.ToString() is { Length: > 0 } secret) text = text.Replace(secret, "[" + key + "]", StringComparison.OrdinalIgnoreCase);
    lock (gate) File.AppendAllText(report, DateTime.Now.ToString("HH:mm:ss ") + text + Environment.NewLine);
}
File.WriteAllText(report, "Live probe: no TUN / no route changes" + Environment.NewLine);
foreach (var network in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
    Log("Interface " + network.Name + " " + network.OperationalStatus + " " + string.Join(",", network.GetIPProperties().UnicastAddresses.Select(a => a.Address.ToString() + "/" + a.PrefixLength)));
try
{
    using var session = new TunnelSession(Log, Path.GetFullPath("release/PhoneVpn-v1.0.3/core/xray.exe"));
    try
    {
        await session.Start(imported, "172.20.10.1", false);
        await session.ProbeTcp(); Log("PASS production session TCP over hotspot / same VPN node");
        await session.ProbeUdp(); Log("PASS production session UDP DNS over hotspot / same VPN node");
    }
    finally { await session.Stop(); }
}
catch (Exception e) { Log("FAIL production session: " + e.GetType().Name + " " + e.Message); }
