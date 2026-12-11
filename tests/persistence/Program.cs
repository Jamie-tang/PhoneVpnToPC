using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using PhoneVpn;

if (args.Length == 2 && args[0] == "--save-config")
{
    var configuration = JsonNode.Parse(File.ReadAllText(args[1]))!;
    var outbound = configuration["outbounds"]!.AsArray().Single(n => n?["protocol"]?.ToString() == "vless")!;
    var normalized = TunnelConfig.Import(outbound.ToJsonString());
    var store = new NodeStore(); store.Save(normalized);
    if (!JsonNode.DeepEquals(normalized, store.Load())) throw new Exception("Saved active node differs.");
    Console.WriteLine("PASS active node encrypted and saved (credentials withheld)"); return;
}
if (args.Length == 2 && args[0] == "--child-load")
{
    var loaded = new NodeStore(args[1]).Load();
    if (loaded?["settings"]?["vnext"]?[0]?["address"]?.ToString() != "updated.example.com") throw new Exception("Cross-process restore failed.");
    Console.WriteLine("PASS restart loads last saved node"); return;
}
var folder = Directory.CreateTempSubdirectory("PhoneVpn-store-test-");
var file = Path.Combine(folder.FullName, "node.dat");
try
{
    var store = new NodeStore(file);
    if (store.Load() != null) throw new Exception("Missing save must not load a node.");
    var node = TunnelConfig.ParseNode("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&security=tls");
    store.Save(node);
    if (!JsonNode.DeepEquals(node, store.Load())) throw new Exception("Round trip changed node.");
    var bytes = File.ReadAllBytes(file);
    if (Encoding.UTF8.GetString(bytes).Contains("11111111-1111-4111-8111-111111111111") || Encoding.UTF8.GetString(bytes).Contains("example.com")) throw new Exception("Credentials saved as plaintext.");
    Console.WriteLine("PASS node round-trip and encrypted file");
    node["settings"]!["vnext"]![0]!["address"] = "updated.example.com";
    store.Save(node);
    var start = new ProcessStartInfo("dotnet") { UseShellExecute = false };
    foreach (var argument in new[] { typeof(NodeStore).Assembly.Location, "--child-load", file }) start.ArgumentList.Add(argument);
    using var child = Process.Start(start)!; await child.WaitForExitAsync();
    if (child.ExitCode != 0) throw new Exception("Restart test failed.");
    File.WriteAllBytes(file, new byte[] { 1, 2, 3 });
    try { store.Load(); throw new Exception("Corrupt save accepted."); }
    catch (CryptographicException) { Console.WriteLine("PASS corrupt save rejected"); }
    store.Save(node);
    if (!JsonNode.DeepEquals(node, store.Load())) throw new Exception("Import cannot replace corrupt save.");
    if (Directory.GetFiles(folder.FullName, "*.tmp").Length != 0) throw new Exception("Temporary save not cleaned.");
    Console.WriteLine("PASS reimport replaces corrupt save; no temporary files remain");
}
finally { File.Delete(file); folder.Delete(); }
