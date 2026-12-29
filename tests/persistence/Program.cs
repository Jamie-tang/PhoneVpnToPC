using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using NetLink;

if (args.Length == 2 && args[0] == "--child-load")
{
    var loaded = new NodeStore(args[1]).LoadState();
    if (loaded.Nodes.Count != 2) throw new Exception("Expected 2 nodes across process restart.");
    if (loaded.PreferredInterface != "WLAN 3") throw new Exception("PreferredInterface not persisted.");
    if (loaded.Mode != TunnelMode.Tun) throw new Exception("Mode not persisted.");
    if (loaded.GetSelectedNode()?.Name != "Vision-Node") throw new Exception("Selected node not persisted.");
    Console.WriteLine("PASS restart loads multi-node state and settings");
    return;
}

var folder = Directory.CreateTempSubdirectory("NetLink-store-test-");
var file = Path.Combine(folder.FullName, "profiles.dat");
try
{
    var store = new NodeStore(file);
    var empty = store.LoadState();
    if (empty.Nodes.Count != 0) throw new Exception("Missing save must start empty.");

    var p1 = TunnelConfig.ImportProfile("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&security=tls#XHTTP-Node");
    var p2 = TunnelConfig.ImportProfile("vless://22222222-2222-4222-8222-222222222222@vision.example.com:30443?type=tcp&security=reality&flow=xtls-rprx-vision&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567#Vision-Node");
    var state = new AppState
    {
        PreferredInterface = "WLAN 3",
        Mode = TunnelMode.Tun,
        LanBypass = true,
        DisableQuic = true,
        AutoReconnect = true
    };
    var (added, updated) = state.UpsertNodes(new[] { p1, p2 });
    if (added != 2 || updated != 0) throw new Exception("Expected 2 added.");
    var (added2, updated2) = state.UpsertNodes(new[] { p2 });
    if (added2 != 0 || updated2 != 1 || state.Nodes.Count != 2) throw new Exception("Deduplication failed.");

    store.SaveState(state);
    var raw = Encoding.UTF8.GetString(File.ReadAllBytes(file));
    if (raw.Contains("11111111-1111-4111-8111-111111111111") || raw.Contains("example.com"))
        throw new Exception("Credentials saved as plaintext.");
    Console.WriteLine("PASS multi-node round-trip, deduplication, and DPAPI encryption");

    var start = new ProcessStartInfo("dotnet") { UseShellExecute = false };
    foreach (var argument in new[] { typeof(NodeStore).Assembly.Location, "--child-load", file })
        start.ArgumentList.Add(argument);
    using var child = Process.Start(start)!;
    await child.WaitForExitAsync();
    if (child.ExitCode != 0) throw new Exception("Restart test failed.");

    File.WriteAllBytes(file, new byte[] { 1, 2, 3 });
    try { store.LoadState(); throw new Exception("Corrupt save accepted."); }
    catch (CryptographicException) { Console.WriteLine("PASS corrupt save rejected"); }

    store.SaveState(state);
    if (store.LoadState().Nodes.Count != 2) throw new Exception("Save cannot recover corrupt store.");
    if (Directory.GetFiles(folder.FullName, "*.tmp").Length != 0) throw new Exception("Temporary save file leaked.");
    Console.WriteLine("PASS recovery and atomic temp cleanup");
}
finally
{
    if (File.Exists(file)) File.Delete(file);
    folder.Delete();
}
