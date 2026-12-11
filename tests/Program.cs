using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using PhoneVpn;

var output = Path.GetFullPath(args.Length > 0 ? args[0] : "tests/work");
Directory.CreateDirectory(output);
const string valid = "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=tls&type=xhttp&path=%2Ftest%2Bpath&host=example.com&sni=example.com&mode=auto#test";
int passed = 0;
void Assert(bool condition, string name) { if (!condition) throw new Exception(name); passed++; Console.WriteLine("PASS " + name); }
void Reject(Action action, string name) { try { action(); } catch (ArgumentException) { Assert(true, name); return; } throw new Exception("Unexpected acceptance: " + name); }
var node = TunnelConfig.ParseNode(valid);
Assert(node["streamSettings"]!["xhttpSettings"]!["path"]!.ToString() == "/test+path", "Preserve escaped plus/path");
Assert(node["settings"]!["vnext"]![0]!["users"]![0]!["encryption"]!.ToString() == "none", "VLESS authentication imported");
Reject(() => TunnelConfig.ParseNode("https://example.com/sub"), "Subscription URL rejected");
Reject(() => TunnelConfig.ParseNode(valid.Replace("11111111-1111-4111-8111-111111111111", "bad-id")), "Invalid UUID rejected");
Reject(() => TunnelConfig.ParseNode(valid.Replace("type=xhttp", "type=ws")), "Wrong transport rejected");
Reject(() => TunnelConfig.ParseNode(valid.Replace("mode=auto", "mode=auto&ignoredSetting=1")), "Unknown settings not silently dropped");
Reject(() => TunnelConfig.ParseNode(valid.Replace("mode=auto", "mode=auto&type=xhttp")), "Duplicate keys rejected");
Reject(() => TunnelConfig.ParseNode(valid.Replace("mode=auto", "mode=auto&allowInsecure=1")), "Deprecated TLS bypass rejected");
Reject(() => TunnelConfig.Import("{\"outbounds\":[]}"), "Full config not executed as outbound");
var withExtra = TunnelConfig.ParseNode(valid.Replace("mode=auto", "mode=auto&extra=%7B%22noSSEHeader%22%3Atrue%7D"));
Assert(withExtra["streamSettings"]!["xhttpSettings"]!["extra"]!["noSSEHeader"]!.GetValue<bool>(), "xHTTP extra preserved");
var split = (JsonObject)node.DeepClone(); split["streamSettings"]!["xhttpSettings"]!["downloadSettings"] = new JsonObject();
Reject(() => TunnelConfig.ValidateNode(split), "Separate download endpoint cannot bypass phone");
var config = TunnelConfig.Build(node, "172.20.10.1", "WLAN", 17890, true);
Assert(config["outbounds"]!.AsArray().Count == 1 && config["outbounds"]!.AsArray().All(o => o!["protocol"]!.ToString() != "freedom"), "No direct fallback outbound");
Assert(config["outbounds"]![0]!["streamSettings"]!["sockopt"]!["interface"]!.ToString() == "WLAN" && !config.ToJsonString().Contains("dialerProxy"), "VPN binds hotspot interface without nesting through phone proxy");
Assert(config["inbounds"]![1]!["settings"]!["autoSystemWfpBlockLeak"]![0]!.ToString() == "all", "Running tunnel blocks traffic bypass");
Assert(config["inbounds"]![1]!["settings"]!["autoSystemRoutingTable"]!.AsArray().Count == 2, "Capture IPv4 and IPv6");
Assert(node["tag"] == null && node["streamSettings"]!["sockopt"] == null, "Building config does not mutate imported node");
Reject(() => TunnelConfig.Build(node, "8.8.8.8", "WLAN", 17890, false), "Public proxy endpoint rejected");
var native = new JsonObject {
    ["type"] = "VLESS", ["host"] = "example.com", ["port"] = "443", ["tls"] = true,
    ["uuid"] = "22222222-2222-4222-8222-222222222222", ["password"] = "11111111-1111-4111-8111-111111111111",
    ["method"] = "none", ["proto"] = "none", ["obfs"] = "xhttp", ["mode"] = "auto",
    ["path"] = "/native-path", ["obfsParam"] = "cdn.example.com", ["peer"] = "sni.example.com", ["tlsProfile"] = "chrome",
    ["data"] = "https://example.invalid/subscription-metadata", ["publicKey"] = "", ["shortId"] = "" };
var nativeTls = TunnelConfig.Import(native.ToJsonString());
Assert(nativeTls["settings"]!["vnext"]![0]!["users"]![0]!["id"]!.ToString() == native["password"]!.ToString(), "Native password is authentication UUID, not record uuid");
Assert(nativeTls["streamSettings"]!["tlsSettings"]!["serverName"]!.ToString() == "sni.example.com", "Native peer maps to TLS SNI");
Assert(nativeTls["streamSettings"]!["xhttpSettings"]!["host"]!.ToString() == "cdn.example.com" && nativeTls["streamSettings"]!["xhttpSettings"]!["path"]!.ToString() == "/native-path", "Native xHTTP host/path preserved");
Assert(nativeTls["settings"]!["vnext"]![0]!["port"]!.GetValue<int>() == 443, "Native string port converted");
Assert(!nativeTls.ToJsonString().Contains("subscription-metadata"), "Native subscription metadata not used or fetched");
native["publicKey"] = Convert.ToBase64String(Enumerable.Range(0, 32).Select(n => (byte)n).ToArray()).TrimEnd('=').Replace('+','-').Replace('/','_');
native["shortId"] = "0123456789abcdef";
var nativeReality = TunnelConfig.Import(native.ToJsonString());
Assert(nativeReality["streamSettings"]!["security"]!.ToString() == "reality", "Native public key selects REALITY despite TLS toggle");
Assert(nativeReality["streamSettings"]!["realitySettings"]!["password"]!.ToString() == native["publicKey"]!.ToString() && nativeReality["streamSettings"]!["realitySettings"]!["shortId"]!.ToString() == "0123456789abcdef", "REALITY public key and short ID preserved");
Assert(nativeReality["streamSettings"]!["tlsSettings"] == null, "REALITY is not imported as ordinary TLS");
native["password"] = "";
Reject(() => TunnelConfig.Import(native.ToJsonString()), "Missing authentication cannot fall back to record UUID");
var realityUri = TunnelConfig.ParseNode(valid.Replace("security=tls", "security=reality").Replace("mode=auto", "mode=auto&pbk=" + native["publicKey"] + "&sid=0123456789abcdef"));
Assert(realityUri["streamSettings"]!["security"]!.ToString() == "reality", "REALITY URI import remains available");
if (args.Length > 1)
{
    var actualText = File.ReadAllText(args[1]);
    var actualSource = JsonNode.Parse(actualText)!;
    var actualNode = TunnelConfig.Import(actualText);
    Assert(actualNode["settings"]!["vnext"]![0]!["users"]![0]!["id"]!.ToString().Equals(actualSource["password"]!.ToString(), StringComparison.OrdinalIgnoreCase), "User's original file imports correct authentication (values withheld)");
    var checkFolder = Directory.CreateTempSubdirectory("PhoneVpn-import-check-");
    var acl = new System.Security.AccessControl.DirectorySecurity();
    acl.SetAccessRuleProtection(true, false);
    acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User!, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit, System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
    System.IO.FileSystemAclExtensions.SetAccessControl(checkFolder, acl);
    var checkFile = Path.Combine(checkFolder.FullName, "config.json");
    try
    {
        File.WriteAllText(checkFile, TunnelConfig.Build(actualNode, "172.20.10.1", "WLAN", 17890, false).ToJsonString());
        var start = new System.Diagnostics.ProcessStartInfo(Path.GetFullPath("release/PhoneVpn-v1.0.3/core/xray.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "run", "-test", "-c", checkFile }) start.ArgumentList.Add(arg);
        using var process = System.Diagnostics.Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(); await stdout; await stderr;
        Assert(process.ExitCode == 0, "Bundled Xray validates user's converted configuration (no network or route changes)");
    }
    finally { File.Delete(checkFile); checkFolder.Delete(); }
}
File.WriteAllText(Path.Combine(output, "tun-config.json"), config.ToJsonString(TunnelConfig.JsonOptions));
using var rsa = RSA.Create(2048);
var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); san.AddIpAddress(IPAddress.Loopback);
req.CertificateExtensions.Add(san.Build());
using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
File.WriteAllText(Path.Combine(output, "cert.pem"), cert.ExportCertificatePem());
File.WriteAllText(Path.Combine(output, "key.pem"), rsa.ExportPkcs8PrivateKeyPem());
var fixture = (JsonObject)node.DeepClone();
fixture["settings"]!["vnext"]![0]!["address"] = "127.0.0.1";
fixture["settings"]!["vnext"]![0]!["port"] = 18443;
fixture["streamSettings"]!["tlsSettings"] = new JsonObject { ["serverName"] = "localhost", ["fingerprint"] = "chrome", ["pinnedPeerCertSha256"] = Convert.ToHexString(SHA256.HashData(cert.RawData)) };
fixture["streamSettings"]!["xhttpSettings"] = new JsonObject { ["path"] = "/fixture", ["mode"] = "auto" };
var client = TunnelConfig.Build(fixture, "172.20.10.1", "", 17890, false);
// Local fixture has no physical interface binding; production binds the hotspot interface.
client["outbounds"]![0]!["streamSettings"]!.AsObject().Remove("sockopt");
File.WriteAllText(Path.Combine(output, "client.json"), client.ToJsonString(TunnelConfig.JsonOptions));
Console.WriteLine($"{passed} configuration assertions passed; fixture written to {output}");
