using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using NetLink;

var output = Path.GetFullPath(args.Length > 0 ? args[0] : "tests/work");
Directory.CreateDirectory(output);

const string validXhttp = "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=tls&type=xhttp&path=%2Ftest%2Bpath&host=example.com&sni=example.com&mode=auto#test-xhttp";
const string validVision = "vless://11111111-1111-4111-8111-111111111111@example.com:30443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567#vision-node";
const string validWs = "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#ws-node";
const string validGrpc = "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=tls&type=grpc&serviceName=mygrpc&sni=example.com#grpc-node";
const string validTrojan = "trojan://secretpass@example.com:443?security=tls&sni=example.com&type=tcp#trojan-node";
var validVmessJson = "{\"v\":\"2\",\"ps\":\"vmess-node\",\"add\":\"example.com\",\"port\":\"443\",\"id\":\"11111111-1111-4111-8111-111111111111\",\"scy\":\"auto\",\"net\":\"ws\",\"host\":\"cdn.example.com\",\"path\":\"/vm\",\"tls\":\"tls\",\"sni\":\"cdn.example.com\"}";
var validVmess = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(validVmessJson));
var validSs = "ss://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:mypass")) + "@example.com:8388#ss-node";

int passed = 0;
void Assert(bool condition, string name) { if (!condition) throw new Exception("FAIL: " + name); passed++; Console.WriteLine("PASS " + name); }
void Reject(Action action, string name) { try { action(); } catch (ArgumentException) { Assert(true, name); return; } throw new Exception("Unexpected acceptance: " + name); }

// 1. VLESS xHTTP + Vision + WS + gRPC + Trojan + VMess + SS parsing
var xhttpProfile = TunnelConfig.ImportProfile(validXhttp);
var node = xhttpProfile.Outbound;
Assert(xhttpProfile.Name == "test-xhttp", "URI remark parsed");
Assert(node["streamSettings"]!["xhttpSettings"]!["path"]!.ToString() == "/test+path", "Preserve escaped plus/path");
Assert(node["settings"]!["vnext"]![0]!["users"]![0]!["encryption"]!.ToString() == "none", "VLESS authentication imported");

var visionProfile = TunnelConfig.ImportProfile(validVision);
Assert(visionProfile.Name == "vision-node", "Vision URI remark parsed");
Assert(visionProfile.Outbound["settings"]!["vnext"]![0]!["users"]![0]!["flow"]!.ToString() == "xtls-rprx-vision", "Vision flow parsed");
Assert(visionProfile.Outbound["streamSettings"]!["network"]!.ToString() == "tcp", "Vision TCP network parsed");
Assert(visionProfile.Outbound["streamSettings"]!["security"]!.ToString() == "reality", "Vision REALITY security parsed");

var wsProfile = TunnelConfig.ImportProfile(validWs);
Assert(wsProfile.Outbound["streamSettings"]!["network"]!.ToString() == "ws" && wsProfile.Outbound["streamSettings"]!["wsSettings"]!["path"]!.ToString() == "/ws", "WebSocket URI parsed");

var grpcProfile = TunnelConfig.ImportProfile(validGrpc);
Assert(grpcProfile.Outbound["streamSettings"]!["network"]!.ToString() == "grpc" && grpcProfile.Outbound["streamSettings"]!["grpcSettings"]!["serviceName"]!.ToString() == "mygrpc", "gRPC URI parsed");

var trojanProfile = TunnelConfig.ImportProfile(validTrojan);
Assert(trojanProfile.Outbound["protocol"]!.ToString() == "trojan", "Trojan URI parsed");

var vmessProfile = TunnelConfig.ImportProfile(validVmess);
Assert(vmessProfile.Outbound["protocol"]!.ToString() == "vmess" && vmessProfile.Name == "vmess-node", "VMess URI parsed");

var ssProfile = TunnelConfig.ImportProfile(validSs);
Assert(ssProfile.Outbound["protocol"]!.ToString() == "shadowsocks" && ssProfile.Name == "ss-node", "Shadowsocks URI parsed");

// Multi-line batch import
var batch = TunnelConfig.ImportMany(string.Join("\n", validXhttp, validVision, validTrojan, validSs));
Assert(batch.Count == 4, "Multi-line batch URI import");

// 2. Security & validation rejections
Reject(() => TunnelConfig.ImportMany("https://example.com/sub"), "Subscription URL rejected");
Reject(() => TunnelConfig.ParseNode(validXhttp.Replace("11111111-1111-4111-8111-111111111111", "bad-id")), "Invalid UUID rejected");
Reject(() => TunnelConfig.ParseNode(validXhttp.Replace("mode=auto", "mode=auto&type=xhttp")), "Duplicate query keys rejected");
Reject(() => TunnelConfig.ParseNode(validXhttp.Replace("mode=auto", "mode=auto&allowInsecure=1")), "Deprecated TLS bypass rejected");
Reject(() => TunnelConfig.Import("{\"outbounds\":[]}"), "Empty outbounds rejected");
var withExtra = TunnelConfig.ParseNode(validXhttp.Replace("mode=auto", "mode=auto&extra=%7B%22noSSEHeader%22%3Atrue%7D"));
Assert(withExtra["streamSettings"]!["xhttpSettings"]!["extra"]!["noSSEHeader"]!.GetValue<bool>(), "xHTTP extra preserved");
var split = (JsonObject)node.DeepClone();
split["streamSettings"]!["xhttpSettings"]!["downloadSettings"] = new JsonObject();
Reject(() => TunnelConfig.ValidateNode(split), "Separate downloadSettings rejected");

// 3. Exported client JSON (both xHTTP REALITY and TCP + Vision xtls=2 REALITY)
var fakePubKey = Convert.ToBase64String(Enumerable.Range(0, 32).Select(n => (byte)n).ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
var nativeXhttp = new JsonObject
{
    ["type"] = "VLESS", ["title"] = "Node-A", ["host"] = "example.com", ["port"] = "443", ["tls"] = true,
    ["uuid"] = "22222222-2222-4222-8222-222222222222", ["password"] = "11111111-1111-4111-8111-111111111111",
    ["method"] = "none", ["proto"] = "none", ["obfs"] = "xhttp", ["mode"] = "auto",
    ["path"] = "/native-path", ["obfsParam"] = "cdn.example.com", ["peer"] = "sni.example.com", ["tlsProfile"] = "chrome",
    ["data"] = "https://example.invalid/subscription-metadata", ["publicKey"] = fakePubKey, ["shortId"] = "01234567"
};
var nativeXhttpParsed = TunnelConfig.ImportProfile(nativeXhttp.ToJsonString());
Assert(nativeXhttpParsed.Name == "Node-A", "Native title preserved");
Assert(nativeXhttpParsed.Outbound["settings"]!["vnext"]![0]!["users"]![0]!["id"]!.ToString() == "11111111-1111-4111-8111-111111111111", "Native password used as VLESS UUID");
Assert(nativeXhttpParsed.Outbound["streamSettings"]!["security"]!.ToString() == "reality", "Native publicKey selects REALITY");
Assert(!nativeXhttpParsed.Outbound.ToJsonString().Contains("subscription-metadata"), "Subscription metadata never imported");

var nativeXhttpJsonParam = (JsonObject)nativeXhttp.DeepClone();
nativeXhttpJsonParam["obfsParam"] = "{\"\":{\"xPaddingBytes\":\"180-560\",\"noGRPCHeader\":true}}";
var nativeXhttpExtraParsed = TunnelConfig.ImportProfile(nativeXhttpJsonParam.ToJsonString());
Assert(nativeXhttpExtraParsed.Outbound["streamSettings"]!["xhttpSettings"]!["host"]!.ToString() == "", "Nested JSON obfsParam extracts empty host");
Assert(nativeXhttpExtraParsed.Outbound["streamSettings"]!["xhttpSettings"]!["extra"]!["xPaddingBytes"]!.ToString() == "180-560", "Nested JSON obfsParam extracts xhttp extra");
Assert(nativeXhttpExtraParsed.Outbound["streamSettings"]!["xhttpSettings"]!["extra"]!["noGRPCHeader"]!.GetValue<bool>(), "Nested JSON obfsParam preserves noGRPCHeader");

var corruptMigrated = (JsonObject)nativeXhttpExtraParsed.Outbound.DeepClone();
corruptMigrated["streamSettings"]!["xhttpSettings"]!["host"] = "{\"\":{\"xPaddingBytes\":\"180-560\",\"noGRPCHeader\":true}}";
corruptMigrated["streamSettings"]!["xhttpSettings"]!.AsObject().Remove("extra");
TunnelConfig.NormalizeOutbound(corruptMigrated);
Assert(corruptMigrated["streamSettings"]!["xhttpSettings"]!["host"]!.ToString() == "" &&
       corruptMigrated["streamSettings"]!["xhttpSettings"]!["extra"]!["noGRPCHeader"]!.GetValue<bool>(), "NormalizeOutbound auto-heals legacy corrupted xHTTP host");

var nativeVision = new JsonObject
{
    ["type"] = "VLESS", ["title"] = "Node-Vision", ["host"] = "example.com", ["port"] = "30443", ["tls"] = true,
    ["uuid"] = "22222222-2222-4222-8222-222222222222", ["password"] = "11111111-1111-4111-8111-111111111111",
    ["method"] = "none", ["proto"] = "none", ["obfs"] = "none", ["xtls"] = 2,
    ["peer"] = "www.microsoft.com", ["tlsProfile"] = "chrome", ["publicKey"] = fakePubKey, ["shortId"] = "01234567"
};
var nativeVisionParsed = TunnelConfig.ImportProfile(nativeVision.ToJsonString());
Assert(nativeVisionParsed.Outbound["streamSettings"]!["network"]!.ToString() == "tcp", "Native obfs=none maps to tcp");
Assert(nativeVisionParsed.Outbound["settings"]!["vnext"]![0]!["users"]![0]!["flow"]!.ToString() == "xtls-rprx-vision", "Native xtls=2 maps to xtls-rprx-vision");
Assert(nativeVisionParsed.Outbound["streamSettings"]!["security"]!.ToString() == "reality", "Native Vision REALITY parsed");

nativeVision["password"] = "";
Reject(() => TunnelConfig.Import(nativeVision.ToJsonString()), "Missing password cannot fall back to record UUID");

// 4. Config building: TUN + LAN Bypass + Loop-free DNS + Strict mode
var tunLanOpts = new BuildOptions
{
    NetworkInterface = "WLAN 3",
    LanInterface = "以太网 2",
    BootstrapDnsServers = new[] { "172.20.10.1" },
    HasGlobalIpv6 = true,
    SocksPort = 17890,
    HttpPort = 17891,
    EnableTun = true,
    LanBypass = true,
    DisableQuic = true
};
var tunLanCfg = TunnelConfig.Build(nativeVisionParsed.Outbound, tunLanOpts);
Assert(tunLanCfg["dns"]!["tag"]!.ToString() == "dns-internal", "Internal bootstrap DNS configured");
Assert(tunLanCfg["dns"]!["servers"]![0]!["address"]!.ToString() == "223.5.5.5", "Fast public bootstrap DNS prioritized");
Assert(tunLanCfg["dns"]!["servers"]!.AsArray().Any(s => s!["address"]!.ToString() == "172.20.10.1"), "Egress NIC DNS included as fallback");
Assert(tunLanCfg["outbounds"]![0]!["streamSettings"]!["sockopt"]!["interface"]!.ToString() == "WLAN 3", "Proxy binds egress NIC");
Assert(tunLanCfg["outbounds"]![0]!["streamSettings"]!["sockopt"]!["domainStrategy"]!.ToString() == "ForceIP", "Proxy uses ForceIP to avoid OS DNS loop");
Assert(tunLanCfg["outbounds"]![0]!["streamSettings"]!["sockopt"]!["tcpKeepAliveIdle"]!.GetValue<int>() == 60, "TCP KeepAlive configured");
Assert(tunLanCfg["inbounds"]![2]!["settings"]!["name"]!.ToString() == "NetLinkTun", "Neutral TUN adapter name");
Assert(tunLanCfg["inbounds"]![2]!["settings"]!["mtu"]!.GetValue<int>() == 1400, "Wireless-optimized MTU 1400");
Assert(tunLanCfg["inbounds"]![2]!["sniffing"]!["enabled"]!.GetValue<bool>(), "TUN sniffing enabled");
Assert(tunLanCfg["inbounds"]![2]!["settings"]!["autoSystemWfpBlockLeak"]![0]!.ToString() == "dns", "LAN bypass uses dns+misconfigtun WFP filter");
Assert(tunLanCfg["inbounds"]![2]!["settings"]!["autoSystemRoutingTable"]!.AsArray().Count == TunnelConfig.PublicIpv4Routes.Length + 1, "LAN bypass routes public IPv4 + 2000::/3");
Assert(tunLanCfg["routing"]!["rules"]![0]!["inboundTag"]![0]!.ToString() == "dns-internal" &&
       tunLanCfg["routing"]!["rules"]![0]!["outboundTag"]!.ToString() == "direct-egress", "Rule #1 isolates bootstrap DNS to direct-egress");
Assert(nativeVisionParsed.Outbound["tag"] == null && nativeVisionParsed.Outbound["streamSettings"]!["sockopt"] == null, "Build does not mutate source node");

var strictOpts = new BuildOptions
{
    NetworkInterface = "WLAN 3",
    BootstrapDnsServers = new[] { "172.20.10.1" },
    HasGlobalIpv6 = false,
    SocksPort = 17890,
    HttpPort = 17891,
    EnableTun = true,
    LanBypass = false,
    DisableQuic = false
};
var strictCfg = TunnelConfig.Build(node, strictOpts);
Assert(strictCfg["outbounds"]![0]!["streamSettings"]!["sockopt"]!["domainStrategy"]!.ToString() == "ForceIPv4", "IPv4-only egress uses ForceIPv4");
Assert(strictCfg["inbounds"]![2]!["settings"]!["autoSystemWfpBlockLeak"]![0]!.ToString() == "all", "Strict mode enables WFP all");
Assert(strictCfg["inbounds"]![2]!["settings"]!["autoSystemRoutingTable"]!.AsArray().Count == 2, "Strict mode routes 0.0.0.0/0 and ::/0");
Assert(strictCfg["outbounds"]!.AsArray().All(o => o!["tag"]!.ToString() != "direct-lan"), "Strict mode omits direct-lan");

// 5. Batch latency probe config test
var batchCfg = TunnelConfig.BuildBatchProbe(new[] { (xhttpProfile, 21001), (visionProfile, 21002) }, "WLAN 3", new[] { "172.20.10.1" }, false);
Assert(batchCfg["inbounds"]!.AsArray().Count == 2 && batchCfg["outbounds"]!.AsArray().Count == 3, "Batch probe config builds multi-inbound/outbound");

// 6. Log sanitizer neutrality check
Assert(TunnelSession.SanitizeLogLine("A unified platform for anti-censorship.") == "", "Anti-censorship banner stripped");
Assert(TunnelSession.SanitizeLogLine("Xray 26.11.9 (Xray, Penetrates Everything.)") == "", "Xray banner stripped");
Assert(!TunnelSession.SanitizeLogLine("err vless://11111111-1111-4111-8111-111111111111@host:443").Contains("11111111"), "Credentials redacted in logs");

// 7. Validate all real user JSON files if passed as extra args (values never printed)
var coreExe = Path.GetFullPath("release/NetLink-v2.0.0/core/xray.exe");
if (!File.Exists(coreExe)) coreExe = Path.GetFullPath("release/PhoneVpn-v1.0.3/core/xray.exe");
for (var a = 1; a < args.Length; a++)
{
    var file = args[a];
    var profiles = TunnelConfig.ImportMany(File.ReadAllText(file), Path.GetFileNameWithoutExtension(file));
    Assert(profiles.Count >= 1, $"User node file #{a} imported ({profiles[0].TransportSummary})");
    var checkFolder = Directory.CreateTempSubdirectory("NetLink-check-");
    var checkFile = Path.Combine(checkFolder.FullName, "config.json");
    try
    {
        var built = TunnelConfig.Build(profiles[0].Outbound, tunLanOpts);
        File.WriteAllText(checkFile, built.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false));
        var psi = new System.Diagnostics.ProcessStartInfo(coreExe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "run", "-test", "-c", checkFile }) psi.ArgumentList.Add(arg);
        using var proc = System.Diagnostics.Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();
        await stdout; await stderr;
        Assert(proc.ExitCode == 0, $"Core validates user node #{a} config with TUN+DNS+LAN-bypass");
    }
    finally
    {
        if (File.Exists(checkFile)) File.Delete(checkFile);
        checkFolder.Delete();
    }
}

// 8. Generate local integration test fixtures
File.WriteAllText(Path.Combine(output, "tun-config.json"), tunLanCfg.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false));
File.WriteAllText(Path.Combine(output, "tun-strict-config.json"), strictCfg.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false));
File.WriteAllText(Path.Combine(output, "batch-probe-config.json"), batchCfg.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false));

using var rsa = RSA.Create(2048);
var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
san.AddIpAddress(IPAddress.Loopback);
req.CertificateExtensions.Add(san.Build());
using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
File.WriteAllText(Path.Combine(output, "cert.pem"), cert.ExportCertificatePem(), new UTF8Encoding(false));
File.WriteAllText(Path.Combine(output, "key.pem"), rsa.ExportPkcs8PrivateKeyPem(), new UTF8Encoding(false));

var fixture = (JsonObject)node.DeepClone();
fixture["settings"]!["vnext"]![0]!["address"] = "127.0.0.1";
fixture["settings"]!["vnext"]![0]!["port"] = 18443;
fixture["streamSettings"]!["tlsSettings"] = new JsonObject
{
    ["serverName"] = "localhost",
    ["fingerprint"] = "chrome",
    ["pinnedPeerCertSha256"] = Convert.ToHexString(SHA256.HashData(cert.RawData))
};
fixture["streamSettings"]!["xhttpSettings"] = new JsonObject { ["path"] = "/fixture", ["mode"] = "auto" };

var client = TunnelConfig.Build(fixture, new BuildOptions
{
    NetworkInterface = "",
    SocksPort = 17890,
    HttpPort = 17891,
    EnableTun = false,
    LanBypass = false,
    DisableQuic = false
});
File.WriteAllText(Path.Combine(output, "client.json"), client.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false));
Console.WriteLine($"{passed} configuration assertions passed; fixtures written to {output}");
