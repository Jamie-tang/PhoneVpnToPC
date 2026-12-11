using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PhoneVpn;

public static class TunnelConfig
{
    public static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static JsonObject ParseNode(string text)
    {
        text = text.Trim();
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != "vless" || string.IsNullOrEmpty(uri.Host))
            throw new ArgumentException("请导入一个完整的 vless:// 节点链接，不是订阅网址。多个节点请逐个选择导出。");
        if (!Guid.TryParse(Uri.UnescapeDataString(uri.UserInfo), out var id))
            throw new ArgumentException("节点链接中的 UUID 无效。");
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            var key = Uri.UnescapeDataString(pair[0]);
            if (!query.TryAdd(key, pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : ""))
                throw new ArgumentException("节点链接含重复参数：" + key);
        }
        string Get(string key, string fallback = "") => query.GetValueOrDefault(key, fallback);
        var known = new HashSet<string>(new[] { "type", "security", "encryption", "flow", "sni", "fp", "alpn", "host", "path", "mode", "extra", "allowInsecure", "insecure", "packetEncoding", "pbk", "sid", "spx", "pqv" }, StringComparer.OrdinalIgnoreCase);
        if (query.Keys.Any(k => !known.Contains(k)))
            throw new ArgumentException("节点含尚未支持的参数：" + string.Join(", ", query.Keys.Where(k => !known.Contains(k))) + "。请使用对应的完整 Xray VLESS 出站 JSON 文件导入。");
        if (Get("type") != "xhttp" || Get("security") is not ("tls" or "reality"))
            throw new ArgumentException("请导出 VLESS + xHTTP + TLS/REALITY 节点。");
        if (Get("flow") is not ("" or "none"))
            throw new ArgumentException("xHTTP 节点的 flow 应为空或 none。");
        if (Get("allowInsecure", "0") is not ("0" or "false" or "") || Get("insecure", "0") is not ("0" or "false" or ""))
            throw new ArgumentException("节点要求跳过证书验证。当前核心不支持该旧参数，请使用有效证书或含证书固定信息的 Xray 出站 JSON。");
        if (Get("packetEncoding", "xudp") != "xudp")
            throw new ArgumentException("当前版本使用 XUDP，请将节点 packetEncoding 设为 xudp。");
        var tls = new JsonObject { ["serverName"] = Get("sni", uri.Host), ["fingerprint"] = Get("fp", "chrome") };
        if (Get("alpn") != "") tls["alpn"] = new JsonArray(Get("alpn").Split(',').Select(s => JsonValue.Create(s.Trim())).ToArray());
        var xhttp = new JsonObject { ["host"] = Get("host"), ["path"] = Get("path", "/"), ["mode"] = Get("mode", "auto") };
        if (Get("extra") != "")
            xhttp["extra"] = JsonNode.Parse(Get("extra")) as JsonObject ?? throw new ArgumentException("xHTTP extra 必须是 JSON 对象。");
        var result = new JsonObject
        {
            ["protocol"] = "vless",
            ["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject {
                ["address"] = uri.IdnHost, ["port"] = uri.Port > 0 ? uri.Port : 443,
                ["users"] = new JsonArray(new JsonObject { ["id"] = id.ToString(), ["encryption"] = Get("encryption", "none") }) }) },
            ["streamSettings"] = new JsonObject { ["network"] = "xhttp", ["security"] = "tls", ["tlsSettings"] = tls, ["xhttpSettings"] = xhttp }
        };
        if (Get("security") == "reality")
        {
            result["streamSettings"]!["security"] = "reality";
            result["streamSettings"]!.AsObject().Remove("tlsSettings");
            result["streamSettings"]!["realitySettings"] = new JsonObject {
                ["serverName"] = Get("sni", uri.Host), ["fingerprint"] = Get("fp", "chrome"),
                ["password"] = Get("pbk"), ["shortId"] = Get("sid"), ["spiderX"] = Get("spx"), ["mldsa65Verify"] = Get("pqv") };
        }
        ValidateNode(result);
        return result;
    }

    public static JsonObject Import(string text)
    {
        if (text.TrimStart().StartsWith("vless://", StringComparison.OrdinalIgnoreCase)) return ParseNode(text);
        JsonObject obj;
        try { obj = JsonNode.Parse(text) as JsonObject ?? throw new Exception(); }
        catch { throw new ArgumentException("文件应为 Shadowrocket 导出的单个节点 JSON、vless:// 链接，或单个 Xray VLESS 出站 JSON。"); }
        if (obj["type"]?.ToString().Equals("VLESS", StringComparison.OrdinalIgnoreCase) == true && obj.ContainsKey("host"))
            return ParseShadowrocket(obj);
        ValidateNode(obj);
        // Import only connection settings; never execute supplied routing, inbounds, or commands.
        return new JsonObject { ["protocol"] = "vless", ["settings"] = obj["settings"]!.DeepClone(), ["streamSettings"] = obj["streamSettings"]!.DeepClone() };
    }

    private static JsonObject ParseShadowrocket(JsonObject source)
    {
        string Get(string key, string fallback = "") => string.IsNullOrEmpty(source[key]?.ToString()) ? fallback : source[key]!.ToString();
        if (Get("obfs") != "xhttp" || !Get("tls").Equals("true", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("此版本支持 Shadowrocket 的 VLESS + xHTTP + TLS/REALITY 节点。");
        // Shadowrocket uuid identifies the local record; password holds the VLESS authentication UUID.
        if (!Guid.TryParse(Get("password"), out var authId))
            throw new ArgumentException("Shadowrocket 节点缺少有效的 VLESS 认证 UUID（password 字段）。");
        if (!int.TryParse(Get("port"), out var port) || port is < 1 or > 65535)
            throw new ArgumentException("Shadowrocket 节点端口无效。");
        if (Get("proto") is not ("" or "none"))
            throw new ArgumentException("xHTTP 节点的流控应为 none。");
        if (Get("chain") != "" || Get("cert") != "")
            throw new ArgumentException("此版本暂不支持原生节点中的代理链或自定义证书，请使用完整 Xray 出站 JSON。");
        var reality = Get("publicKey") != "";
        var stream = new JsonObject {
            ["network"] = "xhttp", ["security"] = reality ? "reality" : "tls",
            ["xhttpSettings"] = new JsonObject { ["host"] = Get("obfsParam"), ["path"] = Get("path", "/"), ["mode"] = Get("mode", "auto") } };
        if (reality)
            stream["realitySettings"] = new JsonObject { ["serverName"] = Get("peer", Get("host")), ["fingerprint"] = Get("tlsProfile", "chrome"), ["password"] = Get("publicKey"), ["shortId"] = Get("shortId") };
        else
        {
            var tls = new JsonObject { ["serverName"] = Get("peer", Get("host")), ["fingerprint"] = Get("tlsProfile", "chrome") };
            if (Get("alpn") != "") tls["alpn"] = new JsonArray(Get("alpn").Split(',').Select(s => JsonValue.Create(s.Trim())).ToArray());
            stream["tlsSettings"] = tls;
        }
        var result = new JsonObject {
            ["protocol"] = "vless",
            ["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject {
                ["address"] = Get("host"), ["port"] = port,
                ["users"] = new JsonArray(new JsonObject { ["id"] = authId.ToString(), ["encryption"] = Get("method", "none") }) }) },
            ["streamSettings"] = stream };
        // data is subscription metadata. Never fetch it or use its contents as transport settings.
        ValidateNode(result);
        return result;
    }

    public static void ValidateNode(JsonObject node)
    {
        if (node["protocol"]?.ToString() != "vless" || node["streamSettings"]?["network"]?.ToString() != "xhttp" || node["streamSettings"]?["security"]?.ToString() is not ("tls" or "reality"))
            throw new ArgumentException("请导入单个 VLESS + xHTTP + TLS/REALITY 节点。");
        var servers = node["settings"]?["vnext"] as JsonArray;
        if (servers?.Count != 1 || servers[0]?["users"] is not JsonArray users || users.Count != 1 ||
            !Guid.TryParse(users[0]?["id"]?.ToString(), out _) || string.IsNullOrWhiteSpace(servers[0]?["address"]?.ToString()) ||
            !int.TryParse(servers[0]?["port"]?.ToString(), out var port) || port is < 1 or > 65535)
            throw new ArgumentException("节点需要完整的服务器地址、端口和 UUID。");
        var stream = (JsonObject)node["streamSettings"]!;
        if (stream["security"]?.ToString() == "reality" && string.IsNullOrWhiteSpace(stream["realitySettings"]?["password"]?.ToString()) && string.IsNullOrWhiteSpace(stream["realitySettings"]?["publicKey"]?.ToString()))
            throw new ArgumentException("REALITY 节点缺少服务器公钥。");
        if (stream["tlsSettings"]?["allowInsecure"]?.ToString().Equals("true", StringComparison.OrdinalIgnoreCase) == true)
            throw new ArgumentException("当前核心不支持 allowInsecure，请使用有效证书或证书固定配置。");
        // A separate xHTTP download endpoint could bypass the phone unless rewritten too.
        if (stream["xhttpSettings"]?["downloadSettings"] != null || stream["xhttpSettings"]?["extra"]?["downloadSettings"] != null)
            throw new ArgumentException("此版本不支持 xHTTP 独立 downloadSettings，请使用未分离下载端点的节点。");
    }

    public static JsonObject Build(JsonObject node, string phone, string networkInterface, int localPort, bool tun)
    {
        if (!IPAddress.TryParse(phone, out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || !IsPrivate(address))
            throw new ArgumentException("共享地址必须是手机的局域网 IPv4 地址，例如 172.20.10.1。");
        ValidateNode(node);
        var vpn = (JsonObject)node.DeepClone();
        vpn["tag"] = "vpn";
        vpn["streamSettings"]!["sockopt"] = new JsonObject { ["interface"] = networkInterface };
        var inbounds = new JsonArray(new JsonObject { ["tag"] = "probe", ["listen"] = "127.0.0.1", ["port"] = localPort, ["protocol"] = "socks", ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = true, ["ip"] = "127.0.0.1" } });
        if (tun) inbounds.Add(new JsonObject { ["tag"] = "tun", ["protocol"] = "tun", ["settings"] = new JsonObject {
            ["name"] = "PhoneVpnTun", ["mtu"] = 1500,
            ["gateway"] = new JsonArray("172.31.255.1/30", "fdfe:7068:6f6e::1/126"),
            ["dns"] = new JsonArray("1.1.1.1", "8.8.8.8"),
            ["autoSystemRoutingTable"] = new JsonArray("0.0.0.0/0", "::/0"),
            ["autoOutboundsInterface"] = networkInterface,
            ["autoSystemWfpBlockLeak"] = new JsonArray("all") } });
        return new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["inbounds"] = inbounds,
            ["outbounds"] = new JsonArray(vpn)
        };
    }

    private static bool IsPrivate(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168;
    }
}
