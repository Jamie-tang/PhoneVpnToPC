using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace NetLink;

public enum TunnelMode
{
    SystemProxy = 0,
    Tun = 1
}

public sealed class NodeProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public JsonObject Outbound { get; set; } = new();
    public int? LastLatencyMs { get; set; }
    public DateTimeOffset ImportedAt { get; set; } = DateTimeOffset.UtcNow;

    public string EndpointDisplay => TunnelConfig.GetEndpointDisplay(Outbound);
    public string TransportSummary => TunnelConfig.GetTransportSummary(Outbound);
    public string FingerprintKey => TunnelConfig.GetNodeFingerprint(Outbound);
}

public sealed class BuildOptions
{
    public string NetworkInterface { get; set; } = "";
    public string? LanInterface { get; set; }
    public IReadOnlyList<string> BootstrapDnsServers { get; set; } = Array.Empty<string>();
    public bool HasGlobalIpv6 { get; set; }
    public int SocksPort { get; set; } = 10808;
    public int HttpPort { get; set; } = 10809;
    public bool EnableTun { get; set; }
    public bool LanBypass { get; set; } = true;
    public bool DisableQuic { get; set; } = true;
    public string TunAdapterName { get; set; } = "NetLinkTun";
    public int TunMtu { get; set; } = 1400;
}

public static class TunnelConfig
{
    public const string DefaultTunName = "NetLinkTun";
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver()
    };

    // Exact IPv4 public address space (0.0.0.0/0 minus RFC1918/loopback/CGNAT/link-local/multicast/reserved).
    public static readonly string[] PublicIpv4Routes =
    {
        "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7",
        "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3",
        "64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10", "100.128.0.0/9",
        "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5",
        "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/3",
        "160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10",
        "169.192.0.0/11", "169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14",
        "169.252.0.0/15", "169.255.0.0/16", "170.0.0.0/7", "172.0.0.0/12",
        "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
        "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11",
        "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14",
        "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7",
        "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4"
    };

    public static readonly string[] PrivateLanCidrs =
    {
        "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16",
        "fc00::/7", "fe80::/10"
    };

    public static List<NodeProfile> ImportMany(string text, string? fallbackName = null)
    {
        var trimmed = (text ?? "").Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            throw new ArgumentException("导入内容为空，请选择配置文件或复制有效配置链接。");

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("不支持直接导入远程订阅网址，请导入本地节点 JSON 文件或单条/多条配置链接。");

        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
            return ImportJson(trimmed, fallbackName);

        var lines = trimmed.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToList();

        if (lines.Count == 1 && !LooksLikeShareUri(lines[0]))
        {
            if (TryDecodeBase64Utf8(lines[0], out var decoded))
            {
                var decodedLines = decoded.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(l => l.Trim())
                    .Where(LooksLikeShareUri)
                    .ToList();
                if (decodedLines.Count > 0) lines = decodedLines;
            }
        }

        var results = new List<NodeProfile>();
        var errors = new List<string>();
        foreach (var line in lines)
        {
            try
            {
                results.Add(ParseShareUri(line, fallbackName));
            }
            catch (Exception ex)
            {
                errors.Add(ex.Message);
            }
        }

        if (results.Count == 0)
            throw new ArgumentException(errors.Count > 0 ? errors[0] : "未能识别有效的配置链接或 JSON 文件。");

        return results;
    }

    public static NodeProfile ImportProfile(string text, string? fallbackName = null)
    {
        var list = ImportMany(text, fallbackName);
        return list[0];
    }

    public static JsonObject Import(string text) => ImportProfile(text).Outbound;

    public static JsonObject ParseNode(string text) => ParseShareUri(text, null).Outbound;

    private static bool LooksLikeShareUri(string line) =>
        line.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase);

    private static List<NodeProfile> ImportJson(string jsonText, string? fallbackName)
    {
        JsonNode? root;
        try { root = JsonNode.Parse(jsonText); }
        catch { throw new ArgumentException("JSON 格式无效，请检查文件内容是否完整。"); }

        var results = new List<NodeProfile>();
        if (root is JsonArray arr)
        {
            var idx = 0;
            foreach (var item in arr)
            {
                idx++;
                if (item is JsonObject obj)
                    results.Add(ParseJsonObject(obj, fallbackName != null ? $"{fallbackName}-{idx}" : null));
            }
            if (results.Count == 0) throw new ArgumentException("JSON 数组中不包含有效节点配置。");
            return results;
        }

        if (root is JsonObject single)
        {
            if (single["outbounds"] is JsonArray outbounds)
            {
                // Safely extract only proxy outbounds; never execute routing/inbounds/api from untrusted full configs.
                var idx = 0;
                foreach (var item in outbounds)
                {
                    if (item is not JsonObject ob) continue;
                    var proto = ob["protocol"]?.ToString()?.ToLowerInvariant();
                    if (proto is not ("vless" or "trojan" or "vmess" or "shadowsocks")) continue;
                    idx++;
                    results.Add(ParseXrayOutbound(ob, ob["tag"]?.ToString() ?? (fallbackName != null ? $"{fallbackName}-{idx}" : null)));
                }
                if (results.Count == 0)
                    throw new ArgumentException("该 JSON 中未找到支持的代理出站配置（支持 VLESS / Trojan / VMess / Shadowsocks）。");
                return results;
            }

            results.Add(ParseJsonObject(single, fallbackName));
            return results;
        }

        throw new ArgumentException("文件应为单个节点 JSON、节点数组 JSON 或配置链接文本。");
    }

    private static NodeProfile ParseJsonObject(JsonObject obj, string? fallbackName)
    {
        if (obj.ContainsKey("protocol") && obj.ContainsKey("settings"))
            return ParseXrayOutbound(obj, obj["tag"]?.ToString() ?? fallbackName);

        var type = obj["type"]?.ToString()?.Trim();
        if (!string.IsNullOrEmpty(type) && (obj.ContainsKey("host") || obj.ContainsKey("server")))
            return ParseClientNativeJson(obj, fallbackName);

        throw new ArgumentException("无法识别的 JSON 配置结构，请导入导出的节点 JSON 或标准出站 JSON。");
    }

    private static NodeProfile ParseXrayOutbound(JsonObject obj, string? fallbackName)
    {
        var protocol = obj["protocol"]?.ToString()?.Trim().ToLowerInvariant() ?? "";
        if (protocol is not ("vless" or "trojan" or "vmess" or "shadowsocks"))
            throw new ArgumentException("暂不支持的协议类型：" + (string.IsNullOrEmpty(protocol) ? "未知" : protocol));

        var cleaned = new JsonObject
        {
            ["protocol"] = protocol,
            ["settings"] = obj["settings"]?.DeepClone() ?? throw new ArgumentException("出站 JSON 缺少 settings 字段。")
        };
        if (obj["streamSettings"] is JsonObject stream)
        {
            var streamCopy = (JsonObject)stream.DeepClone();
            streamCopy.Remove("sockopt");
            cleaned["streamSettings"] = streamCopy;
        }
        else if (protocol != "shadowsocks")
        {
            cleaned["streamSettings"] = new JsonObject { ["network"] = "tcp", ["security"] = "none" };
        }

        NormalizeOutbound(cleaned);
        ValidateNode(cleaned);

        var name = SanitizeNodeName(fallbackName) ?? BuildDefaultNodeName(cleaned);
        return new NodeProfile { Name = name, Outbound = cleaned };
    }

    private static NodeProfile ParseClientNativeJson(JsonObject source, string? fallbackName)
    {
        string Get(string key, string fallback = "")
        {
            var v = source[key]?.ToString()?.Trim();
            return string.IsNullOrEmpty(v) ? fallback : v;
        }

        var type = Get("type").ToLowerInvariant();
        var host = Get("host", Get("server"));
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("节点配置缺少服务器地址。");
        if (!int.TryParse(Get("port"), out var port) || port is < 1 or > 65535)
            throw new ArgumentException("节点端口无效。");
        if (Get("chain") != "" || Get("cert") != "")
            throw new ArgumentException("暂不支持节点中的链式代理或自定义证书字段，请改用标准出站 JSON。");
        if (Get("allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase) || Get("allowInsecure") == "1")
            throw new ArgumentException("配置要求跳过证书校验，当前核心不允许关闭证书校验。");

        var title = SanitizeNodeName(Get("title", Get("remarks", Get("ps", fallbackName ?? ""))));

        if (type == "shadowsocks" || type == "ss")
        {
            var method = Get("method", "aes-256-gcm");
            var pwd = Get("password");
            if (string.IsNullOrEmpty(pwd)) throw new ArgumentException("节点缺少认证密码。");
            var ssOutbound = new JsonObject
            {
                ["protocol"] = "shadowsocks",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray(new JsonObject
                    {
                        ["address"] = host,
                        ["port"] = port,
                        ["method"] = method,
                        ["password"] = pwd
                    })
                },
                ["streamSettings"] = new JsonObject { ["network"] = "tcp", ["security"] = "none" }
            };
            ValidateNode(ssOutbound);
            return new NodeProfile { Name = title ?? BuildDefaultNodeName(ssOutbound), Outbound = ssOutbound };
        }

        var network = NormalizeNetwork(Get("obfs", "none"));
        var hasPublicKey = Get("publicKey") != "";
        var tlsEnabled = Get("tls").Equals("true", StringComparison.OrdinalIgnoreCase) || Get("tls") == "1";
        var security = hasPublicKey ? "reality" : (tlsEnabled ? "tls" : "none");
        var sni = Get("peer", Get("sni", host));
        var fp = Get("tlsProfile", Get("fingerprint", "chrome"));
        var obfsParam = Get("obfsParam");
        var path = Get("path", "/");
        var mode = Get("mode", "auto");
        var alpn = Get("alpn");
        var shortId = Get("shortId");
        var spiderX = Get("spiderX", Get("spx"));

        var stream = BuildStreamSettings(network, security, sni, fp, alpn, obfsParam, path, mode, Get("publicKey"), shortId, spiderX, Get("pqv"), Get("extra"), Get("serviceName"));

        JsonObject outbound;
        if (type == "vless")
        {
            // In exported client JSON, 'password' holds the authentication UUID while 'uuid' is a local record ID.
            var authStr = Get("password");
            if (!Guid.TryParse(authStr, out var authId))
                throw new ArgumentException("节点缺少有效的认证凭据（password 字段应为 UUID）。");

            var encryption = Get("method", "none");
            if (string.IsNullOrEmpty(encryption) || encryption.Equals("auto", StringComparison.OrdinalIgnoreCase))
                encryption = "none";

            var flow = ResolveNativeVlessFlow(source, network, security);
            var userObj = new JsonObject
            {
                ["id"] = authId.ToString(),
                ["encryption"] = encryption
            };
            if (!string.IsNullOrEmpty(flow)) userObj["flow"] = flow;

            outbound = new JsonObject
            {
                ["protocol"] = "vless",
                ["settings"] = new JsonObject
                {
                    ["vnext"] = new JsonArray(new JsonObject
                    {
                        ["address"] = host,
                        ["port"] = port,
                        ["users"] = new JsonArray(userObj)
                    })
                },
                ["streamSettings"] = stream
            };
        }
        else if (type == "trojan")
        {
            var pwd = Get("password");
            if (string.IsNullOrEmpty(pwd)) throw new ArgumentException("节点缺少认证密码。");
            outbound = new JsonObject
            {
                ["protocol"] = "trojan",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray(new JsonObject
                    {
                        ["address"] = host,
                        ["port"] = port,
                        ["password"] = pwd
                    })
                },
                ["streamSettings"] = stream
            };
        }
        else if (type == "vmess")
        {
            var authStr = Get("password", Get("uuid"));
            if (!Guid.TryParse(authStr, out var authId))
                throw new ArgumentException("节点缺少有效的 UUID。");
            outbound = new JsonObject
            {
                ["protocol"] = "vmess",
                ["settings"] = new JsonObject
                {
                    ["vnext"] = new JsonArray(new JsonObject
                    {
                        ["address"] = host,
                        ["port"] = port,
                        ["users"] = new JsonArray(new JsonObject
                        {
                            ["id"] = authId.ToString(),
                            ["security"] = Get("method", "auto")
                        })
                    })
                },
                ["streamSettings"] = stream
            };
        }
        else
        {
            throw new ArgumentException($"暂不支持的节点类型：{Get("type")}（支持 VLESS / Trojan / VMess / Shadowsocks）。");
        }

        // 'data' field in client JSON is subscription metadata; never read or fetch it.
        ValidateNode(outbound);
        return new NodeProfile { Name = title ?? BuildDefaultNodeName(outbound), Outbound = outbound };
    }

    private static string ResolveNativeVlessFlow(JsonObject source, string network, string security)
    {
        string Get(string key) => source[key]?.ToString()?.Trim() ?? "";
        var flow = Get("flow");
        if (string.IsNullOrEmpty(flow) || flow.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            var proto = Get("proto");
            if (!string.IsNullOrEmpty(proto) && !proto.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                if (proto.StartsWith("xtls-rprx-", StringComparison.OrdinalIgnoreCase))
                    flow = proto;
                else
                    throw new ArgumentException("不支持的流控参数：" + proto);
            }
        }

        if (string.IsNullOrEmpty(flow) || flow.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            var xtls = Get("xtls");
            if (xtls is "2" or "1" or "true" or "True")
                flow = "xtls-rprx-vision";
            else if (xtls == "3")
                flow = "xtls-rprx-vision-udp443";
            else if (xtls.StartsWith("xtls-rprx-", StringComparison.OrdinalIgnoreCase))
                flow = xtls;
        }

        if (string.IsNullOrEmpty(flow) || flow.Equals("none", StringComparison.OrdinalIgnoreCase))
            return "";

        if (network != "tcp")
            throw new ArgumentException($"传输方式 {network} 不支持流控 {flow}，流控应为空或 none。");
        if (security is not ("tls" or "reality"))
            throw new ArgumentException($"流控 {flow} 必须配合 TLS 或 REALITY 使用。");

        return flow;
    }

    private static NodeProfile ParseShareUri(string text, string? fallbackName)
    {
        text = text.Trim();
        if (text.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            return ParseVmessUri(text, fallbackName);
        if (text.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
            return ParseShadowsocksUri(text, fallbackName);
        if (text.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
            return ParseTrojanUri(text, fallbackName);
        if (text.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
            return ParseVlessUri(text, fallbackName);

        throw new ArgumentException("请导入有效的节点 JSON 文件或配置链接（支持 vless:// / trojan:// / vmess:// / ss://）。");
    }

    private static NodeProfile ParseVlessUri(string text, string? fallbackName)
    {
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || !uri.Scheme.Equals("vless", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(uri.Host))
            throw new ArgumentException("配置链接格式无效，请确认已复制完整链接。");
        if (!Guid.TryParse(Uri.UnescapeDataString(uri.UserInfo), out var id))
            throw new ArgumentException("配置链接中的 UUID 无效。");

        var query = ParseQuery(uri.Query);
        string Get(string key, string fallback = "") => query.TryGetValue(key, out var val) && !string.IsNullOrEmpty(val) ? val : fallback;

        if (Get("allowInsecure", "0") is not ("0" or "false") || Get("insecure", "0") is not ("0" or "false"))
            throw new ArgumentException("配置要求跳过证书校验，当前核心不允许关闭证书校验。");

        var packetEncoding = Get("packetEncoding", "xudp");
        if (!packetEncoding.Equals("xudp", StringComparison.OrdinalIgnoreCase) && !packetEncoding.Equals("packet", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("不支持的 packetEncoding 参数：" + packetEncoding);

        var network = NormalizeNetwork(Get("type", "tcp"));
        var security = Get("security", "none").ToLowerInvariant();
        if (security is not ("none" or "tls" or "reality"))
            throw new ArgumentException("不支持的加密层类型：" + security);

        var flow = Get("flow");
        if (flow.Equals("none", StringComparison.OrdinalIgnoreCase)) flow = "";
        if (!string.IsNullOrEmpty(flow) && network != "tcp")
            throw new ArgumentException($"{network} 传输方式的 flow 应为空或 none。");

        var sni = Get("sni", uri.IdnHost);
        var fp = Get("fp", "chrome");
        var hostHeader = Get("host", Get("authority"));
        var path = Get("path", "/");
        var mode = Get("mode", "auto");
        var serviceName = Get("serviceName", path.TrimStart('/'));

        var stream = BuildStreamSettings(network, security, sni, fp, Get("alpn"), hostHeader, path, mode, Get("pbk"), Get("sid"), Get("spx"), Get("pqv"), Get("extra"), serviceName);
        var userObj = new JsonObject
        {
            ["id"] = id.ToString(),
            ["encryption"] = Get("encryption", "none")
        };
        if (!string.IsNullOrEmpty(flow)) userObj["flow"] = flow;

        var outbound = new JsonObject
        {
            ["protocol"] = "vless",
            ["settings"] = new JsonObject
            {
                ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = uri.IdnHost,
                    ["port"] = uri.Port > 0 ? uri.Port : 443,
                    ["users"] = new JsonArray(userObj)
                })
            },
            ["streamSettings"] = stream
        };

        ValidateNode(outbound);
        var remark = SanitizeNodeName(Uri.UnescapeDataString(uri.Fragment.TrimStart('#'))) ?? SanitizeNodeName(fallbackName) ?? BuildDefaultNodeName(outbound);
        return new NodeProfile { Name = remark, Outbound = outbound };
    }

    private static NodeProfile ParseTrojanUri(string text, string? fallbackName)
    {
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            throw new ArgumentException("Trojan 链接格式无效。");
        var password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Trojan 链接缺少密码。");

        var query = ParseQuery(uri.Query);
        string Get(string key, string fallback = "") => query.TryGetValue(key, out var val) && !string.IsNullOrEmpty(val) ? val : fallback;
        if (Get("allowInsecure", "0") is not ("0" or "false") || Get("insecure", "0") is not ("0" or "false"))
            throw new ArgumentException("配置要求跳过证书校验，当前核心不允许关闭证书校验。");

        var network = NormalizeNetwork(Get("type", "tcp"));
        var security = Get("security", "tls").ToLowerInvariant();
        var sni = Get("sni", Get("peer", uri.IdnHost));
        var stream = BuildStreamSettings(network, security, sni, Get("fp", "chrome"), Get("alpn"), Get("host"), Get("path", "/"), Get("mode", "auto"), Get("pbk"), Get("sid"), Get("spx"), Get("pqv"), Get("extra"), Get("serviceName"));

        var outbound = new JsonObject
        {
            ["protocol"] = "trojan",
            ["settings"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["address"] = uri.IdnHost,
                    ["port"] = uri.Port > 0 ? uri.Port : 443,
                    ["password"] = password
                })
            },
            ["streamSettings"] = stream
        };

        ValidateNode(outbound);
        var remark = SanitizeNodeName(Uri.UnescapeDataString(uri.Fragment.TrimStart('#'))) ?? SanitizeNodeName(fallbackName) ?? BuildDefaultNodeName(outbound);
        return new NodeProfile { Name = remark, Outbound = outbound };
    }

    private static NodeProfile ParseVmessUri(string text, string? fallbackName)
    {
        var payload = text["vmess://".Length..].Trim();
        if (!TryDecodeBase64Utf8(payload, out var jsonStr))
            throw new ArgumentException("VMess 链接 Base64 解码失败。");
        JsonObject obj;
        try { obj = JsonNode.Parse(jsonStr) as JsonObject ?? throw new Exception(); }
        catch { throw new ArgumentException("VMess 链接 JSON 解析失败。"); }

        string Get(string key, string fallback = "") => string.IsNullOrWhiteSpace(obj[key]?.ToString()) ? fallback : obj[key]!.ToString().Trim();
        var address = Get("add");
        if (!int.TryParse(Get("port"), out var port) || port is < 1 or > 65535)
            throw new ArgumentException("VMess 端口无效。");
        if (!Guid.TryParse(Get("id"), out var id))
            throw new ArgumentException("VMess UUID 无效。");

        var network = NormalizeNetwork(Get("net", "tcp"));
        var security = Get("tls").Equals("tls", StringComparison.OrdinalIgnoreCase) ? "tls" : "none";
        var sni = Get("sni", Get("host", address));
        var stream = BuildStreamSettings(network, security, sni, Get("fp", "chrome"), Get("alpn"), Get("host"), Get("path", "/"), "auto", "", "", "", "", "", Get("path"));

        var outbound = new JsonObject
        {
            ["protocol"] = "vmess",
            ["settings"] = new JsonObject
            {
                ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = address,
                    ["port"] = port,
                    ["users"] = new JsonArray(new JsonObject
                    {
                        ["id"] = id.ToString(),
                        ["security"] = Get("scy", "auto")
                    })
                })
            },
            ["streamSettings"] = stream
        };

        ValidateNode(outbound);
        var remark = SanitizeNodeName(Get("ps")) ?? SanitizeNodeName(fallbackName) ?? BuildDefaultNodeName(outbound);
        return new NodeProfile { Name = remark, Outbound = outbound };
    }

    private static NodeProfile ParseShadowsocksUri(string text, string? fallbackName)
    {
        var body = text["ss://".Length..].Trim();
        var remark = "";
        var hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            remark = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
            body = body[..hashIdx];
        }
        var qIdx = body.IndexOf('?');
        if (qIdx >= 0) body = body[..qIdx];

        string method, password, host;
        int port;
        if (body.Contains('@'))
        {
            var atIdx = body.LastIndexOf('@');
            var userInfo = body[..atIdx];
            var hostPort = body[(atIdx + 1)..];
            if (!userInfo.Contains(':') && TryDecodeBase64Utf8(userInfo, out var decodedUser))
                userInfo = decodedUser;
            else
                userInfo = Uri.UnescapeDataString(userInfo);
            var sep = userInfo.IndexOf(':');
            if (sep <= 0) throw new ArgumentException("SS 链接认证信息无效。");
            method = userInfo[..sep];
            password = userInfo[(sep + 1)..];
            ParseHostPort(hostPort, out host, out port);
        }
        else
        {
            if (!TryDecodeBase64Utf8(body, out var decoded))
                throw new ArgumentException("SS 链接解码失败。");
            var atIdx = decoded.LastIndexOf('@');
            if (atIdx <= 0) throw new ArgumentException("SS 链接格式无效。");
            var userInfo = decoded[..atIdx];
            var sep = userInfo.IndexOf(':');
            if (sep <= 0) throw new ArgumentException("SS 链接认证信息无效。");
            method = userInfo[..sep];
            password = userInfo[(sep + 1)..];
            ParseHostPort(decoded[(atIdx + 1)..], out host, out port);
        }

        var outbound = new JsonObject
        {
            ["protocol"] = "shadowsocks",
            ["settings"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["address"] = host,
                    ["port"] = port,
                    ["method"] = method,
                    ["password"] = password
                })
            },
            ["streamSettings"] = new JsonObject { ["network"] = "tcp", ["security"] = "none" }
        };

        ValidateNode(outbound);
        var name = SanitizeNodeName(remark) ?? SanitizeNodeName(fallbackName) ?? BuildDefaultNodeName(outbound);
        return new NodeProfile { Name = name, Outbound = outbound };
    }

    private static void ParseHostPort(string hostPort, out string host, out int port)
    {
        if (!Uri.TryCreate("http://" + hostPort, UriKind.Absolute, out var u) || string.IsNullOrEmpty(u.Host) || u.Port is < 1 or > 65535)
            throw new ArgumentException("节点地址或端口格式无效。");
        host = u.IdnHost;
        port = u.Port;
    }

    private static Dictionary<string, string> ParseQuery(string rawQuery)
    {
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in rawQuery.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            var key = Uri.UnescapeDataString(pair[0]);
            var val = pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : "";
            if (!query.TryAdd(key, val))
                throw new ArgumentException("配置链接包含重复参数：" + key);
        }
        return query;
    }

    private static string NormalizeNetwork(string raw)
    {
        return raw.Trim().ToLowerInvariant() switch
        {
            "" or "none" or "tcp" or "raw" => "tcp",
            "xhttp" or "splithttp" => "xhttp",
            "ws" or "websocket" => "ws",
            "grpc" => "grpc",
            "httpupgrade" => "httpupgrade",
            var other => throw new ArgumentException($"暂不支持的传输方式：{other}（支持 tcp / xhttp / ws / grpc / httpupgrade）。")
        };
    }

    private static JsonObject BuildStreamSettings(
        string network, string security, string sni, string fp, string alpn,
        string hostHeader, string path, string mode, string pbk, string sid,
        string spx, string pqv, string extra, string serviceName)
    {
        var stream = new JsonObject
        {
            ["network"] = network,
            ["security"] = security
        };

        if (security == "reality")
        {
            var reality = new JsonObject
            {
                ["serverName"] = sni,
                ["fingerprint"] = string.IsNullOrEmpty(fp) ? "chrome" : fp,
                ["password"] = pbk,
                ["shortId"] = sid
            };
            if (!string.IsNullOrEmpty(spx)) reality["spiderX"] = spx;
            if (!string.IsNullOrEmpty(pqv)) reality["mldsa65Verify"] = pqv;
            stream["realitySettings"] = reality;
        }
        else if (security == "tls")
        {
            var tls = new JsonObject
            {
                ["serverName"] = sni,
                ["fingerprint"] = string.IsNullOrEmpty(fp) ? "chrome" : fp
            };
            if (!string.IsNullOrEmpty(alpn))
                tls["alpn"] = new JsonArray(alpn.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(s => JsonValue.Create(s.Trim())).ToArray());
            stream["tlsSettings"] = tls;
        }

        // Parse obfsParam / hostHeader: some exports embed xHTTP extra JSON like {"":{"xPaddingBytes":"...","noGRPCHeader":true}}.
        var (cleanHostHeader, obfsExtra) = ParseHostAndExtra(hostHeader, network);

        if (network == "xhttp")
        {
            var xhttp = new JsonObject
            {
                ["host"] = cleanHostHeader,
                ["path"] = string.IsNullOrEmpty(path) ? "/" : path,
                ["mode"] = string.IsNullOrEmpty(mode) ? "auto" : mode
            };
            if (!string.IsNullOrEmpty(extra))
            {
                xhttp["extra"] = JsonNode.Parse(extra) as JsonObject
                    ?? throw new ArgumentException("xHTTP extra 必须是有效的 JSON 对象。");
            }
            else if (obfsExtra != null)
            {
                xhttp["extra"] = obfsExtra;
            }
            stream["xhttpSettings"] = xhttp;
        }
        else if (network == "ws")
        {
            var ws = new JsonObject { ["path"] = string.IsNullOrEmpty(path) ? "/" : path };
            if (!string.IsNullOrEmpty(cleanHostHeader))
                ws["host"] = cleanHostHeader;
            stream["wsSettings"] = ws;
        }
        else if (network == "grpc")
        {
            var grpc = new JsonObject
            {
                ["serviceName"] = !string.IsNullOrEmpty(serviceName) ? serviceName : path.TrimStart('/')
            };
            if (mode.Equals("multi", StringComparison.OrdinalIgnoreCase)) grpc["multiMode"] = true;
            if (!string.IsNullOrEmpty(cleanHostHeader)) grpc["authority"] = cleanHostHeader;
            stream["grpcSettings"] = grpc;
        }
        else if (network == "httpupgrade")
        {
            var hu = new JsonObject { ["path"] = string.IsNullOrEmpty(path) ? "/" : path };
            if (!string.IsNullOrEmpty(cleanHostHeader)) hu["host"] = cleanHostHeader;
            stream["httpupgradeSettings"] = hu;
        }

        return stream;
    }

    private static (string Host, JsonObject? Extra) ParseHostAndExtra(string raw, string network)
    {
        if (string.IsNullOrWhiteSpace(raw)) return ("", null);
        var t = raw.Trim();
        if (!t.StartsWith('{')) return (t, null);

        try
        {
            if (JsonNode.Parse(t) is JsonObject o)
            {
                // Format A: {"Host": "cdn.example.com"} or {"host": "cdn.example.com"}
                foreach (var kv in o)
                {
                    if (kv.Key.Equals("host", StringComparison.OrdinalIgnoreCase) && kv.Value is JsonValue val)
                        return (val.ToString().Trim(), null);
                }

                // Format B (xHTTP client JSON): {"<hostOrEmpty>": {"xPaddingBytes": "...", "noGRPCHeader": true}}
                if (network == "xhttp" && o.Count == 1)
                {
                    var only = o.First();
                    if (only.Value is JsonObject extraObj)
                        return (only.Key.Trim(), (JsonObject)extraObj.DeepClone());
                }

                // Format C (direct xHTTP extra object): {"xPaddingBytes": "...", ...}
                if (network == "xhttp")
                    return ("", (JsonObject)o.DeepClone());

                // Never leak raw JSON object into a hostname field.
                return ("", null);
            }
        }
        catch { }

        return ("", null);
    }

    public static void NormalizeOutbound(JsonObject node)
    {
        if (node["streamSettings"] is JsonObject stream)
        {
            var net = stream["network"]?.ToString();
            if (string.IsNullOrEmpty(net) || net.Equals("raw", StringComparison.OrdinalIgnoreCase))
                stream["network"] = "tcp";
            if (stream["security"] == null)
                stream["security"] = "none";

            // Auto-heal previously migrated/imported xHTTP nodes whose 'host' mistakenly held raw obfsParam JSON.
            if (stream["xhttpSettings"] is JsonObject xhttp && xhttp["host"]?.ToString() is { Length: > 0 } rawHost && rawHost.TrimStart().StartsWith('{'))
            {
                var (repairedHost, extraObj) = ParseHostAndExtra(rawHost, "xhttp");
                xhttp["host"] = repairedHost;
                if (extraObj != null && xhttp["extra"] == null)
                    xhttp["extra"] = extraObj;
            }
        }
    }

    public static void ValidateNode(JsonObject node)
    {
        var protocol = node["protocol"]?.ToString()?.ToLowerInvariant();
        if (protocol is not ("vless" or "trojan" or "vmess" or "shadowsocks"))
            throw new ArgumentException("不支持的协议类型，请导入 VLESS / Trojan / VMess / Shadowsocks 配置。");

        if (protocol is "vless" or "vmess")
        {
            var servers = node["settings"]?["vnext"] as JsonArray;
            if (servers?.Count != 1 || servers[0]?["users"] is not JsonArray users || users.Count != 1 ||
                !Guid.TryParse(users[0]?["id"]?.ToString(), out _) ||
                string.IsNullOrWhiteSpace(servers[0]?["address"]?.ToString()) ||
                !int.TryParse(servers[0]?["port"]?.ToString(), out var port) || port is < 1 or > 65535)
                throw new ArgumentException("节点缺少完整的服务器地址、端口或有效 UUID。");
        }
        else
        {
            var servers = node["settings"]?["servers"] as JsonArray;
            if (servers?.Count != 1 ||
                string.IsNullOrWhiteSpace(servers[0]?["address"]?.ToString()) ||
                !int.TryParse(servers[0]?["port"]?.ToString(), out var port) || port is < 1 or > 65535 ||
                string.IsNullOrWhiteSpace(servers[0]?["password"]?.ToString()))
                throw new ArgumentException("节点缺少完整的服务器地址、端口或认证密码。");
        }

        if (node["streamSettings"] is JsonObject stream)
        {
            var network = stream["network"]?.ToString()?.ToLowerInvariant() ?? "tcp";
            if (network is not ("tcp" or "raw" or "xhttp" or "ws" or "grpc" or "httpupgrade"))
                throw new ArgumentException("不支持的传输方式：" + network);

            var security = stream["security"]?.ToString()?.ToLowerInvariant() ?? "none";
            if (security is not ("none" or "tls" or "reality"))
                throw new ArgumentException("不支持的加密层类型：" + security);

            if (security == "reality" &&
                string.IsNullOrWhiteSpace(stream["realitySettings"]?["password"]?.ToString()) &&
                string.IsNullOrWhiteSpace(stream["realitySettings"]?["publicKey"]?.ToString()))
                throw new ArgumentException("REALITY 节点缺少服务器公钥。");

            if (stream["tlsSettings"]?["allowInsecure"]?.ToString().Equals("true", StringComparison.OrdinalIgnoreCase) == true)
                throw new ArgumentException("当前核心不支持关闭证书校验（allowInsecure），请使用有效证书配置。");

            if (stream["xhttpSettings"]?["downloadSettings"] != null || stream["xhttpSettings"]?["extra"]?["downloadSettings"] != null)
                throw new ArgumentException("暂不支持 xHTTP 独立 downloadSettings 配置，请使用未分离下载端点的配置。");

            var xhttpHost = stream["xhttpSettings"]?["host"]?.ToString();
            if (!string.IsNullOrEmpty(xhttpHost) && (xhttpHost.Contains('{') || xhttpHost.Contains('}') || xhttpHost.Contains('"')))
                throw new ArgumentException("xHTTP host 参数格式无效。");
        }
    }

    public static string GetServerHost(JsonObject node)
    {
        var protocol = node["protocol"]?.ToString()?.ToLowerInvariant();
        if (protocol is "vless" or "vmess")
            return node["settings"]?["vnext"]?[0]?["address"]?.ToString()?.Trim() ?? "";
        return node["settings"]?["servers"]?[0]?["address"]?.ToString()?.Trim() ?? "";
    }

    public static int GetServerPort(JsonObject node)
    {
        var protocol = node["protocol"]?.ToString()?.ToLowerInvariant();
        var raw = protocol is "vless" or "vmess"
            ? node["settings"]?["vnext"]?[0]?["port"]?.ToString()
            : node["settings"]?["servers"]?[0]?["port"]?.ToString();
        return int.TryParse(raw, out var p) ? p : 0;
    }

    public static string GetEndpointDisplay(JsonObject node)
    {
        var host = GetServerHost(node);
        var port = GetServerPort(node);
        if (string.IsNullOrEmpty(host)) return "-";
        return $"{host}:{port}";
    }

    public static string GetTransportSummary(JsonObject node)
    {
        var protocol = node["protocol"]?.ToString()?.ToLowerInvariant() ?? "";
        var stream = node["streamSettings"] as JsonObject;
        var network = stream?["network"]?.ToString()?.ToLowerInvariant() ?? "tcp";
        var security = stream?["security"]?.ToString()?.ToLowerInvariant() ?? "none";
        var flow = node["settings"]?["vnext"]?[0]?["users"]?[0]?["flow"]?.ToString() ?? "";

        var netText = network switch
        {
            "xhttp" => "xHTTP",
            "ws" => "WebSocket",
            "grpc" => "gRPC",
            "httpupgrade" => "HTTPUpgrade",
            _ => "TCP"
        };
        var secText = security switch
        {
            "reality" => !string.IsNullOrEmpty(flow) ? "增强流控" : "增强加密",
            "tls" => !string.IsNullOrEmpty(flow) ? "TLS 流控" : "TLS",
            _ => protocol == "shadowsocks" ? "对称加密" : "标准通道"
        };
        return $"{netText} · {secText}";
    }

    public static string GetNodeFingerprint(JsonObject node)
    {
        var host = GetServerHost(node).ToLowerInvariant();
        var port = GetServerPort(node);
        var proto = node["protocol"]?.ToString()?.ToLowerInvariant() ?? "";
        var net = node["streamSettings"]?["network"]?.ToString()?.ToLowerInvariant() ?? "tcp";
        var sec = node["streamSettings"]?["security"]?.ToString()?.ToLowerInvariant() ?? "none";
        var path = node["streamSettings"]?["xhttpSettings"]?["path"]?.ToString()
                   ?? node["streamSettings"]?["wsSettings"]?["path"]?.ToString()
                   ?? node["streamSettings"]?["grpcSettings"]?["serviceName"]?.ToString()
                   ?? "";
        var auth = proto is "vless" or "vmess"
            ? node["settings"]?["vnext"]?[0]?["users"]?[0]?["id"]?.ToString() ?? ""
            : node["settings"]?["servers"]?[0]?["password"]?.ToString() ?? "";
        var raw = $"{proto}|{host}|{port}|{net}|{sec}|{path}|{auth}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
    }

    public static JsonObject Build(JsonObject node, BuildOptions options)
    {
        ValidateNode(node);
        if (options.SocksPort is < 1 or > 65535) throw new ArgumentException("本地 SOCKS 端口无效。");
        if (options.HttpPort is < 1 or > 65535 || options.HttpPort == options.SocksPort)
            throw new ArgumentException("本地 HTTP 端口无效或与 SOCKS 端口冲突。");

        var hasInterface = !string.IsNullOrWhiteSpace(options.NetworkInterface);
        var proxy = PrepareProxyOutbound(node, options.NetworkInterface, options.HasGlobalIpv6, "proxy");

        var inbounds = new JsonArray
        {
            new JsonObject
            {
                ["tag"] = "socks-in",
                ["listen"] = "127.0.0.1",
                ["port"] = options.SocksPort,
                ["protocol"] = "socks",
                ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = true, ["ip"] = "127.0.0.1" },
                ["sniffing"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["destOverride"] = new JsonArray("http", "tls", "quic")
                }
            },
            new JsonObject
            {
                ["tag"] = "http-in",
                ["listen"] = "127.0.0.1",
                ["port"] = options.HttpPort,
                ["protocol"] = "http",
                ["settings"] = new JsonObject { ["allowTransparent"] = false },
                ["sniffing"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["destOverride"] = new JsonArray("http", "tls", "quic")
                }
            }
        };

        if (options.EnableTun)
        {
            var routeTable = new JsonArray();
            if (options.LanBypass)
            {
                foreach (var cidr in PublicIpv4Routes) routeTable.Add(cidr);
                routeTable.Add("2000::/3");
            }
            else
            {
                routeTable.Add("0.0.0.0/0");
                routeTable.Add("::/0");
            }

            var tunSettings = new JsonObject
            {
                ["name"] = string.IsNullOrWhiteSpace(options.TunAdapterName) ? DefaultTunName : options.TunAdapterName,
                ["mtu"] = options.TunMtu is >= 1280 and <= 1500 ? options.TunMtu : 1400,
                ["gateway"] = new JsonArray("172.31.255.1/30", "fdfe:6e65:746c::1/126"),
                ["dns"] = new JsonArray("1.1.1.1", "8.8.8.8"),
                ["autoSystemRoutingTable"] = routeTable,
                ["autoOutboundsInterface"] = hasInterface ? options.NetworkInterface : "auto",
                ["autoSystemWfpBlockLeak"] = options.LanBypass
                    ? new JsonArray("dns", "misconfigtun")
                    : new JsonArray("all")
            };

            inbounds.Add(new JsonObject
            {
                ["tag"] = "tun-in",
                ["protocol"] = "tun",
                ["settings"] = tunSettings,
                ["sniffing"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["destOverride"] = new JsonArray("http", "tls", "quic")
                }
            });
        }

        // Dedicated loop-free bootstrap DNS exclusively for resolving the remote node domain over the egress NIC.
        var dnsServers = BuildBootstrapDnsList(options.BootstrapDnsServers);
        var dnsServerNodes = new JsonArray();
        foreach (var ip in dnsServers)
            dnsServerNodes.Add(new JsonObject { ["address"] = ip, ["port"] = 53 });

        var dns = new JsonObject
        {
            ["tag"] = "dns-internal",
            ["hosts"] = new JsonObject { ["localhost"] = "127.0.0.1" },
            ["queryStrategy"] = options.HasGlobalIpv6 ? "UseIP" : "UseIPv4",
            ["servers"] = dnsServerNodes
        };

        var directEgress = new JsonObject
        {
            ["tag"] = "direct-egress",
            ["protocol"] = "freedom"
        };
        if (hasInterface)
        {
            directEgress["streamSettings"] = new JsonObject
            {
                ["sockopt"] = new JsonObject { ["interface"] = options.NetworkInterface }
            };
        }

        var outbounds = new JsonArray { proxy, directEgress };
        var rules = new JsonArray
        {
            // Rule #1: Internal bootstrap DNS ONLY -> egress NIC directly (never loops into proxy/TUN).
            new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray("dns-internal"),
                ["outboundTag"] = "direct-egress"
            }
        };

        if (options.DisableQuic)
        {
            outbounds.Add(new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" });
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["network"] = "udp",
                ["port"] = "443",
                ["outboundTag"] = "block"
            });
        }

        if (options.LanBypass)
        {
            var directLan = new JsonObject
            {
                ["tag"] = "direct-lan",
                ["protocol"] = "freedom"
            };
            // In TUN mode, autoOutboundsInterface overrides unbound outbounds; pin direct-lan to secondary LAN NIC if present.
            if (!string.IsNullOrWhiteSpace(options.LanInterface))
            {
                directLan["streamSettings"] = new JsonObject
                {
                    ["sockopt"] = new JsonObject { ["interface"] = options.LanInterface }
                };
            }
            outbounds.Add(directLan);

            var lanIps = new JsonArray();
            foreach (var cidr in PrivateLanCidrs) lanIps.Add(cidr);
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = lanIps,
                ["outboundTag"] = "direct-lan"
            });
        }

        // All remaining user traffic goes strictly through proxy (no public direct fallback).
        rules.Add(new JsonObject
        {
            ["type"] = "field",
            ["network"] = "tcp,udp",
            ["outboundTag"] = "proxy"
        });

        return new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["dns"] = dns,
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = "AsIs",
                ["rules"] = rules
            }
        };
    }

    // Builds a single lightweight multi-outbound Xray config for fast parallel latency testing (no TUN, no routes).
    public static JsonObject BuildBatchProbe(
        IReadOnlyList<(NodeProfile Profile, int LocalPort)> items,
        string networkInterface,
        IReadOnlyList<string> bootstrapDnsServers,
        bool hasGlobalIpv6)
    {
        if (items.Count == 0) throw new ArgumentException("没有可测试的配置节点。");
        var hasInterface = !string.IsNullOrWhiteSpace(networkInterface);
        var inbounds = new JsonArray();
        var outbounds = new JsonArray();
        var rules = new JsonArray();

        var dnsServers = BuildBootstrapDnsList(bootstrapDnsServers);
        var dnsServerNodes = new JsonArray();
        foreach (var ip in dnsServers)
            dnsServerNodes.Add(new JsonObject { ["address"] = ip, ["port"] = 53 });

        var directEgress = new JsonObject { ["tag"] = "direct-egress", ["protocol"] = "freedom" };
        if (hasInterface)
            directEgress["streamSettings"] = new JsonObject { ["sockopt"] = new JsonObject { ["interface"] = networkInterface } };
        outbounds.Add(directEgress);

        rules.Add(new JsonObject
        {
            ["type"] = "field",
            ["inboundTag"] = new JsonArray("dns-internal"),
            ["outboundTag"] = "direct-egress"
        });

        for (var i = 0; i < items.Count; i++)
        {
            var inTag = $"probe-in-{i}";
            var outTag = $"probe-out-{i}";
            ValidateNode(items[i].Profile.Outbound);

            inbounds.Add(new JsonObject
            {
                ["tag"] = inTag,
                ["listen"] = "127.0.0.1",
                ["port"] = items[i].LocalPort,
                ["protocol"] = "socks",
                ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = false, ["ip"] = "127.0.0.1" }
            });

            outbounds.Add(PrepareProxyOutbound(items[i].Profile.Outbound, networkInterface, hasGlobalIpv6, outTag));
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray(inTag),
                ["outboundTag"] = outTag
            });
        }

        return new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "error" },
            ["dns"] = new JsonObject
            {
                ["tag"] = "dns-internal",
                ["hosts"] = new JsonObject { ["localhost"] = "127.0.0.1" },
                ["queryStrategy"] = hasGlobalIpv6 ? "UseIP" : "UseIPv4",
                ["servers"] = dnsServerNodes
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = "AsIs",
                ["rules"] = rules
            }
        };
    }

    private static JsonObject PrepareProxyOutbound(JsonObject node, string networkInterface, bool hasGlobalIpv6, string tag)
    {
        var proxy = (JsonObject)node.DeepClone();
        proxy["tag"] = tag;
        if (proxy["streamSettings"] is not JsonObject stream)
        {
            stream = new JsonObject { ["network"] = "tcp", ["security"] = "none" };
            proxy["streamSettings"] = stream;
        }

        var sockopt = new JsonObject
        {
            ["domainStrategy"] = hasGlobalIpv6 ? "ForceIP" : "ForceIPv4",
            ["tcpKeepAliveIdle"] = 60,
            ["tcpKeepAliveInterval"] = 30,
            ["tcpNoDelay"] = true
        };
        if (!string.IsNullOrWhiteSpace(networkInterface))
            sockopt["interface"] = networkInterface;
        if (hasGlobalIpv6)
        {
            sockopt["happyEyeballs"] = new JsonObject
            {
                ["tryDelayMs"] = 250,
                ["prioritizeIPv6"] = false,
                ["interleave"] = 2,
                ["maxConcurrentTry"] = 4
            };
        }
        stream["sockopt"] = sockopt;
        return proxy;
    }

    private static List<string> BuildBootstrapDnsList(IReadOnlyList<string> preferred)
    {
        var list = new List<string>();
        void AddIfValid(string raw)
        {
            if (!IPAddress.TryParse(raw, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return;
            if (IPAddress.IsLoopback(ip)) return;
            var str = ip.ToString();
            if (str.StartsWith("172.31.255.", StringComparison.Ordinal)) return;
            if (!list.Contains(str, StringComparer.Ordinal)) list.Add(str);
        }

        // Fast public anycast DNS first to avoid multi-second timeouts on unreachable internal DNS,
        // with the selected NIC's own DNS/gateway servers right behind as fallback.
        AddIfValid("223.5.5.5");
        AddIfValid("119.29.29.29");
        if (preferred != null)
            foreach (var p in preferred) AddIfValid(p);
        return list;
    }

    private static string? SanitizeNodeName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var clean = raw.Trim();
        if (clean.Length > 60) clean = clean[..60];
        return clean;
    }

    private static string BuildDefaultNodeName(JsonObject node)
    {
        var host = GetServerHost(node);
        var port = GetServerPort(node);
        return string.IsNullOrEmpty(host) ? "链路节点" : $"{host}:{port}";
    }

    private static bool TryDecodeBase64Utf8(string input, out string decoded)
    {
        decoded = "";
        var clean = input.Trim().Replace('-', '+').Replace('_', '/');
        var mod = clean.Length % 4;
        if (mod == 2) clean += "==";
        else if (mod == 3) clean += "=";
        else if (mod == 1) return false;
        try
        {
            var bytes = Convert.FromBase64String(clean);
            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
