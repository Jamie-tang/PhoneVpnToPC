using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace NetLink;

public sealed class NetworkAdapterInfo
{
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public NetworkInterfaceType InterfaceType { get; init; }
    public string Ipv4Address { get; init; } = "";
    public string GatewayIpv4 { get; init; } = "";
    public IReadOnlyList<string> DnsServersIpv4 { get; init; } = Array.Empty<string>();
    public bool HasGlobalIpv6 { get; init; }
    public bool IsPreferredEgress { get; init; }

    public string DisplayText => string.IsNullOrEmpty(GatewayIpv4)
        ? $"{Name}  ({Ipv4Address})"
        : $"{Name}  ({Ipv4Address} → 网关 {GatewayIpv4})";

    public override string ToString() => DisplayText;
}

public static class NetworkHelper
{
    private static readonly string[] ExcludedAdapterKeywords =
    {
        "NetLinkTun", "wintun", "tap-windows", "tailscale", "zerotier",
        "vmware", "virtualbox", "vethernet", "wsl", "hyper-v", "loopback"
    };

    private static readonly string[] PreferredEgressDescriptionKeywords =
    {
        "wi-fi", "wifi", "wireless", "wlan", "802.11", "usb", "rndis", "ncm", "apple"
    };

    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static List<NetworkAdapterInfo> GetActiveAdapters()
    {
        var list = new List<NetworkAdapterInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            if (IsExcludedAdapter(nic.Name, nic.Description)) continue;

            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); }
            catch { continue; }

            var ipv4 = props.UnicastAddresses
                .Select(a => a.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IsApipa(a) && !IPAddress.IsLoopback(a));
            if (ipv4 == null) continue;

            var gateway = props.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));

            var dnsList = props.DnsAddresses
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                .Select(a => a.ToString())
                .Distinct(StringComparer.Ordinal)
                .ToList();
            if (gateway != null && !dnsList.Contains(gateway.ToString(), StringComparer.Ordinal))
                dnsList.Add(gateway.ToString());

            var hasGlobalV6 = props.UnicastAddresses
                .Select(a => a.Address)
                .Any(a => a.AddressFamily == AddressFamily.InterNetworkV6 && IsGlobalUnicastIpv6(a));

            var preferred = IsPreferredEgressAdapter(nic, ipv4, gateway);
            list.Add(new NetworkAdapterInfo
            {
                Name = nic.Name,
                Description = nic.Description,
                InterfaceType = nic.NetworkInterfaceType,
                Ipv4Address = ipv4.ToString(),
                GatewayIpv4 = gateway?.ToString() ?? "",
                DnsServersIpv4 = dnsList,
                HasGlobalIpv6 = hasGlobalV6,
                IsPreferredEgress = preferred
            });
        }

        return list
            .OrderByDescending(a => !string.IsNullOrEmpty(a.GatewayIpv4))
            .ThenByDescending(a => a.IsPreferredEgress)
            .ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    public static NetworkAdapterInfo? FindAdapterByName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        return GetActiveAdapters().FirstOrDefault(a => a.Name.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    public static NetworkAdapterInfo? FindAdapterByGateway(string gatewayIp)
    {
        if (!IPAddress.TryParse(gatewayIp, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return null;

        var target = ip.GetAddressBytes();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            if (IsExcludedAdapter(nic.Name, nic.Description)) continue;

            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); }
            catch { continue; }

            var sameSubnet = props.UnicastAddresses
                .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && a.IPv4Mask != null)
                .Any(a => !a.Address.Equals(ip) &&
                          a.Address.GetAddressBytes().Zip(target, (x, y) => (x, y))
                           .Zip(a.IPv4Mask.GetAddressBytes(), (p, mask) => (p.x & mask) == (p.y & mask))
                           .All(v => v));
            if (sameSubnet)
                return FindAdapterByName(nic.Name);
        }

        return null;
    }

    public static string? FindSecondaryLanInterface(string selectedEgressName)
    {
        var others = GetActiveAdapters()
            .Where(a => !a.Name.Equals(selectedEgressName, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(a => a.InterfaceType == NetworkInterfaceType.Ethernet)
            .ThenByDescending(a => !string.IsNullOrEmpty(a.GatewayIpv4))
            .ToList();
        return others.FirstOrDefault()?.Name;
    }

    private static bool IsExcludedAdapter(string name, string description)
    {
        var combined = (name + " " + description).ToLowerInvariant();
        return ExcludedAdapterKeywords.Any(k => combined.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsPreferredEgressAdapter(NetworkInterface nic, IPAddress ipv4, IPAddress? gateway)
    {
        if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) return true;
        var gw = gateway?.ToString() ?? "";
        if (gw.StartsWith("172.20.10.", StringComparison.Ordinal) ||
            gw.StartsWith("192.168.43.", StringComparison.Ordinal) ||
            gw.StartsWith("192.168.137.", StringComparison.Ordinal))
            return true;
        var ipStr = ipv4.ToString();
        if (ipStr.StartsWith("172.20.10.", StringComparison.Ordinal)) return true;
        var desc = (nic.Name + " " + nic.Description).ToLowerInvariant();
        return PreferredEgressDescriptionKeywords.Any(k => desc.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsApipa(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b[0] == 169 && b[1] == 254;
    }

    private static bool IsGlobalUnicastIpv6(IPAddress ip)
    {
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || IPAddress.IsLoopback(ip))
            return false;
        var b = ip.GetAddressBytes();
        // 2000::/3 global unicast range
        return (b[0] & 0xE0) == 0x20;
    }
}

public static class SystemProxyManager
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    private const string LanProxyOverride =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;<local>";
    private const string StrictProxyOverride = "localhost;127.*;<local>";

    private static readonly object SyncLock = new();

    private static string BackupPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetLink", "proxy-backup.json");

    private sealed class ProxySnapshot
    {
        public int? ProxyEnable { get; set; }
        public string? ProxyServer { get; set; }
        public string? ProxyOverride { get; set; }
        public string? AutoConfigURL { get; set; }
        public int AppliedPort { get; set; }
    }

    public static bool IsAppliedByUs => File.Exists(BackupPath);

    public static void Enable(int httpPort, bool lanBypass)
    {
        lock (SyncLock)
        {
            using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true)
                ?? throw new InvalidOperationException("无法打开当前用户的系统网络设置注册表项。");

            if (!File.Exists(BackupPath))
            {
                var snapshot = new ProxySnapshot
                {
                    ProxyEnable = key.GetValue("ProxyEnable") is int pe ? pe : null,
                    ProxyServer = key.GetValue("ProxyServer") as string,
                    ProxyOverride = key.GetValue("ProxyOverride") as string,
                    AutoConfigURL = key.GetValue("AutoConfigURL") as string,
                    AppliedPort = httpPort
                };
                Directory.CreateDirectory(Path.GetDirectoryName(BackupPath)!);
                File.WriteAllText(BackupPath, JsonSerializer.Serialize(snapshot), new UTF8Encoding(false));
            }

            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", $"127.0.0.1:{httpPort}", RegistryValueKind.String);
            key.SetValue("ProxyOverride", lanBypass ? LanProxyOverride : StrictProxyOverride, RegistryValueKind.String);
            NotifySystem();
        }
    }

    public static bool RestoreIfActive()
    {
        lock (SyncLock)
        {
            if (!File.Exists(BackupPath)) return false;

            ProxySnapshot? snapshot = null;
            try
            {
                snapshot = JsonSerializer.Deserialize<ProxySnapshot>(File.ReadAllText(BackupPath));
            }
            catch { }

            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
                if (key != null)
                {
                    if (snapshot?.ProxyEnable is int pe)
                        key.SetValue("ProxyEnable", pe, RegistryValueKind.DWord);
                    else
                        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);

                    RestoreStringValue(key, "ProxyServer", snapshot?.ProxyServer);
                    RestoreStringValue(key, "ProxyOverride", snapshot?.ProxyOverride);
                    RestoreStringValue(key, "AutoConfigURL", snapshot?.AutoConfigURL);
                    NotifySystem();
                }
            }
            finally
            {
                try { File.Delete(BackupPath); } catch { }
            }

            return true;
        }
    }

    private static void RestoreStringValue(RegistryKey key, string name, string? original)
    {
        if (original == null)
        {
            if (key.GetValue(name) != null) key.DeleteValue(name, throwOnMissingValue: false);
        }
        else
        {
            key.SetValue(name, original, RegistryValueKind.String);
        }
    }

    private static void NotifySystem()
    {
        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
