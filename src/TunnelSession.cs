using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace PhoneVpn;

public sealed class TunnelSession : IDisposable
{
    private Process? process;
    private string? folder;
    private readonly Action<string> log;
    private readonly IntPtr job;
    private volatile bool realityRejected;
    public bool Running => process is { HasExited: false };
    public int LocalPort { get; private set; }
    public string InterfaceName { get; private set; } = "";
    public string CorePath { get; }

    public TunnelSession(Action<string> log, string? corePath = null)
    {
        this.log = log;
        CorePath = corePath ?? Path.Combine(AppContext.BaseDirectory, "core", "xray.exe");
        job = Native.CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        var info = new Native.JobInfo();
        info.BasicLimitInformation.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE: only this app's child process.
        if (!Native.SetInformationJobObject(job, 9, ref info, (uint)Marshal.SizeOf<Native.JobInfo>()))
        { Native.CloseHandle(job); throw new System.ComponentModel.Win32Exception(); }
    }

    public static string FindPhoneInterface(string phone)
    {
        if (!IPAddress.TryParse(phone, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("请填写手机共享页面显示的 IPv4 地址。");
        var target = ip.GetAddressBytes();
        var matches = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.Name != "PhoneVpnTun")
            .SelectMany(n => n.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => new { Network = n, Address = a }))
            .Where(x => x.Address.Address.GetAddressBytes().Zip(target, (a, b) => (a, b)).Zip(x.Address.IPv4Mask.GetAddressBytes(), (p, mask) => (p.a & mask) == (p.b & mask)).All(v => v))
            .OrderByDescending(x => x.Address.PrefixLength).ToArray();
        if (matches.Length == 0) throw new InvalidOperationException("没有找到能直接连接手机的网卡。请先让电脑连接 iPhone 热点，再检测。");
        if (matches[0].Address.Address.Equals(ip)) throw new InvalidOperationException("填写的是电脑自己的地址，请填写手机共享页面中的 IP。");
        return matches[0].Network.Name;
    }

    public async Task Start(JsonObject node, string phone, bool tun)
    {
        if (Running) throw new InvalidOperationException("已有连接正在运行。");
        if (!File.Exists(CorePath)) throw new FileNotFoundException("缺少 core\\xray.exe，请使用完整解压后的程序目录。");
        InterfaceName = FindPhoneInterface(phone);
        realityRejected = false;
        LocalPort = FreePort();
        var config = TunnelConfig.Build(node, phone, InterfaceName, LocalPort, tun);
        folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PhoneVpn", "run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WindowsIdentity.GetCurrent().User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(folder).SetAccessControl(security);
        var path = Path.Combine(folder, "config.json");
        await File.WriteAllTextAsync(path, config.ToJsonString(TunnelConfig.JsonOptions));
        try
        {
            var check = new ProcessStartInfo(CorePath) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(CorePath)! };
            foreach (var arg in new[] { "run", "-test", "-c", path }) check.ArgumentList.Add(arg);
            using (var checker = Process.Start(check)!)
            {
                var output = checker.StandardOutput.ReadToEndAsync();
                var error = checker.StandardError.ReadToEndAsync();
                await checker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
                if (checker.ExitCode != 0) throw new InvalidOperationException("核心配置检查失败：" + await error + await output);
            }
            var start = new ProcessStartInfo(CorePath) { UseShellExecute = false, CreateNoWindow = false, WindowStyle = ProcessWindowStyle.Hidden, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(CorePath)! };
            foreach (var arg in new[] { "run", "-c", path }) start.ArgumentList.Add(arg);
            process = Process.Start(start)!;
            if (!Native.AssignProcessToJobObject(job, process.Handle)) throw new System.ComponentModel.Win32Exception();
            void CoreLog(string? line)
            {
                if (line == null) return;
                if (line.Contains("REALITY: received real certificate", StringComparison.Ordinal)) realityRejected = true;
                log(line);
            }
            process.OutputDataReceived += (_, e) => CoreLog(e.Data);
            process.ErrorDataReceived += (_, e) => CoreLog(e.Data);
            process.BeginOutputReadLine(); process.BeginErrorReadLine();
            for (var i = 0; i < 60; i++)
            {
                if (process.HasExited) throw new InvalidOperationException("核心启动失败，请查看运行日志。");
                if (tun)
                {
                    if (NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Name == "PhoneVpnTun" && n.OperationalStatus == OperationalStatus.Up))
                    { await Task.Delay(600); if (!Running) throw new InvalidOperationException("隧道初始化失败，请查看日志。"); return; }
                }
                else
                {
                    try { using var client = new TcpClient(); await client.ConnectAsync(IPAddress.Loopback, LocalPort).WaitAsync(TimeSpan.FromMilliseconds(200)); return; }
                    catch (SocketException) { }
                    catch (TimeoutException) { }
                }
                await Task.Delay(150);
            }
            throw new TimeoutException("等待核心就绪超时。");
        }
        catch { await Stop(); throw; }
    }

    public async Task ProbeTcp()
    {
        using var handler = new SocketsHttpHandler { Proxy = new WebProxy($"socks5://127.0.0.1:{LocalPort}"), UseProxy = true, ConnectTimeout = TimeSpan.FromSeconds(8) };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        using var response = await client.GetAsync("https://www.gstatic.com/generate_204", HttpCompletionOption.ResponseHeadersRead);
        response.EnsureSuccessStatusCode();
    }

    public async Task ProbeUdp()
    {
        try { await ProbeUdpAt(LocalPort); }
        catch (OperationCanceledException) when (realityRejected)
        {
            throw new IOException("UDP 隧道的 REALITY 认证未通过，服务器返回了普通网站证书。请核对节点实际使用 TLS 还是 REALITY，以及 SNI、公钥和 Short ID；此错误不代表手机热点无法连接。");
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException("UDP DNS 回包等待超时（15 秒）。TCP 成功不代表 UDP 隧道已连通，请查看此前的核心日志。");
        }
    }

    public static async Task ProbeUdpAt(int port)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        using var control = new TcpClient();
        await control.ConnectAsync(IPAddress.Loopback, port, token);
        var stream = control.GetStream();
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
        var greeting = new byte[2]; await stream.ReadExactlyAsync(greeting, token);
        if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("SOCKS5 协商失败。");
        await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, token);
        var reply = new byte[4]; await stream.ReadExactlyAsync(reply, token);
        if (reply[0] != 5 || reply[1] != 0) throw new IOException("核心拒绝 UDP 转发。");
        IPAddress relay;
        if (reply[3] is 1 or 4)
        { var address = new byte[reply[3] == 1 ? 4 : 16]; await stream.ReadExactlyAsync(address, token); relay = new IPAddress(address); }
        else throw new IOException("核心返回了不支持的 UDP 转发地址。");
        var portBytes = new byte[2]; await stream.ReadExactlyAsync(portBytes, token);
        if (relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any)) relay = IPAddress.Loopback;
        var relayPort = portBytes[0] * 256 + portBytes[1];
        var transaction = System.Security.Cryptography.RandomNumberGenerator.GetBytes(2);
        byte[] dns = { transaction[0], transaction[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1 };
        var packet = new byte[] { 0, 0, 0, 1, 1, 1, 1, 1, 0, 53 }.Concat(dns).ToArray();
        using var udp = new UdpClient(relay.AddressFamily);
        udp.Connect(relay, relayPort);
        await udp.SendAsync(packet, token);
        var result = await udp.ReceiveAsync(token);
        var data = result.Buffer;
        var header = data.Length >= 4 ? data[3] switch { 1 => 10, 4 => 22, 3 when data.Length >= 5 => 7 + data[4], _ => int.MaxValue } : int.MaxValue;
        if (header == int.MaxValue || data.Length < header + 12 || data[0] != 0 || data[1] != 0 || data[2] != 0 || data[header] != transaction[0] || data[header + 1] != transaction[1] || (data[header + 2] & 128) == 0 || (data[header + 3] & 15) != 0 || data[header + 6] * 256 + data[header + 7] == 0)
            throw new IOException("没有收到有效的 UDP DNS 回包。");
    }

    public async Task Stop()
    {
        if (process != null)
        {
            if (!process.HasExited)
            {
                // Let Xray close Wintun and restore routes/settings before forcing exit.
                if (Native.AttachConsole((uint)process.Id))
                {
                    Native.SetConsoleCtrlHandler(IntPtr.Zero, true);
                    Native.GenerateConsoleCtrlEvent(0, 0);
                    try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); }
                    catch (TimeoutException) { }
                    finally { Native.FreeConsole(); Native.SetConsoleCtrlHandler(IntPtr.Zero, false); }
                }
                if (!process.HasExited) { log("核心未响应正常退出，正在结束本程序的核心进程。"); process.Kill(); await process.WaitForExitAsync(); }
                else log("核心已正常退出。");
            }
            process.Dispose(); process = null;
        }
        if (folder != null)
        {
            // Only delete the exact session file and now-empty directory created by this instance.
            try { File.Delete(Path.Combine(folder, "config.json")); Directory.Delete(folder); }
            catch (IOException) { log("临时配置清理失败，请关闭程序后清理 %LOCALAPPDATA%\\PhoneVpn 中的 run 目录。"); }
            folder = null;
        }
    }

    private static int FreePort()
    { var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop(); return port; }
    public void Dispose() { Stop().GetAwaiter().GetResult(); Native.CloseHandle(job); }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)] public struct BasicLimit { public long A, B; public uint LimitFlags; public UIntPtr C, D; public uint E; public UIntPtr F; public uint G, H; }
        [StructLayout(LayoutKind.Sequential)] public struct IoCounters { public ulong A, B, C, D, E, F; }
        [StructLayout(LayoutKind.Sequential)] public struct JobInfo { public BasicLimit BasicLimitInformation; public IoCounters IoInfo; public UIntPtr A, B, C, D; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr CreateJobObject(IntPtr attr, string? name);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetInformationJobObject(IntPtr job, int type, ref JobInfo info, uint length);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] public static extern bool AttachConsole(uint id);
        [DllImport("kernel32.dll")] public static extern bool FreeConsole();
        [DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr callback, bool add);
        [DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
    }
}
