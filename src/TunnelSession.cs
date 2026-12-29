using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetLink;

public sealed class TunnelSession : IDisposable
{
    private Process? process;
    private string? folder;
    private readonly Action<string> log;
    private readonly IntPtr job;
    private readonly object errLock = new();
    private readonly List<string> recentErrors = new();
    private volatile bool realityRejected;

    public bool Running => process is { HasExited: false };
    public int LocalPort => SocksPort;
    public int SocksPort { get; private set; }
    public int HttpPort { get; private set; }
    public string InterfaceName { get; private set; } = "";
    public bool TunEnabled { get; private set; }
    public string CorePath { get; }

    public TunnelSession(Action<string> log, string? corePath = null)
    {
        this.log = log;
        CorePath = corePath ?? Path.Combine(AppContext.BaseDirectory, "core", "xray.exe");
        job = CreateKillOnCloseJob();
    }

    public static void CleanupStaleRunFolders()
    {
        try
        {
            var baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLink");
            if (!Directory.Exists(baseDir)) return;
            var cutoff = DateTime.UtcNow.AddHours(-1);
            foreach (var dir in Directory.GetDirectories(baseDir, "run-*"))
            {
                try
                {
                    if (Directory.GetCreationTimeUtc(dir) < cutoff)
                        Directory.Delete(dir, recursive: true);
                }
                catch { }
            }
        }
        catch { }
    }

    public async Task StartAsync(JsonObject node, BuildOptions options, CancellationToken ct = default)
    {
        if (Running) throw new InvalidOperationException("已有链路正在运行，请先断开后再切换。");
        if (!File.Exists(CorePath))
            throw new FileNotFoundException("缺少核心程序 core\\xray.exe，请使用完整解压后的程序目录。");

        realityRejected = false;
        lock (errLock) recentErrors.Clear();

        SocksPort = ResolvePort(options.SocksPort, excludePort: 0);
        HttpPort = ResolvePort(options.HttpPort, excludePort: SocksPort);
        InterfaceName = options.NetworkInterface;
        TunEnabled = options.EnableTun;

        var buildOptions = new BuildOptions
        {
            NetworkInterface = options.NetworkInterface,
            LanInterface = options.LanInterface,
            BootstrapDnsServers = options.BootstrapDnsServers,
            HasGlobalIpv6 = options.HasGlobalIpv6,
            SocksPort = SocksPort,
            HttpPort = HttpPort,
            EnableTun = options.EnableTun,
            LanBypass = options.LanBypass,
            DisableQuic = options.DisableQuic,
            TunAdapterName = string.IsNullOrWhiteSpace(options.TunAdapterName) ? TunnelConfig.DefaultTunName : options.TunAdapterName,
            TunMtu = options.TunMtu
        };

        var config = TunnelConfig.Build(node, buildOptions);
        folder = CreateProtectedRunFolder("run-");
        var configPath = Path.Combine(folder, "config.json");
        await File.WriteAllTextAsync(configPath, config.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false), ct);

        try
        {
            var start = new ProcessStartInfo(CorePath)
            {
                UseShellExecute = false,
                CreateNoWindow = false,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(CorePath)!
            };
            start.ArgumentList.Add("run");
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(configPath);

            process = Process.Start(start) ?? throw new InvalidOperationException("无法启动转发核心进程。");
            if (!Native.AssignProcessToJobObject(job, process.Handle))
                throw new System.ComponentModel.Win32Exception();

            process.OutputDataReceived += (_, e) => HandleCoreOutput(e.Data);
            process.ErrorDataReceived += (_, e) => HandleCoreOutput(e.Data);
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            var sw = Stopwatch.StartNew();
            var maxWait = TimeSpan.FromSeconds(buildOptions.EnableTun ? 12 : 8);
            while (sw.Elapsed < maxWait)
            {
                ct.ThrowIfCancellationRequested();
                if (process.HasExited)
                {
                    await Task.Delay(80, ct);
                    throw new InvalidOperationException(BuildStartupFailureMessage());
                }

                var socksReady = await TryConnectLoopbackAsync(SocksPort, ct);
                if (socksReady)
                {
                    if (!buildOptions.EnableTun) return;

                    var tunReady = NetworkInterface.GetAllNetworkInterfaces()
                        .Any(n => n.Name.Equals(buildOptions.TunAdapterName, StringComparison.OrdinalIgnoreCase) &&
                                  n.OperationalStatus == OperationalStatus.Up);
                    if (tunReady)
                    {
                        await Task.Delay(300, ct);
                        if (!Running) throw new InvalidOperationException(BuildStartupFailureMessage());
                        return;
                    }
                }

                await Task.Delay(80, ct);
            }

            throw new TimeoutException(buildOptions.EnableTun
                ? "等待虚拟网卡就绪超时，请确认已授予管理员权限并查看运行日志。"
                : "等待本地转发服务就绪超时。");
        }
        catch
        {
            await StopAsync();
            throw;
        }
    }

    public async Task<int> ProbeTcpAsync(int timeoutSeconds = 8, CancellationToken ct = default)
    {
        try
        {
            return await ProbeTcpAtAsync(SocksPort, timeoutSeconds, ct);
        }
        catch (Exception) when (realityRejected)
        {
            throw new IOException("远端握手校验未通过（返回了常规网站证书），请核对节点加密参数（SNI / 公钥 / Short ID）。");
        }
        catch (Exception ex) when (ex.InnerException != null && ex.Message.Contains("see inner exception", StringComparison.OrdinalIgnoreCase))
        {
            var detail = ex.InnerException.InnerException?.Message ?? ex.InnerException.Message;
            throw new IOException($"加密通道握手失败：{detail}", ex);
        }
    }

    public async Task<int> ProbeUdpAsync(int timeoutSeconds = 6, CancellationToken ct = default)
    {
        try
        {
            return await ProbeUdpAtAsync(SocksPort, timeoutSeconds, ct);
        }
        catch (OperationCanceledException) when (realityRejected)
        {
            throw new IOException("UDP 通道握手校验未通过，请核对节点加密参数。");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"UDP DNS 探测超时（{timeoutSeconds} 秒）。");
        }
    }

    public static async Task<int> ProbeTcpAtAsync(int socksPort, int timeoutSeconds = 8, CancellationToken ct = default)
    {
        string[] urls =
        {
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204"
        };

        Exception? lastError = null;
        foreach (var url in urls)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
                using var handler = new SocketsHttpHandler
                {
                    Proxy = new WebProxy($"socks5://127.0.0.1:{socksPort}"),
                    UseProxy = true,
                    ConnectTimeout = TimeSpan.FromSeconds(Math.Min(timeoutSeconds, 6)),
                    PooledConnectionLifetime = TimeSpan.Zero
                };
                using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
                var sw = Stopwatch.StartNew();
                using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                response.EnsureSuccessStatusCode();
                sw.Stop();
                return Math.Max(1, (int)sw.ElapsedMilliseconds);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex;
            }
        }

        throw lastError ?? new TimeoutException("TCP 连通性探测超时。");
    }

    public static async Task<int> ProbeUdpAtAsync(int socksPort, int timeoutSeconds = 6, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        var token = cts.Token;

        var sw = Stopwatch.StartNew();
        using var control = new TcpClient();
        await control.ConnectAsync(IPAddress.Loopback, socksPort, token);
        var stream = control.GetStream();
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
        var greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, token);
        if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("SOCKS5 协商失败。");

        await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, token);
        var reply = new byte[4];
        await stream.ReadExactlyAsync(reply, token);
        if (reply[0] != 5 || reply[1] != 0) throw new IOException("核心拒绝 UDP 转发。");

        IPAddress relay;
        if (reply[3] is 1 or 4)
        {
            var address = new byte[reply[3] == 1 ? 4 : 16];
            await stream.ReadExactlyAsync(address, token);
            relay = new IPAddress(address);
        }
        else throw new IOException("核心返回了不支持的 UDP 转发地址。");

        var portBytes = new byte[2];
        await stream.ReadExactlyAsync(portBytes, token);
        if (relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any)) relay = IPAddress.Loopback;
        var relayPort = portBytes[0] * 256 + portBytes[1];

        var transaction = System.Security.Cryptography.RandomNumberGenerator.GetBytes(2);
        byte[] dns =
        {
            transaction[0], transaction[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1
        };
        var packet = new byte[] { 0, 0, 0, 1, 1, 1, 1, 1, 0, 53 }.Concat(dns).ToArray();

        using var udp = new UdpClient(relay.AddressFamily);
        udp.Connect(relay, relayPort);
        await udp.SendAsync(packet, token);
        var result = await udp.ReceiveAsync(token);
        var data = result.Buffer;
        var header = data.Length >= 4
            ? data[3] switch { 1 => 10, 4 => 22, 3 when data.Length >= 5 => 7 + data[4], _ => int.MaxValue }
            : int.MaxValue;
        if (header == int.MaxValue || data.Length < header + 12 ||
            data[0] != 0 || data[1] != 0 || data[2] != 0 ||
            data[header] != transaction[0] || data[header + 1] != transaction[1] ||
            (data[header + 2] & 128) == 0 || (data[header + 3] & 15) != 0 ||
            data[header + 6] * 256 + data[header + 7] == 0)
            throw new IOException("未收到有效的 UDP DNS 响应。");

        sw.Stop();
        return Math.Max(1, (int)sw.ElapsedMilliseconds);
    }

    public async Task<Dictionary<string, int?>> ProbeNodesLatencyAsync(
        IReadOnlyList<NodeProfile> profiles,
        NetworkAdapterInfo? adapter,
        CancellationToken ct = default)
    {
        var results = new Dictionary<string, int?>(StringComparer.Ordinal);
        if (profiles.Count == 0) return results;
        if (!File.Exists(CorePath))
            throw new FileNotFoundException("缺少核心程序 core\\xray.exe。");

        var items = new List<(NodeProfile Profile, int LocalPort)>();
        var usedPorts = new HashSet<int>();
        foreach (var profile in profiles)
        {
            var p = AllocateUniquePort(usedPorts);
            usedPorts.Add(p);
            items.Add((profile, p));
        }

        var config = TunnelConfig.BuildBatchProbe(
            items,
            adapter?.Name ?? "",
            adapter?.DnsServersIpv4 ?? Array.Empty<string>(),
            adapter?.HasGlobalIpv6 ?? false);

        var tempFolder = CreateProtectedRunFolder("probe-");
        var tempConfig = Path.Combine(tempFolder, "config.json");
        await File.WriteAllTextAsync(tempConfig, config.ToJsonString(TunnelConfig.JsonOptions), new UTF8Encoding(false), ct);

        IntPtr probeJob = CreateKillOnCloseJob();
        Process? probeProc = null;
        try
        {
            var start = new ProcessStartInfo(CorePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(CorePath)!
            };
            start.ArgumentList.Add("run");
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(tempConfig);

            probeProc = Process.Start(start) ?? throw new InvalidOperationException("无法启动测速核心进程。");
            Native.AssignProcessToJobObject(probeJob, probeProc.Handle);
            _ = probeProc.StandardOutput.ReadToEndAsync();
            _ = probeProc.StandardError.ReadToEndAsync();

            var firstPort = items[0].LocalPort;
            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                ct.ThrowIfCancellationRequested();
                if (probeProc.HasExited) throw new InvalidOperationException("测速核心意外退出，请检查节点配置。");
                if (await TryConnectLoopbackAsync(firstPort, ct)) break;
                await Task.Delay(60, ct);
            }

            using var gate = new SemaphoreSlim(6);
            var tasks = items.Select(async item =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    var ms = await ProbeTcpAtAsync(item.LocalPort, timeoutSeconds: 6, ct);
                    lock (results) results[item.Profile.Id] = ms;
                }
                catch
                {
                    lock (results) results[item.Profile.Id] = null;
                }
                finally
                {
                    gate.Release();
                }
            });
            await Task.WhenAll(tasks);
            return results;
        }
        finally
        {
            if (probeProc != null)
            {
                try
                {
                    if (!probeProc.HasExited)
                    {
                        probeProc.Kill();
                        await probeProc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));
                    }
                }
                catch { }
                probeProc.Dispose();
            }
            if (probeJob != IntPtr.Zero) Native.CloseHandle(probeJob);
            TryDeleteRunFolder(tempFolder);
        }
    }

    public async Task StopAsync()
    {
        if (process != null)
        {
            if (!process.HasExited)
            {
                // Send Ctrl+C so core closes virtual adapter and cleans up system routes/WFP gracefully.
                if (Native.AttachConsole((uint)process.Id))
                {
                    Native.SetConsoleCtrlHandler(IntPtr.Zero, true);
                    Native.GenerateConsoleCtrlEvent(0, 0);
                    try
                    {
                        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
                    }
                    catch (TimeoutException) { }
                    finally
                    {
                        Native.FreeConsole();
                        Native.SetConsoleCtrlHandler(IntPtr.Zero, false);
                    }
                }

                if (!process.HasExited)
                {
                    log("正在结束后台核心进程……");
                    try
                    {
                        process.Kill();
                        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));
                    }
                    catch { }
                }
                else
                {
                    log("链路核心已正常停止。");
                }
            }
            process.Dispose();
            process = null;
        }

        TunEnabled = false;
        if (folder != null)
        {
            TryDeleteRunFolder(folder);
            folder = null;
        }
    }

    public Task Stop() => StopAsync();

    public static string SanitizeLogLine(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("Xray ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Penetrates Everything", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("anti-censorship", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("infra/conf/serial: Reading config", StringComparison.OrdinalIgnoreCase))
            return "";

        var cleaned = Regex.Replace(trimmed, @"(vless|trojan|vmess|ss)://\S+", "[配置链接]", RegexOptions.IgnoreCase);
        cleaned = Regex.Replace(cleaned, @"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "[凭据]", RegexOptions.IgnoreCase);
        cleaned = Regex.Replace(cleaned, @"\bXray\s+\d+(\.\d+)*\s+started\b", "转发核心已启动", RegexOptions.IgnoreCase);
        return cleaned;
    }

    private void HandleCoreOutput(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        if (line.Contains("REALITY: received real certificate", StringComparison.Ordinal))
        {
            realityRejected = true;
            log("握手校验失败：远端返回常规证书，请核对节点参数。");
            return;
        }

        var clean = SanitizeLogLine(line);
        if (string.IsNullOrEmpty(clean)) return;

        if (line.Contains("Failed to start", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("[Error]", StringComparison.OrdinalIgnoreCase))
        {
            lock (errLock)
            {
                if (recentErrors.Count < 8) recentErrors.Add(clean);
            }
        }

        log(clean);
    }

    private string BuildStartupFailureMessage()
    {
        lock (errLock)
        {
            if (recentErrors.Count > 0)
                return "核心启动失败：" + recentErrors[^1];
        }
        return "核心启动失败，请检查所选节点配置与出口网卡状态。";
    }

    private static string CreateProtectedRunFolder(string prefix)
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetLink", prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[]
        {
            WindowsIdentity.GetCurrent().User!,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
        })
        {
            security.AddAccessRule(new FileSystemAccessRule(
                sid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }
        new DirectoryInfo(dir).SetAccessControl(security);
        return dir;
    }

    private static void TryDeleteRunFolder(string dir)
    {
        try
        {
            var cfg = Path.Combine(dir, "config.json");
            if (File.Exists(cfg)) File.Delete(cfg);
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: false);
        }
        catch { }
    }

    private static async Task<bool> TryConnectLoopbackAsync(int port, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(180);
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static int ResolvePort(int preferred, int excludePort)
    {
        if (preferred is >= 1024 and <= 65535 && preferred != excludePort && IsPortAvailable(preferred))
            return preferred;
        for (var tries = 0; tries < 20; tries++)
        {
            var p = FreePort();
            if (p != excludePort) return p;
        }
        return FreePort();
    }

    private static int AllocateUniquePort(HashSet<int> exclude)
    {
        for (var i = 0; i < 30; i++)
        {
            var p = FreePort();
            if (!exclude.Contains(p)) return p;
        }
        return FreePort();
    }

    private static bool IsPortAvailable(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        var handle = Native.CreateJobObject(IntPtr.Zero, null);
        if (handle == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        var info = new Native.JobInfo();
        info.BasicLimitInformation.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (!Native.SetInformationJobObject(handle, 9, ref info, (uint)Marshal.SizeOf<Native.JobInfo>()))
        {
            Native.CloseHandle(handle);
            throw new System.ComponentModel.Win32Exception();
        }
        return handle;
    }

    public void Dispose()
    {
        StopAsync().GetAwaiter().GetResult();
        if (job != IntPtr.Zero) Native.CloseHandle(job);
    }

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
