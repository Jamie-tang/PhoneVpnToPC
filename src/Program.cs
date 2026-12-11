using System.Diagnostics;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PhoneVpn;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        var diagnostic = args.Length == 2 && args[0] is "--preview" or "--lifecycle-test";
        using var mutex = new Mutex(!diagnostic, "Local\\PhoneVpn-Desktop", out var first);
        if (!first && !diagnostic) { MessageBox.Show("程序已在运行，请使用已打开的窗口。"); return; }
        if (args.Length == 2 && args[0] == "--lifecycle-test")
        {
            using var host = new Form { Opacity = 0, ShowInTaskbar = false };
            host.Shown += async (_, _) =>
            {
                var report = new List<string>();
                using var testSession = new TunnelSession(line => { lock (report) report.Add(line); });
                try
                {
                    var gateway = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                        .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
                        .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                        .Select(g => g.Address).First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                    var fixture = TunnelConfig.ParseNode("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&security=tls");
                    // Non-TUN startup only: no requests to the gateway or sample node, no route changes.
                    await testSession.Start(fixture, gateway.ToString(), false);
                    if (!testSession.Running) throw new Exception("core did not start");
                    report.Add("PASS hidden child process / job assignment / SOCKS listener startup");
                    await testSession.Stop();
                    report.Add("PASS child stopped and temporary config removed");
                }
                catch (Exception e) { report.Add("FAIL " + e); }
                lock (report) File.WriteAllLines(args[1], report);
                host.Close();
            };
            Application.Run(host); return;
        }
        using var form = new MainForm();
        if (args.Length == 2 && args[0] == "--preview")
        {
            form.Show(); form.Refresh();
            using var bitmap = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bitmap, form.ClientRectangle);
            bitmap.Save(args[1]);
            form.Close(); return;
        }
        Application.Run(form);
    }
}

public sealed class MainForm : Form
{
    private readonly TextBox phone = new() { Text = "172.20.10.1", Width = 200 };
    private readonly Label nodeLabel = new() { Text = "尚未导入节点（导入后加密保存，下次自动加载）", AutoSize = true, ForeColor = Color.DimGray };
    private readonly Label status = new() { Text = "未连接", AutoSize = true, Font = new Font("Microsoft YaHei UI", 13, FontStyle.Bold) };
    private readonly TextBox logs = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, BackColor = Color.FromArgb(246, 248, 251), BorderStyle = BorderStyle.FixedSingle };
    private readonly Button detect = MakeButton("检测热点连接");
    private readonly Button import = MakeButton("导入节点文件");
    private readonly Button paste = MakeButton("粘贴节点链接");
    private readonly Button connect = MakeButton("连接全局隧道");
    private readonly Button disconnect = MakeButton("断开并恢复网络");
    private readonly Button verify = MakeButton("检测 TCP / UDP");
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 2000 };
    private readonly TunnelSession session;
    private readonly NodeStore nodeStore = new();
    private JsonObject? node;
    private bool busy, connected, closing;

    public MainForm()
    {
        Text = "热点 VPN · Windows v1.0.3";
        Font = new Font("Microsoft YaHei UI", 10);
        ClientSize = new Size(850, 670); MinimumSize = new Size(800, 680);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.White;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(24), ColumnCount = 1, RowCount = 10 };
        for (var i = 0; i < 9; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.Controls.Add(new Label { Text = "通过 iPhone 使用 VPN", AutoSize = true, Font = new Font(Font.FontFamily, 21, FontStyle.Bold), Margin = new Padding(0, 0, 0, 12) });
        root.Controls.Add(new Label { Text = "1. 电脑连接 iPhone 热点。\n2. 首次导入节点后自动保存，下次打开自动加载。\n3. 点击连接全局隧道；手机只提供热点，无需开启代理共享。", AutoSize = true, Margin = new Padding(0, 0, 0, 16) });
        var addressRow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        addressRow.Controls.Add(new Label { Text = "手机网关", AutoSize = true, Padding = new Padding(0, 6, 6, 0) });
        addressRow.Controls.Add(phone);
        addressRow.Controls.Add(detect); root.Controls.Add(addressRow);
        var importRow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        importRow.Controls.Add(import); importRow.Controls.Add(paste); root.Controls.Add(importRow);
        nodeLabel.Margin = new Padding(3, 4, 0, 14); root.Controls.Add(nodeLabel);
        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        buttons.Controls.Add(connect); buttons.Controls.Add(disconnect); buttons.Controls.Add(verify); root.Controls.Add(buttons);
        status.Margin = new Padding(3, 12, 0, 10); root.Controls.Add(status);
        root.Controls.Add(new Label { Text = "覆盖普通软件的 TCP、UDP 和 DNS；不支持的 IP 协议会被阻止。\n断开或程序异常退出后，电脑恢复普通网络。连接后请重新启动原先联网的软件。", AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(3, 0, 0, 10) });
        root.Controls.Add(new Label { Text = "运行日志（不保存节点链接）", AutoSize = true });
        root.Controls.Add(logs); Controls.Add(root);
        session = new TunnelSession(Log);
        detect.Click += async (_, _) => await Do(() =>
        {
            Log("热点网卡已连接：" + TunnelSession.FindPhoneInterface(phone.Text.Trim()));
            SetStatus("热点已连接，尚未连接 VPN", Color.DarkBlue);
            return Task.CompletedTask;
        });
        paste.Click += (_, _) => ImportText(Clipboard.ContainsText() ? Clipboard.GetText() : "");
        import.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog { Title = "选择 Shadowrocket 节点 JSON、节点链接文本或 Xray 出站 JSON", Filter = "节点文件|*.txt;*.json|所有文件|*.*" };
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                try { if (new FileInfo(dialog.FileName).Length > 1024 * 1024) throw new IOException("文件过大，请选择单个节点。"); ImportText(File.ReadAllText(dialog.FileName)); }
                catch (Exception e) { ShowError(e); }
            }
        };
        connect.Click += async (_, _) => await Do(Connect);
        disconnect.Click += async (_, _) => await Do(async () => { await session.Stop(); connected = false; SetStatus("已断开，已恢复普通网络", Color.DimGray); Log("隧道已停止。"); });
        verify.Click += async (_, _) => await Do(async () => { await session.ProbeTcp(); Log("TCP 测试通过。"); await session.ProbeUdp(); Log("UDP DNS 回包测试通过。"); SetStatus("已连接 · TCP / UDP 检测通过", Color.ForestGreen); });
        timer.Tick += async (_, _) =>
        {
            if (busy || !connected || session.Running) return;
            await Do(async () => { connected = false; await session.Stop(); SetStatus("隧道异常停止，已恢复普通网络", Color.Firebrick); Log("核心已退出，请检查热点连接和日志后重新连接。"); });
        };
        timer.Start();
        FormClosing += async (_, e) =>
        {
            if (closing) return;
            e.Cancel = true;
            if (busy) { Log("正在执行操作，请等待完成后再关闭。"); return; }
            closing = true; timer.Stop(); Enabled = false;
            await session.Stop(); connected = false; session.Dispose();
            Close();
        };
        RefreshButtons();
        Log("准备就绪。请连接手机热点；节点会加密保存，下次启动自动加载。");
        try
        {
            var saved = nodeStore.Load();
            if (saved != null) ApplyNode(saved, true);
        }
        catch (Exception)
        {
            Log("上次保存的节点无法加载，请重新导入节点文件。");
        }
    }

    private void ImportText(string text)
    {
        try
        {
            var parsed = TunnelConfig.Import(text);
            nodeStore.Save(parsed);
            ApplyNode(parsed, false);
        }
        catch (Exception e) { ShowError(e); }
    }

    private void ApplyNode(JsonObject parsed, bool restored)
    {
        node = parsed;
        var securityName = parsed["streamSettings"]!["security"]!.ToString() == "reality" ? "REALITY" : "TLS";
        nodeLabel.Text = (restored ? "已自动加载 " : "已导入 ") + "VLESS + xHTTP + " + securityName + "（已加密保存）";
        nodeLabel.ForeColor = Color.DarkBlue;
        Log(restored ? "已自动加载上次保存的节点，可直接点击连接。" : "节点导入并加密保存成功，下次启动自动加载。");
        RefreshButtons();
    }

    private async Task Connect()
    {
        if (node == null) throw new InvalidOperationException("请先导入节点。");
        Log("检查热点网卡：" + TunnelSession.FindPhoneInterface(phone.Text.Trim()));
        Log("通过热点连接导入的 VPN 节点，验证 TCP / UDP；此阶段还未修改路由……");
        var stage = "启动转发核心";
        try
        {
            await session.Start(node, phone.Text.Trim(), false);
            stage = "TCP 转发";
            await session.ProbeTcp(); Log("TCP 检测通过。");
            stage = "UDP 隧道";
            await session.ProbeUdp(); Log("UDP 检测通过。");
        }
        catch (Exception e)
        {
            var detail = e is OperationCanceledException ? "等待响应超时。" : e.Message;
            throw new InvalidOperationException(stage + "预检失败，尚未启用全局隧道。\n" + detail, e);
        }
        finally { await session.Stop(); }
        Log("正在启用全局隧道……");
        await session.Start(node, phone.Text.Trim(), true);
        connected = true;
        SetStatus("隧道已启用，正在验证……", Color.DarkBlue);
        try
        {
            await session.ProbeTcp(); await session.ProbeUdp();
            SetStatus("已连接 · TCP / UDP 检测通过", Color.ForestGreen);
            Log("全局隧道已启用。请重新打开原先联网的软件。");
        }
        catch
        {
            SetStatus("隧道已启用，但联网检测失败", Color.DarkOrange);
            Log("保留当前隧道，不自动切回普通网络。可重试检测，或主动断开。");
            throw;
        }
    }

    private async Task Do(Func<Task> action)
    {
        if (busy) return;
        busy = true; RefreshButtons();
        try { await action(); }
        catch (Exception e) { ShowError(e); }
        finally { busy = false; RefreshButtons(); }
    }
    private void ShowError(Exception e)
    {
        string message = e is OperationCanceledException ? "连接检测超时。请检查热点、共享开关、节点及 UDP 支持。" : e.Message;
        message = Redact(message);
        Log("失败：" + message);
        MessageBox.Show(this, message, "未完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }
    private void SetStatus(string text, Color color) { status.Text = text; status.ForeColor = color; }
    private void RefreshButtons()
    {
        phone.Enabled = detect.Enabled = import.Enabled = paste.Enabled = !busy && !connected;
        connect.Enabled = !busy && !connected && node != null;
        disconnect.Enabled = !busy && connected;
        verify.Enabled = !busy && connected;
    }
    private void Log(string message)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { if (IsHandleCreated) BeginInvoke(() => Log(message)); return; }
        if (logs.TextLength > 40000) logs.Clear();
        logs.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + Redact(message) + Environment.NewLine);
    }
    private static string Redact(string message) => Regex.Replace(Regex.Replace(message, @"vless://\S+", "[节点链接]", RegexOptions.IgnoreCase), @"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "[UUID]", RegexOptions.IgnoreCase);
    private static Button MakeButton(string text) => new() { Text = text, AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(3, 3, 8, 3) };
}
