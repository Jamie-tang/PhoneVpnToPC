using System.ComponentModel;
using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace NetLink;

internal static class Program
{
    private const string MutexName = "Local\\NetLink-Desktop";

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        var isPreview = args.Length == 2 && args[0] == "--preview";
        var isLifecycleTest = args.Length == 2 && args[0] == "--lifecycle-test";
        var isDiagnostic = isPreview || isLifecycleTest;
        var waitMutex = args.Contains("--wait-mutex", StringComparer.OrdinalIgnoreCase);
        var autoConnect = args.Contains("--auto-connect", StringComparer.OrdinalIgnoreCase);

        Mutex? mutex = null;
        if (!isDiagnostic)
        {
            mutex = AcquireSingleInstanceMutex(waitMutex);
            if (mutex == null)
            {
                MessageBox.Show("NetLink 已在运行，请从任务栏或系统托盘打开窗口。", "NetLink", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
        }

        try
        {
            if (isLifecycleTest)
            {
                RunLifecycleTest(args[1]);
                return;
            }

            // Crash recovery: restore any leftover system proxy and clean old temp folders.
            if (!isPreview)
            {
                SystemProxyManager.RestoreIfActive();
                TunnelSession.CleanupStaleRunFolders();
            }

            AppDomain.CurrentDomain.ProcessExit += (_, _) =>
            {
                try { SystemProxyManager.RestoreIfActive(); } catch { }
            };
            SystemEvents.SessionEnding += (_, _) =>
            {
                try { SystemProxyManager.RestoreIfActive(); } catch { }
            };

            using var form = new MainForm(autoConnect, isPreview, () =>
            {
                try { mutex?.ReleaseMutex(); } catch { }
                try { mutex?.Dispose(); } catch { }
                mutex = null;
            });

            if (isPreview)
            {
                form.Show();
                form.Refresh();
                Application.DoEvents();
                using var bitmap = new Bitmap(form.Width, form.Height);
                form.DrawToBitmap(bitmap, new Rectangle(0, 0, form.Width, form.Height));
                bitmap.Save(args[1]);
                form.Close();
                return;
            }

            Application.Run(form);
        }
        finally
        {
            if (mutex != null)
            {
                try { mutex.ReleaseMutex(); } catch { }
                mutex.Dispose();
            }
        }
    }

    private static Mutex? AcquireSingleInstanceMutex(bool wait)
    {
        var m = new Mutex(false, MutexName);
        try
        {
            var acquired = m.WaitOne(wait ? TimeSpan.FromSeconds(5) : TimeSpan.Zero, false);
            if (!acquired)
            {
                m.Dispose();
                return null;
            }
            return m;
        }
        catch (AbandonedMutexException)
        {
            return m;
        }
        catch
        {
            m.Dispose();
            return null;
        }
    }

    private static void RunLifecycleTest(string reportPath)
    {
        using var host = new Form { Opacity = 0, ShowInTaskbar = false };
        host.Shown += async (_, _) =>
        {
            var report = new List<string>();
            using var testSession = new TunnelSession(line => { lock (report) report.Add(line); });
            try
            {
                var adapter = NetworkHelper.GetActiveAdapters().FirstOrDefault();
                var fixture = TunnelConfig.ParseNode("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&security=tls");
                var opts = new BuildOptions
                {
                    NetworkInterface = adapter?.Name ?? "",
                    BootstrapDnsServers = adapter?.DnsServersIpv4 ?? Array.Empty<string>(),
                    HasGlobalIpv6 = adapter?.HasGlobalIpv6 ?? false,
                    SocksPort = 0,
                    HttpPort = 0,
                    EnableTun = false
                };
                await testSession.StartAsync(fixture, opts);
                if (!testSession.Running) throw new Exception("core did not start");
                report.Add($"PASS hidden child process / job assignment / SOCKS({testSession.SocksPort}) + HTTP({testSession.HttpPort}) listener startup");
                await testSession.StopAsync();
                report.Add("PASS child stopped and temporary config removed");
            }
            catch (Exception e)
            {
                report.Add("FAIL " + e);
            }
            lock (report) File.WriteAllLines(reportPath, report);
            host.Close();
        };
        Application.Run(host);
    }
}

public sealed class MainForm : Form
{
    private static readonly Color BgPage = Color.FromArgb(244, 246, 250);
    private static readonly Color BgCard = Color.White;
    private static readonly Color BorderSubtle = Color.FromArgb(224, 230, 238);
    private static readonly Color TextPrimary = Color.FromArgb(24, 34, 48);
    private static readonly Color TextMuted = Color.FromArgb(100, 116, 139);
    private static readonly Color AccentBlue = Color.FromArgb(37, 99, 235);
    private static readonly Color AccentGreen = Color.FromArgb(22, 163, 74);
    private static readonly Color AccentAmber = Color.FromArgb(217, 119, 6);
    private static readonly Color AccentRed = Color.FromArgb(220, 38, 38);
    private static readonly Color SlateIdle = Color.FromArgb(100, 116, 139);

    private readonly NodeStore nodeStore = new();
    private readonly TunnelSession session;
    private readonly Action releaseMutexAction;
    private readonly bool autoConnectOnLoad;
    private readonly bool previewMode;
    private readonly bool isAdmin = NetworkHelper.IsAdministrator();

    private AppState state = new();
    private List<NetworkAdapterInfo> adapters = new();
    private readonly Dictionary<string, DateTimeOffset> recentVerifiedAt = new(StringComparer.Ordinal);

    // Header controls
    private readonly Panel statusDot = new() { Size = new Size(12, 12), BackColor = SlateIdle };
    private readonly Label statusTitle = new() { Text = "未连接", AutoSize = true, Font = new Font("Microsoft YaHei UI", 13f, FontStyle.Bold), ForeColor = TextPrimary };
    private readonly Label statusDetail = new() { Text = "请选择出口网卡与链路节点后点击启用", AutoSize = true, ForeColor = TextMuted };
    private readonly Button btnToggle = new() { Text = "启用链路", AutoSize = true, MinimumSize = new Size(116, 36), Padding = new Padding(14, 4, 14, 4), FlatStyle = FlatStyle.Flat, BackColor = AccentBlue, ForeColor = Color.White, Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold), Cursor = Cursors.Hand };
    private readonly Button btnVerify = new() { Text = "连通测试", AutoSize = true, MinimumSize = new Size(96, 36), Padding = new Padding(10, 4, 10, 4), FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = TextPrimary, Cursor = Cursors.Hand };

    // Network & options controls
    private readonly ComboBox cmbAdapters = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 490 };
    private readonly Button btnRefreshAdapters = MakeSecondaryButton("刷新网卡");
    private readonly Label lblPrivilege = new() { AutoSize = true, ForeColor = TextMuted };
    private readonly RadioButton radSystemProxy = new() { Text = "系统代理模式（免管理员权限，不影响内网与现有连接）", AutoSize = true };
    private readonly RadioButton radTun = new() { Text = "虚拟网卡模式（全局接管 TCP / UDP / DNS）", AutoSize = true };
    private readonly CheckBox chkLanBypass = new() { Text = "局域网 / 内网直连", AutoSize = true };
    private readonly CheckBox chkDisableQuic = new() { Text = "禁 QUIC 提速", AutoSize = true };
    private readonly CheckBox chkAutoReconnect = new() { Text = "断线自动重连", AutoSize = true };
    private readonly CheckBox chkMinimizeTray = new() { Text = "关闭最小化到托盘", AutoSize = true };

    // Node list controls
    private readonly ListView lvNodes = new()
    {
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = false,
        HideSelection = false,
        BorderStyle = BorderStyle.FixedSingle,
        HeaderStyle = ColumnHeaderStyle.Nonclickable,
        Dock = DockStyle.Fill,
        BackColor = Color.White
    };
    private readonly Button btnImportFile = MakeSecondaryButton("导入文件");
    private readonly Button btnImportClip = MakeSecondaryButton("剪贴板导入");
    private readonly Button btnTestLatency = MakeSecondaryButton("批量测速");
    private readonly Button btnDeleteNode = MakeSecondaryButton("删除节点");

    // Log controls
    private readonly TextBox txtLogs = new()
    {
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        Dock = DockStyle.Fill,
        BackColor = Color.FromArgb(248, 250, 252),
        BorderStyle = BorderStyle.FixedSingle,
        Font = new Font("Consolas", 9f)
    };
    private readonly Button btnClearLog = MakeSecondaryButton("清空");

    // Tray & timers
    private readonly NotifyIcon trayIcon = new();
    private readonly ToolStripMenuItem trayToggleItem = new("启用链路");
    private readonly ToolStripMenuItem trayModeProxyItem = new("切换为系统代理模式");
    private readonly ToolStripMenuItem trayModeTunItem = new("切换为虚拟网卡模式");
    private readonly System.Windows.Forms.Timer watchdogTimer = new() { Interval = 2500 };
    private readonly System.Windows.Forms.Timer networkDebounceTimer = new() { Interval = 1800 };
    private readonly ToolTip toolTip = new();

    private Icon? iconIdle, iconConnected, iconReconnecting;
    private CancellationTokenSource? activeCts;
    private bool busy, connected, reconnecting, exitingApp, suppressUiEvents, trayBalloonShown;
    private string connectedAdapterName = "";
    private string connectedAdapterIp = "";
    private string? activeNodeId;
    private TunnelMode activeMode;

    public MainForm(bool autoConnectOnLoad, bool previewMode, Action releaseMutexAction)
    {
        this.autoConnectOnLoad = autoConnectOnLoad;
        this.previewMode = previewMode;
        this.releaseMutexAction = releaseMutexAction;

        Text = "NetLink · 网络链路工具 v2.0";
        Font = new Font("Microsoft YaHei UI", 9.5f);
        ClientSize = new Size(940, 740);
        MinimumSize = new Size(860, 680);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgPage;
        ForeColor = TextPrimary;
        AllowDrop = true;

        iconIdle = CreateStatusIcon(AccentBlue);
        iconConnected = CreateStatusIcon(AccentGreen);
        iconReconnecting = CreateStatusIcon(AccentAmber);
        Icon = iconIdle;

        session = new TunnelSession(Log);

        BuildLayout();
        SetupTray();
        BindEvents();
        LoadInitialData();

        if (!previewMode)
        {
            NetworkChange.NetworkAddressChanged += OnSystemNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += OnSystemNetworkAvailabilityChanged;
            watchdogTimer.Start();
        }
    }

    private void BuildLayout()
    {
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 1,
            RowCount = 4,
            BackColor = BgPage
        };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // Status card
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // Network & mode card
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 64f));  // Node list card
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 36f));  // Log card

        // 1. Status Card
        var statusCard = CreateCard(new Padding(16, 12, 16, 12), autoSize: true);
        statusCard.Margin = new Padding(0, 0, 0, 10);
        var statusGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true };
        statusGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        statusGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var statusLeft = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, AutoSize = true };
        var titleFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        statusDot.Margin = new Padding(0, 8, 8, 0);
        statusDot.Paint += (_, e) =>
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.Clear(BgCard);
            using var brush = new SolidBrush(statusDot.BackColor);
            e.Graphics.FillEllipse(brush, 0, 0, 11, 11);
        };
        titleFlow.Controls.Add(statusDot);
        titleFlow.Controls.Add(statusTitle);
        statusLeft.Controls.Add(titleFlow, 0, 0);
        statusDetail.Margin = new Padding(20, 3, 0, 0);
        statusLeft.Controls.Add(statusDetail, 0, 1);

        var statusRight = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Anchor = AnchorStyles.Right, Margin = new Padding(12, 4, 0, 0) };
        btnToggle.FlatAppearance.BorderSize = 0;
        btnVerify.FlatAppearance.BorderColor = BorderSubtle;
        btnVerify.FlatAppearance.BorderSize = 1;
        btnToggle.Margin = new Padding(0, 0, 8, 0);
        btnVerify.Margin = new Padding(0);
        statusRight.Controls.Add(btnToggle);
        statusRight.Controls.Add(btnVerify);

        statusGrid.Controls.Add(statusLeft, 0, 0);
        statusGrid.Controls.Add(statusRight, 1, 0);
        statusCard.Controls.Add(statusGrid);
        root.Controls.Add(statusCard, 0, 0);

        // 2. Network & Mode Card
        var netCard = CreateCard(new Padding(16, 12, 16, 12), autoSize: true);
        netCard.Margin = new Padding(0, 0, 0, 10);
        var netGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 3, AutoSize = true };
        netGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        netGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

        // Row 0: Egress NIC
        netGrid.Controls.Add(MakeFieldLabel("出口网卡"), 0, 0);
        var nicFlow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0, 0, 0, 6) };
        cmbAdapters.Margin = new Padding(0, 2, 8, 0);
        btnRefreshAdapters.Margin = new Padding(0, 0, 10, 0);
        lblPrivilege.Padding = new Padding(0, 6, 0, 0);
        lblPrivilege.Text = isAdmin ? "● 管理员权限" : "○ 标准权限";
        lblPrivilege.ForeColor = isAdmin ? AccentGreen : TextMuted;
        nicFlow.Controls.Add(cmbAdapters);
        nicFlow.Controls.Add(btnRefreshAdapters);
        nicFlow.Controls.Add(lblPrivilege);
        netGrid.Controls.Add(nicFlow, 1, 0);

        // Row 1: Mode
        netGrid.Controls.Add(MakeFieldLabel("工作模式"), 0, 1);
        var modeFlow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true, Margin = new Padding(0, 2, 0, 6) };
        radSystemProxy.Margin = new Padding(0, 0, 18, 0);
        radTun.Margin = new Padding(0);
        modeFlow.Controls.Add(radSystemProxy);
        modeFlow.Controls.Add(radTun);
        netGrid.Controls.Add(modeFlow, 1, 1);

        // Row 2: Optimizations
        netGrid.Controls.Add(MakeFieldLabel("链路优化"), 0, 2);
        var optFlow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true, Margin = new Padding(0, 2, 0, 0) };
        chkLanBypass.Margin = new Padding(0, 0, 16, 0);
        chkDisableQuic.Margin = new Padding(0, 0, 16, 0);
        chkAutoReconnect.Margin = new Padding(0, 0, 16, 0);
        chkMinimizeTray.Margin = new Padding(0);
        optFlow.Controls.Add(chkLanBypass);
        optFlow.Controls.Add(chkDisableQuic);
        optFlow.Controls.Add(chkAutoReconnect);
        optFlow.Controls.Add(chkMinimizeTray);
        netGrid.Controls.Add(optFlow, 1, 2);

        toolTip.SetToolTip(chkLanBypass, "保持 10.x / 172.16-31.x / 192.168.x 等局域网和公司内网直连不绕行");
        toolTip.SetToolTip(chkDisableQuic, "阻止 UDP 443，让浏览器回落至高速稳定 TCP，显著改善无线链路网页加载卡顿");
        toolTip.SetToolTip(chkAutoReconnect, "出口网卡切换、波动或核心异常退出后自动等待并恢复连接");
        toolTip.SetToolTip(chkMinimizeTray, "点击窗口右上角关闭按钮时最小化到系统托盘，保持后台运行");

        netCard.Controls.Add(netGrid);
        root.Controls.Add(netCard, 0, 1);

        // 3. Node List Card
        var nodeCard = CreateCard(new Padding(16, 12, 16, 12), autoSize: false);
        nodeCard.Margin = new Padding(0, 0, 0, 10);
        var nodeGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        nodeGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        nodeGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

        var nodeHeader = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true, Margin = new Padding(0, 0, 0, 8) };
        nodeHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        nodeHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var nodeTitleFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 4, 0, 0) };
        nodeTitleFlow.Controls.Add(new Label
        {
            Text = "链路节点",
            AutoSize = true,
            Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold),
            ForeColor = TextPrimary,
            Margin = new Padding(0, 0, 8, 0)
        });
        nodeTitleFlow.Controls.Add(new Label
        {
            Text = "双击切换 / 拖入导入",
            AutoSize = true,
            ForeColor = TextMuted,
            Padding = new Padding(0, 1, 0, 0),
            Margin = new Padding(0)
        });

        var nodeActions = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        btnImportFile.Margin = new Padding(0, 0, 6, 0);
        btnImportClip.Margin = new Padding(0, 0, 6, 0);
        btnTestLatency.Margin = new Padding(0, 0, 6, 0);
        btnDeleteNode.Margin = new Padding(0);
        nodeActions.Controls.Add(btnImportFile);
        nodeActions.Controls.Add(btnImportClip);
        nodeActions.Controls.Add(btnTestLatency);
        nodeActions.Controls.Add(btnDeleteNode);
        nodeHeader.Controls.Add(nodeTitleFlow, 0, 0);
        nodeHeader.Controls.Add(nodeActions, 1, 0);
        nodeGrid.Controls.Add(nodeHeader, 0, 0);

        lvNodes.Columns.Add("状态", 56, HorizontalAlignment.Center);
        lvNodes.Columns.Add("节点名称", 220);
        lvNodes.Columns.Add("传输方式", 180);
        lvNodes.Columns.Add("远端地址", 240);
        lvNodes.Columns.Add("延迟", 90, HorizontalAlignment.Right);
        lvNodes.Resize += (_, _) => AdjustNodeListColumns();

        var nodeMenu = new ContextMenuStrip();
        nodeMenu.Items.Add("启用此节点", null, async (_, _) => await ConnectSelectedOrSwitchAsync());
        nodeMenu.Items.Add("测试此节点延迟", null, async (_, _) => await TestSelectedNodeLatencyAsync());
        nodeMenu.Items.Add("重命名节点", null, (_, _) => RenameSelectedNode());
        nodeMenu.Items.Add(new ToolStripSeparator());
        nodeMenu.Items.Add("删除节点", null, (_, _) => DeleteSelectedNode());
        lvNodes.ContextMenuStrip = nodeMenu;

        nodeGrid.Controls.Add(lvNodes, 0, 1);
        nodeCard.Controls.Add(nodeGrid);
        root.Controls.Add(nodeCard, 0, 2);

        // 4. Log Card
        var logCard = CreateCard(new Padding(16, 10, 16, 12), autoSize: false);
        logCard.Margin = new Padding(0);
        var logGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        logGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        logGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

        var logHeader = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
        logHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        logHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        logHeader.Controls.Add(new Label
        {
            Text = "运行日志（已自动脱敏，不记录凭据）",
            AutoSize = true,
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
            ForeColor = TextPrimary,
            Padding = new Padding(0, 4, 0, 0)
        }, 0, 0);
        logHeader.Controls.Add(btnClearLog, 1, 0);
        logGrid.Controls.Add(logHeader, 0, 0);
        logGrid.Controls.Add(txtLogs, 0, 1);
        logCard.Controls.Add(logGrid);
        root.Controls.Add(logCard, 0, 3);

        Controls.Add(root);
    }

    private void SetupTray()
    {
        if (previewMode) return;
        var menu = new ContextMenuStrip();
        menu.Items.Add("显示主窗口", null, (_, _) => RestoreFromTray());
        menu.Items.Add(new ToolStripSeparator());
        trayToggleItem.Click += async (_, _) => await ToggleConnectionAsync();
        menu.Items.Add(trayToggleItem);
        trayModeProxyItem.Click += (_, _) => SwitchModeFromTray(TunnelMode.SystemProxy);
        trayModeTunItem.Click += (_, _) => SwitchModeFromTray(TunnelMode.Tun);
        menu.Items.Add(trayModeProxyItem);
        menu.Items.Add(trayModeTunItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出程序", null, (_, _) => ExitApplication());

        trayIcon.Icon = iconIdle;
        trayIcon.Text = "NetLink · 未连接";
        trayIcon.ContextMenuStrip = menu;
        trayIcon.DoubleClick += (_, _) => RestoreFromTray();
        trayIcon.Visible = true;
    }

    private void BindEvents()
    {
        btnToggle.Click += async (_, _) => await ToggleConnectionAsync();
        btnVerify.Click += async (_, _) => await RunGuardedAsync(VerifyConnectivityAsync);
        btnRefreshAdapters.Click += (_, _) =>
        {
            RefreshAdapters(logChange: true);
            RefreshUiState();
        };
        btnImportFile.Click += (_, _) => ImportFromFiles();
        btnImportClip.Click += (_, _) => ImportFromText(Clipboard.ContainsText() ? Clipboard.GetText() : "", "剪贴板");
        btnTestLatency.Click += async (_, _) => await RunGuardedAsync(() => TestLatencyAsync(state.Nodes));
        btnDeleteNode.Click += (_, _) => DeleteSelectedNode();
        btnClearLog.Click += (_, _) => txtLogs.Clear();

        cmbAdapters.SelectedIndexChanged += (_, _) =>
        {
            if (suppressUiEvents) return;
            var sel = GetSelectedAdapter();
            if (sel != null)
            {
                state.PreferredInterface = sel.Name;
                SaveStateQuietly();
            }
            RefreshUiState();
        };

        radSystemProxy.CheckedChanged += (_, _) => OnOptionsChanged();
        radTun.CheckedChanged += (_, _) => OnOptionsChanged();
        chkLanBypass.CheckedChanged += (_, _) => OnOptionsChanged();
        chkDisableQuic.CheckedChanged += (_, _) => OnOptionsChanged();
        chkAutoReconnect.CheckedChanged += (_, _) => OnOptionsChanged();
        chkMinimizeTray.CheckedChanged += (_, _) => OnOptionsChanged();

        lvNodes.SelectedIndexChanged += (_, _) =>
        {
            if (suppressUiEvents || lvNodes.SelectedItems.Count == 0) return;
            state.SelectedNodeId = lvNodes.SelectedItems[0].Tag as string;
            SaveStateQuietly();
            RefreshUiState();
        };
        lvNodes.DoubleClick += async (_, _) => await ConnectSelectedOrSwitchAsync();

        DragEnter += (_, e) =>
        {
            if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
                e.Effect = DragDropEffects.Copy;
        };
        DragDrop += (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
                ImportFileList(files);
        };

        watchdogTimer.Tick += async (_, _) => await WatchdogTickAsync();
        networkDebounceTimer.Tick += async (_, _) =>
        {
            networkDebounceTimer.Stop();
            await HandleNetworkChangeDebouncedAsync();
        };

        Shown += async (_, _) =>
        {
            AdjustNodeListColumns();
            if (autoConnectOnLoad && !previewMode && state.GetSelectedNode() != null && GetSelectedAdapter() != null)
                await ToggleConnectionAsync();
        };

        FormClosing += async (_, e) =>
        {
            if (previewMode) return;
            if (!exitingApp && e.CloseReason == CloseReason.UserClosing && state.MinimizeToTray)
            {
                e.Cancel = true;
                Hide();
                if (!trayBalloonShown)
                {
                    trayBalloonShown = true;
                    trayIcon.ShowBalloonTip(2200, "NetLink", "程序已最小化到系统托盘，双击图标可恢复，右键可退出。", ToolTipIcon.Info);
                }
                return;
            }

            if (exitingApp) return;
            e.Cancel = true;
            await ShutdownAndCloseAsync();
        };
    }

    private void LoadInitialData()
    {
        try
        {
            state = nodeStore.LoadState();
        }
        catch
        {
            state = new AppState();
            Log("已保存的配置无法读取，已初始化为空列表，请重新导入节点。");
        }

        suppressUiEvents = true;
        radSystemProxy.Checked = state.Mode == TunnelMode.SystemProxy;
        radTun.Checked = state.Mode == TunnelMode.Tun;
        chkLanBypass.Checked = state.LanBypass;
        chkDisableQuic.Checked = state.DisableQuic;
        chkAutoReconnect.Checked = state.AutoReconnect;
        chkMinimizeTray.Checked = state.MinimizeToTray;
        suppressUiEvents = false;

        RefreshAdapters(logChange: false);
        PopulateNodeList();
        RefreshUiState();

        Log(state.Nodes.Count > 0
            ? $"就绪：已加载 {state.Nodes.Count} 个加密保存的节点。"
            : "就绪：请先导入节点文件或从剪贴板粘贴配置链接。");
        if (adapters.Count > 0)
            Log($"默认出口网卡：{adapters[cmbAdapters.SelectedIndex].DisplayText}");
        else
            Log("未检测到可用的在线网卡，请连接网络后点击“刷新网卡”。");
    }

    private void RefreshAdapters(bool logChange)
    {
        var previous = GetSelectedAdapter()?.Name ?? state.PreferredInterface;
        adapters = NetworkHelper.GetActiveAdapters();

        suppressUiEvents = true;
        cmbAdapters.Items.Clear();
        foreach (var a in adapters) cmbAdapters.Items.Add(a);

        if (adapters.Count > 0)
        {
            var idx = -1;
            if (!string.IsNullOrWhiteSpace(previous))
                idx = adapters.FindIndex(a => a.Name.Equals(previous, StringComparison.OrdinalIgnoreCase));
            if (idx < 0) idx = 0; // Already sorted with preferred wireless/secondary gateway first.
            cmbAdapters.SelectedIndex = idx;
            state.PreferredInterface = adapters[idx].Name;
        }
        suppressUiEvents = false;

        if (logChange)
        {
            Log(adapters.Count > 0
                ? $"已刷新网卡列表，检测到 {adapters.Count} 张可用网卡，当前选用：{adapters[cmbAdapters.SelectedIndex].Name}。"
                : "未检测到可用网卡，请检查网络连接。");
        }
    }

    private void PopulateNodeList()
    {
        suppressUiEvents = true;
        lvNodes.BeginUpdate();
        lvNodes.Items.Clear();

        foreach (var n in state.Nodes)
        {
            var isActive = connected && activeNodeId == n.Id;
            var isSelected = state.SelectedNodeId == n.Id;
            var mark = isActive ? "●" : (isSelected ? "○" : "");
            var latencyText = n.LastLatencyMs switch
            {
                null => "-",
                < 0 => "超时",
                var ms => $"{ms} ms"
            };

            var item = new ListViewItem(mark) { Tag = n.Id, UseItemStyleForSubItems = false };
            item.SubItems.Add(n.Name);
            item.SubItems.Add(n.TransportSummary);
            item.SubItems.Add(n.EndpointDisplay);
            var latSub = item.SubItems.Add(latencyText);

            if (isActive)
            {
                item.SubItems[0].ForeColor = AccentGreen;
                item.SubItems[1].Font = new Font(lvNodes.Font, FontStyle.Bold);
            }
            if (n.LastLatencyMs is < 0) latSub.ForeColor = AccentRed;
            else if (n.LastLatencyMs is > 0 and <= 250) latSub.ForeColor = AccentGreen;
            else if (n.LastLatencyMs is > 250) latSub.ForeColor = AccentAmber;
            else latSub.ForeColor = TextMuted;

            if (isSelected) item.Selected = true;
            lvNodes.Items.Add(item);
        }

        lvNodes.EndUpdate();
        suppressUiEvents = false;
    }

    private void OnOptionsChanged()
    {
        if (suppressUiEvents) return;
        state.Mode = radTun.Checked ? TunnelMode.Tun : TunnelMode.SystemProxy;
        state.LanBypass = chkLanBypass.Checked;
        state.DisableQuic = chkDisableQuic.Checked;
        state.AutoReconnect = chkAutoReconnect.Checked;
        state.MinimizeToTray = chkMinimizeTray.Checked;
        SaveStateQuietly();
        RefreshUiState();
    }

    private async Task ToggleConnectionAsync()
    {
        if (reconnecting)
        {
            CancelAutoReconnect();
            await RunGuardedAsync(DisconnectInternalAsync);
            return;
        }

        if (connected)
            await RunGuardedAsync(DisconnectInternalAsync);
        else
            await RunGuardedAsync(() => ConnectInternalAsync(isAutoReconnect: false));
    }

    private async Task ConnectSelectedOrSwitchAsync()
    {
        if (busy) return;
        var selected = state.GetSelectedNode();
        if (selected == null) return;

        if (connected && activeNodeId == selected.Id)
            return;

        CancelAutoReconnect();
        await RunGuardedAsync(async () =>
        {
            if (connected) await DisconnectInternalAsync();
            await ConnectInternalAsync(isAutoReconnect: false);
        });
    }

    private async Task ConnectInternalAsync(bool isAutoReconnect)
    {
        var profile = state.GetSelectedNode()
            ?? throw new InvalidOperationException("请先导入至少一个节点配置。");

        RefreshAdapters(logChange: false);
        var adapter = GetSelectedAdapter()
            ?? throw new InvalidOperationException("未检测到可用的出口网卡，请先联网后点击“刷新网卡”。");

        var mode = state.Mode;
        if (mode == TunnelMode.Tun && !isAdmin)
        {
            if (isAutoReconnect)
                throw new InvalidOperationException("虚拟网卡模式需要管理员权限。");

            var answer = MessageBox.Show(
                this,
                "虚拟网卡模式需要管理员权限以创建虚拟网卡和路由表。\n\n是否立即以管理员身份重新启动并自动启用链路？",
                "需要管理员权限",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (answer == DialogResult.Yes)
                RelaunchElevatedAndConnect();
            return;
        }

        activeCts?.Cancel();
        activeCts?.Dispose();
        activeCts = new CancellationTokenSource();
        var ct = activeCts.Token;

        var lanInterface = state.LanBypass ? NetworkHelper.FindSecondaryLanInterface(adapter.Name) : null;
        var baseOptions = new BuildOptions
        {
            NetworkInterface = adapter.Name,
            LanInterface = lanInterface,
            BootstrapDnsServers = adapter.DnsServersIpv4,
            HasGlobalIpv6 = adapter.HasGlobalIpv6,
            SocksPort = state.SocksPort,
            HttpPort = state.HttpPort,
            EnableTun = false,
            LanBypass = state.LanBypass,
            DisableQuic = state.DisableQuic
        };

        SetBanner(AccentAmber, "正在连接…", $"出口网卡：{adapter.Name}  |  节点：{profile.Name}");
        Log($"开始连接节点“{profile.Name}”（{profile.TransportSummary}），出口网卡：{adapter.Name}，模式：{(mode == TunnelMode.Tun ? "虚拟网卡" : "系统代理")}。");

        if (mode == TunnelMode.SystemProxy)
        {
            await session.StartAsync(profile.Outbound, baseOptions, ct);
            int tcpMs;
            try
            {
                tcpMs = await session.ProbeTcpAsync(timeoutSeconds: 8, ct);
            }
            catch (Exception ex)
            {
                await session.StopAsync();
                throw new InvalidOperationException("链路连通性校验未通过，未修改系统网络设置。\n" + ex.Message, ex);
            }

            SystemProxyManager.Enable(session.HttpPort, state.LanBypass);
            MarkConnected(profile, adapter, mode, tcpMs);
            _ = ProbeUdpBackgroundAsync(session.SocksPort, ct);
        }
        else
        {
            // Fast pre-check before enabling TUN unless node was verified very recently.
            var recentlyOk = recentVerifiedAt.TryGetValue(profile.Id, out var ts) && (DateTimeOffset.UtcNow - ts) < TimeSpan.FromMinutes(2);
            if (!recentlyOk)
            {
                Log("正在进行启动前连通预检（暂未接管路由）……");
                try
                {
                    await session.StartAsync(profile.Outbound, baseOptions, ct);
                    var preMs = await session.ProbeTcpAsync(timeoutSeconds: 7, ct);
                    Log($"预检通过（TCP {preMs} ms），正在启用虚拟网卡……");
                }
                catch (Exception ex)
                {
                    throw new InvalidOperationException("启动前预检失败，尚未修改系统路由。\n" + ex.Message, ex);
                }
                finally
                {
                    await session.StopAsync();
                }
            }
            else
            {
                Log("节点近期已校验通过，直接启用虚拟网卡……");
            }

            var tunOptions = new BuildOptions
            {
                NetworkInterface = adapter.Name,
                LanInterface = lanInterface,
                BootstrapDnsServers = adapter.DnsServersIpv4,
                HasGlobalIpv6 = adapter.HasGlobalIpv6,
                SocksPort = state.SocksPort,
                HttpPort = state.HttpPort,
                EnableTun = true,
                LanBypass = state.LanBypass,
                DisableQuic = state.DisableQuic
            };

            await session.StartAsync(profile.Outbound, tunOptions, ct);
            try
            {
                var tcpMs = await session.ProbeTcpAsync(timeoutSeconds: 8, ct);
                MarkConnected(profile, adapter, mode, tcpMs);
                _ = ProbeUdpBackgroundAsync(session.SocksPort, ct);
            }
            catch (Exception ex)
            {
                // Keep TUN running or clean up? Clean up on initial connect failure so user isn't stranded without network.
                await session.StopAsync();
                throw new InvalidOperationException("虚拟网卡已启动但外网探测超时，已自动恢复原网络。\n" + ex.Message, ex);
            }
        }
    }

    private void MarkConnected(NodeProfile profile, NetworkAdapterInfo adapter, TunnelMode mode, int tcpMs)
    {
        connected = true;
        reconnecting = false;
        activeNodeId = profile.Id;
        activeMode = mode;
        connectedAdapterName = adapter.Name;
        connectedAdapterIp = adapter.Ipv4Address;
        profile.LastLatencyMs = tcpMs;
        recentVerifiedAt[profile.Id] = DateTimeOffset.UtcNow;
        SaveStateQuietly();
        PopulateNodeList();

        var modeText = mode == TunnelMode.Tun ? "虚拟网卡" : "系统代理";
        var lanText = state.LanBypass ? "内网直连" : "全局严格";
        SetBanner(
            AccentGreen,
            $"已连接 · {modeText}（{tcpMs} ms）",
            $"节点：{profile.Name}  |  出口：{adapter.Name}  |  本地 HTTP :{session.HttpPort} / SOCKS5 :{session.SocksPort}  |  {lanText}");
        Log($"链路已就绪（{modeText}，TCP {tcpMs} ms）。本地监听 HTTP 127.0.0.1:{session.HttpPort} / SOCKS5 127.0.0.1:{session.SocksPort}。");
        RefreshUiState();
    }

    private async Task ProbeUdpBackgroundAsync(int port, CancellationToken ct)
    {
        try
        {
            var udpMs = await TunnelSession.ProbeUdpAtAsync(port, timeoutSeconds: 5, ct);
            if (!ct.IsCancellationRequested && connected)
                Log($"UDP DNS 回包检测通过（{udpMs} ms）。");
        }
        catch (OperationCanceledException) { }
        catch
        {
            if (!ct.IsCancellationRequested && connected)
                Log("提示：UDP 探测超时或节点未开启 UDP 转发，常规 TCP/网页访问不受影响。");
        }
    }

    private async Task DisconnectInternalAsync()
    {
        activeCts?.Cancel();
        SystemProxyManager.RestoreIfActive();
        await session.StopAsync();
        connected = false;
        reconnecting = false;
        activeNodeId = null;
        connectedAdapterName = "";
        connectedAdapterIp = "";
        PopulateNodeList();
        SetBanner(SlateIdle, "未连接", "已断开连接并恢复原有网络配置");
        Log("已断开连接，网络已恢复默认状态。");
        RefreshUiState();
    }

    private async Task VerifyConnectivityAsync()
    {
        if (!connected || !session.Running)
            throw new InvalidOperationException("当前尚未建立链路连接。");

        Log("正在执行 TCP / UDP 连通性测试……");
        var tcpMs = await session.ProbeTcpAsync(timeoutSeconds: 8);
        var active = state.Nodes.FirstOrDefault(n => n.Id == activeNodeId);
        if (active != null)
        {
            active.LastLatencyMs = tcpMs;
            recentVerifiedAt[active.Id] = DateTimeOffset.UtcNow;
            PopulateNodeList();
        }
        Log($"TCP HTTPS 连通正常（{tcpMs} ms）。");

        try
        {
            var udpMs = await session.ProbeUdpAsync(timeoutSeconds: 6);
            Log($"UDP DNS 回包正常（{udpMs} ms）。");
            SetBanner(AccentGreen, $"已连接 · 校验通过（TCP {tcpMs} ms / UDP {udpMs} ms）", statusDetail.Text);
        }
        catch (Exception ex)
        {
            Log("UDP 检测未通过（不影响 TCP 浏览）：" + ex.Message);
            SetBanner(AccentGreen, $"已连接 · TCP 正常（{tcpMs} ms，UDP 受限）", statusDetail.Text);
        }
    }

    private async Task TestSelectedNodeLatencyAsync()
    {
        var sel = state.GetSelectedNode();
        if (sel == null) return;
        await RunGuardedAsync(() => TestLatencyAsync(new[] { sel }));
    }

    private async Task TestLatencyAsync(IReadOnlyList<NodeProfile> targets)
    {
        if (targets.Count == 0)
            throw new InvalidOperationException("节点列表为空，请先导入节点。");

        var adapter = GetSelectedAdapter()
            ?? throw new InvalidOperationException("未检测到可用的出口网卡。");

        Log($"正在通过出口网卡“{adapter.Name}”并发测试 {targets.Count} 个节点延迟……");
        var results = await session.ProbeNodesLatencyAsync(targets, adapter);
        int ok = 0;
        foreach (var n in targets)
        {
            if (results.TryGetValue(n.Id, out var ms) && ms.HasValue)
            {
                n.LastLatencyMs = ms.Value;
                recentVerifiedAt[n.Id] = DateTimeOffset.UtcNow;
                ok++;
            }
            else
            {
                n.LastLatencyMs = -1;
            }
        }
        SaveStateQuietly();
        PopulateNodeList();
        Log($"测速完成：{ok}/{targets.Count} 个节点连通正常。");
    }

    private async Task WatchdogTickAsync()
    {
        if (busy || reconnecting || exitingApp || !connected) return;
        if (session.Running) return;

        Log("检测到转发核心意外停止。");
        SystemProxyManager.RestoreIfActive();
        await session.StopAsync();
        connected = false;
        PopulateNodeList();

        if (state.AutoReconnect)
            _ = StartAutoReconnectAsync("转发核心异常退出");
        else
        {
            SetBanner(AccentRed, "连接异常中断", "已恢复默认网络，请查看日志后重新连接");
            RefreshUiState();
        }
    }

    private void OnSystemNetworkChanged(object? sender, EventArgs e)
    {
        if (IsDisposed || Disposing || !IsHandleCreated) return;
        BeginInvoke(() =>
        {
            networkDebounceTimer.Stop();
            networkDebounceTimer.Start();
        });
    }

    private void OnSystemNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
        => OnSystemNetworkChanged(sender, EventArgs.Empty);

    private async Task HandleNetworkChangeDebouncedAsync()
    {
        if (exitingApp) return;

        if (!connected && !reconnecting)
        {
            RefreshAdapters(logChange: false);
            RefreshUiState();
            return;
        }

        if (!connected || busy || reconnecting) return;

        var current = NetworkHelper.FindAdapterByName(connectedAdapterName);
        if (current == null || current.Ipv4Address != connectedAdapterIp)
        {
            Log($"检测到出口网卡“{connectedAdapterName}”状态或地址发生变化。");
            if (state.AutoReconnect)
                await StartAutoReconnectAsync("出口网卡波动或切换");
            else
            {
                await RunGuardedAsync(DisconnectInternalAsync);
                Log("出口网卡已断开，链路已自动停止。");
            }
        }
    }

    private async Task StartAutoReconnectAsync(string reason)
    {
        if (reconnecting || exitingApp) return;
        reconnecting = true;
        activeCts?.Cancel();
        activeCts?.Dispose();
        activeCts = new CancellationTokenSource();
        var ct = activeCts.Token;

        SystemProxyManager.RestoreIfActive();
        await session.StopAsync();
        connected = false;
        PopulateNodeList();
        SetBanner(AccentAmber, "自动重连中…", $"触发原因：{reason}，等待出口网卡就绪");
        RefreshUiState();

        int[] delaysSec = { 2, 3, 5, 6, 8, 10 };
        for (var attempt = 1; attempt <= delaysSec.Length; attempt++)
        {
            if (ct.IsCancellationRequested || exitingApp) break;
            try
            {
                Log($"自动重连（第 {attempt}/{delaysSec.Length} 次）：等待 {delaysSec[attempt - 1]} 秒……");
                await Task.Delay(TimeSpan.FromSeconds(delaysSec[attempt - 1]), ct);
                RefreshAdapters(logChange: false);
                var adapter = GetSelectedAdapter();
                if (adapter == null || string.IsNullOrEmpty(adapter.GatewayIpv4))
                {
                    Log("出口网卡尚未恢复网关，继续等待……");
                    continue;
                }

                busy = true;
                RefreshUiState();
                try
                {
                    await ConnectInternalAsync(isAutoReconnect: true);
                    Log("自动重连成功，链路已恢复。");
                    return;
                }
                catch (Exception ex)
                {
                    Log($"第 {attempt} 次重连未成功：{TunnelSession.SanitizeLogLine(ex.Message)}");
                }
                finally
                {
                    busy = false;
                    RefreshUiState();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        reconnecting = false;
        if (!connected)
        {
            SetBanner(AccentRed, "自动重连未成功", "已恢复原有网络，请检查出口网卡后手动重试");
            Log("自动重连已结束，请确认出口网卡正常后重新点击“启用链路”。");
        }
        RefreshUiState();
    }

    private void CancelAutoReconnect()
    {
        if (!reconnecting) return;
        activeCts?.Cancel();
        reconnecting = false;
        Log("已取消自动重连。");
    }

    private void ImportFromFiles()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "选择节点配置文件（支持多选 JSON 或链接文本）",
            Filter = "配置文件|*.json;*.txt|所有文件|*.*",
            Multiselect = true
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            ImportFileList(dialog.FileNames);
    }

    private void ImportFileList(IEnumerable<string> filePaths)
    {
        int totalAdded = 0, totalUpdated = 0;
        var errors = new List<string>();
        foreach (var file in filePaths)
        {
            try
            {
                if (new FileInfo(file).Length > 2 * 1024 * 1024)
                    throw new IOException("单个文件超过 2 MB 限制。");
                var fallback = Path.GetFileNameWithoutExtension(file);
                var profiles = TunnelConfig.ImportMany(File.ReadAllText(file), fallback);
                var (added, updated) = state.UpsertNodes(profiles);
                totalAdded += added;
                totalUpdated += updated;
            }
            catch (Exception ex)
            {
                errors.Add($"{Path.GetFileName(file)}：{ex.Message}");
            }
        }

        if (totalAdded > 0 || totalUpdated > 0)
        {
            SaveStateQuietly();
            PopulateNodeList();
            RefreshUiState();
            Log($"导入完成：新增 {totalAdded} 个，更新 {totalUpdated} 个（已本机加密保存）。");
        }

        if (errors.Count > 0)
        {
            var msg = string.Join(Environment.NewLine, errors.Take(5));
            Log("部分文件导入未通过：" + msg);
            MessageBox.Show(this, msg, "导入提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    private void ImportFromText(string text, string sourceName)
    {
        try
        {
            var profiles = TunnelConfig.ImportMany(text);
            var (added, updated) = state.UpsertNodes(profiles);
            SaveStateQuietly();
            PopulateNodeList();
            RefreshUiState();
            Log($"已从{sourceName}导入：新增 {added} 个，更新 {updated} 个（已本机加密保存）。");
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void DeleteSelectedNode()
    {
        var sel = state.GetSelectedNode();
        if (sel == null) return;
        if (connected && activeNodeId == sel.Id)
        {
            MessageBox.Show(this, "该节点当前正在使用中，请先断开连接后再删除。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        state.Nodes.RemoveAll(n => n.Id == sel.Id);
        state.SelectedNodeId = state.Nodes.FirstOrDefault()?.Id;
        SaveStateQuietly();
        PopulateNodeList();
        RefreshUiState();
        Log($"已移除节点“{sel.Name}”。");
    }

    private void RenameSelectedNode()
    {
        var sel = state.GetSelectedNode();
        if (sel == null) return;
        using var dlg = new Form
        {
            Text = "重命名节点",
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(360, 120),
            Font = Font
        };
        var txt = new TextBox { Text = sel.Name, Left = 16, Top = 20, Width = 328 };
        var ok = new Button { Text = "确定", DialogResult = DialogResult.OK, Left = 180, Top = 68, Width = 76 };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Left = 268, Top = 68, Width = 76 };
        dlg.Controls.AddRange(new Control[] { txt, ok, cancel });
        dlg.AcceptButton = ok;
        dlg.CancelButton = cancel;
        if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(txt.Text))
        {
            sel.Name = txt.Text.Trim();
            SaveStateQuietly();
            PopulateNodeList();
            Log($"节点已重命名为“{sel.Name}”。");
        }
    }

    private void RelaunchElevatedAndConnect()
    {
        var exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            MessageBox.Show(this, "无法确定当前程序路径，请右键以管理员身份运行本程序。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        SaveStateQuietly();

        try
        {
            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = "--wait-mutex --auto-connect"
            };
            Process.Start(psi);
            releaseMutexAction();
            exitingApp = true;
            trayIcon.Visible = false;
            Close();
        }
        catch (Win32Exception)
        {
            Log("已取消管理员权限授权。你仍可切换到“系统代理模式”免权限使用。");
        }
    }

    private void SwitchModeFromTray(TunnelMode target)
    {
        if (connected || busy)
        {
            RestoreFromTray();
            MessageBox.Show(this, "切换工作模式前请先断开当前链路。", "NetLink", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        radTun.Checked = target == TunnelMode.Tun;
        radSystemProxy.Checked = target == TunnelMode.SystemProxy;
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private async void ExitApplication()
    {
        await ShutdownAndCloseAsync();
    }

    private async Task ShutdownAndCloseAsync()
    {
        if (exitingApp) return;
        exitingApp = true;
        watchdogTimer.Stop();
        networkDebounceTimer.Stop();
        NetworkChange.NetworkAddressChanged -= OnSystemNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnSystemNetworkAvailabilityChanged;

        activeCts?.Cancel();
        Enabled = false;
        try
        {
            SystemProxyManager.RestoreIfActive();
            await session.StopAsync();
        }
        catch { }

        SaveStateQuietly();
        trayIcon.Visible = false;
        trayIcon.Dispose();
        session.Dispose();
        iconIdle?.Dispose();
        iconConnected?.Dispose();
        iconReconnecting?.Dispose();
        Close();
    }

    private async Task RunGuardedAsync(Func<Task> action)
    {
        if (busy) return;
        busy = true;
        RefreshUiState();
        try
        {
            await action();
        }
        catch (OperationCanceledException)
        {
            Log("操作已取消。");
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
        finally
        {
            busy = false;
            RefreshUiState();
        }
    }

    private void ShowError(Exception ex)
    {
        var raw = ex is OperationCanceledException ? "连接检测超时，请确认出口网卡联网正常且节点有效。" : ex.Message;
        var message = TunnelSession.SanitizeLogLine(raw);
        if (string.IsNullOrWhiteSpace(message)) message = "操作未完成，请检查运行日志。";
        Log("提示：" + message);
        if (!connected && !reconnecting)
            SetBanner(AccentRed, "连接未成功", "请查看下方运行日志并确认出口网卡与节点状态");
        MessageBox.Show(this, message, "NetLink", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void SetBanner(Color dotColor, string title, string detail)
    {
        statusDot.BackColor = dotColor;
        statusDot.Invalidate();
        statusTitle.Text = title;
        statusDetail.Text = detail;

        if (!previewMode)
        {
            var icon = connected ? iconConnected : (reconnecting ? iconReconnecting : iconIdle);
            if (icon != null)
            {
                Icon = icon;
                trayIcon.Icon = icon;
            }
            var trayText = connected
                ? $"NetLink · 运行中 ({(activeMode == TunnelMode.Tun ? "虚拟网卡" : "系统代理")})"
                : (reconnecting ? "NetLink · 自动重连中" : "NetLink · 未连接");
            trayIcon.Text = trayText.Length > 63 ? trayText[..63] : trayText;
        }
    }

    private void RefreshUiState()
    {
        var hasNode = state.GetSelectedNode() != null;
        var hasAdapter = GetSelectedAdapter() != null;
        var editable = !busy && !connected && !reconnecting;

        cmbAdapters.Enabled = editable;
        btnRefreshAdapters.Enabled = !busy && !connected;
        radSystemProxy.Enabled = editable;
        radTun.Enabled = editable;
        chkLanBypass.Enabled = editable;
        chkDisableQuic.Enabled = editable;
        chkAutoReconnect.Enabled = !busy;
        chkMinimizeTray.Enabled = !busy;

        btnImportFile.Enabled = !busy;
        btnImportClip.Enabled = !busy;
        btnTestLatency.Enabled = !busy && state.Nodes.Count > 0 && hasAdapter;
        btnDeleteNode.Enabled = !busy && hasNode && !(connected && activeNodeId == state.SelectedNodeId);
        btnVerify.Enabled = !busy && connected;

        if (reconnecting)
        {
            btnToggle.Text = "取消重连";
            btnToggle.BackColor = AccentAmber;
            btnToggle.Enabled = true;
            trayToggleItem.Text = "取消重连";
        }
        else if (connected)
        {
            btnToggle.Text = "断开连接";
            btnToggle.BackColor = AccentRed;
            btnToggle.Enabled = !busy;
            trayToggleItem.Text = "断开连接";
        }
        else
        {
            btnToggle.Text = busy ? "连接中…" : "启用链路";
            btnToggle.BackColor = hasNode && hasAdapter && !busy ? AccentBlue : Color.FromArgb(148, 163, 184);
            btnToggle.Enabled = !busy && hasNode && hasAdapter;
            trayToggleItem.Text = "启用链路";
        }

        trayModeProxyItem.Checked = state.Mode == TunnelMode.SystemProxy;
        trayModeTunItem.Checked = state.Mode == TunnelMode.Tun;
    }

    private NetworkAdapterInfo? GetSelectedAdapter() =>
        cmbAdapters.SelectedItem as NetworkAdapterInfo;

    private void SaveStateQuietly()
    {
        try { nodeStore.SaveState(state); }
        catch { }
    }

    private void Log(string message)
    {
        var clean = TunnelSession.SanitizeLogLine(message);
        if (string.IsNullOrEmpty(clean)) return;
        if (IsDisposed || Disposing) return;
        if (InvokeRequired)
        {
            if (IsHandleCreated) BeginInvoke(() => Log(clean));
            return;
        }
        if (txtLogs.TextLength > 40000) txtLogs.Clear();
        txtLogs.AppendText($"{DateTime.Now:HH:mm:ss}  {clean}{Environment.NewLine}");
    }

    private void AdjustNodeListColumns()
    {
        if (lvNodes.Columns.Count < 5 || lvNodes.ClientSize.Width <= 100) return;
        var avail = lvNodes.ClientSize.Width - 18;
        var w0 = Math.Max(48, (int)(avail * 0.07));
        var w2 = Math.Max(140, (int)(avail * 0.21));
        var w4 = Math.Max(80, (int)(avail * 0.11));
        var remaining = Math.Max(120, avail - w0 - w2 - w4);
        var w1 = (int)(remaining * 0.42);
        var w3 = remaining - w1;
        lvNodes.Columns[0].Width = w0;
        lvNodes.Columns[1].Width = w1;
        lvNodes.Columns[2].Width = w2;
        lvNodes.Columns[3].Width = w3;
        lvNodes.Columns[4].Width = w4;
    }

    private static Panel CreateCard(Padding padding, bool autoSize)
    {
        var panel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = BgCard,
            Padding = padding,
            AutoSize = autoSize
        };
        panel.Paint += (s, e) =>
        {
            var p = (Panel)s!;
            using var pen = new Pen(BorderSubtle, 1);
            e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
        };
        return panel;
    }

    private static Label MakeFieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        ForeColor = TextMuted,
        Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
        Padding = new Padding(0, 6, 12, 0)
    };

    private static Button MakeSecondaryButton(string text)
    {
        var btn = new Button
        {
            Text = text,
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(248, 250, 252),
            ForeColor = TextPrimary,
            Padding = new Padding(8, 2, 8, 2),
            Cursor = Cursors.Hand
        };
        btn.FlatAppearance.BorderColor = BorderSubtle;
        btn.FlatAppearance.BorderSize = 1;
        return btn;
    }

    private static Icon CreateStatusIcon(Color accent)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using var bgBrush = new SolidBrush(accent);
            g.FillEllipse(bgBrush, 2, 2, 28, 28);
            using var linkPen = new Pen(Color.White, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
            g.DrawLine(linkPen, 11, 20, 21, 12);
            using var nodeBrush = new SolidBrush(Color.White);
            g.FillEllipse(nodeBrush, 7, 17, 7, 7);
            g.FillEllipse(nodeBrush, 18, 8, 7, 7);
        }
        var hIcon = bmp.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
