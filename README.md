# NetLink · Windows 网络链路工具 v2.0

面向多网卡 Windows 环境的桌面网络链路管理工具，支持指定出口网卡进行远端链路转发，提供系统代理与虚拟网卡双模式、局域网/内网直连分流、多节点加密管理、并发测速与断线自动重连。

## 快速使用

1. 完整解压程序包，运行 `NetLink.exe`（已内含 .NET 8 运行时）。
2. 在 **出口网卡** 下拉框中确认目标出口网卡（程序会自动识别在线网卡，并优先选中无线/外联出口网卡；插拔网卡后可点击“刷新网卡”）。
3. 点击 **导入文件**（支持多选）或 **剪贴板导入**，导入节点 JSON 文件或配置链接（也可直接将 `.json` / `.txt` 文件拖入窗口）。导入后使用 Windows DPAPI 本机加密保存，支持多节点列表管理与双击快速切换。
4. 选择工作模式：
   - **系统代理模式（推荐日常使用）**：无需管理员权限，自动开启本地 `HTTP 127.0.0.1:10809` 与 `SOCKS5 127.0.0.1:10808` 并写入系统设置，默认绕过局域网与公司内网，不中断已有连接。
   - **虚拟网卡模式（全局接管）**：创建 `NetLinkTun` 虚拟网卡接管全软件 TCP、UDP 与 DNS；勾选“局域网 / 内网直连”时，仅接管公网路由并保持本地内网直通。如当前非管理员权限，启用时会自动提示以管理员身份重启并连接。
5. 点击 **启用链路**。使用完毕点击 **断开连接**，或从系统托盘右键退出，程序会自动恢复原有系统网络配置。

## 核心优化

- **防环路内置 DNS**：节点远端地址为域名时，核心通过内置 `dns-internal` 仅经由所选出口网卡的 DNS 与备用公共 DNS 解析，避免双网卡环境下误走内网 DNS 或开启虚拟网卡后 DNS 缓存过期引发解析环路/断流。
- **多协议与传输兼容**：支持 VLESS（TCP + Vision 流控、xHTTP、WebSocket、gRPC、HTTPUpgrade + TLS/REALITY）、Trojan、VMess 与 Shadowsocks 节点 JSON 及分享链接，支持一次批量导入与去重更新。
- **无线链路稳定性优化**：启用 TCP KeepAlive 保活、TCP_NODELAY、双栈 Happy Eyeballs 竞速、TUN 1400 MTU 优化、可选禁用 QUIC（UDP 443）避免网页加载卡顿，以及网卡波动或核心异常后的自动重连。
- **安全与崩溃恢复**：
  - 节点配置经 Windows DPAPI 按当前用户加密保存在 `%LOCALAPPDATA%\NetLink\profiles.dat`。
  - 运行时临时配置保存在受本机用户、管理员及 SYSTEM ACL 保护的 `%LOCALAPPDATA%\NetLink\run-*` 目录，停止后立即删除。
  - 系统代理修改前会备份原始配置至 `%LOCALAPPDATA%\NetLink\proxy-backup.json`，退出、注销或异常终止后下次启动均会自动还原。
  - 运行日志自动过滤核心启动横幅并对链接与凭据脱敏。

## 测试与构建

运行自动化测试：

```powershell
$env:MSBuildEnableWorkloadResolver = 'false'
dotnet run --project tests/ConfigTests.csproj -- tests/work
dotnet run --project tests/persistence/NodeStoreTests.csproj
python tests/integration.py
```

构建发布包（需要 .NET 8 SDK 和 Python 3）：

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

## 第三方组件与许可

- Xray-core v26.11.9：[官方发布](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，下载脚本固定 SHA-256 校验，原版未修改，MPL 2.0 许可见 `licenses/xray-LICENSE`。
- Wintun：随官方发布包提供的签名驱动库，许可见 `licenses/Wintun-LICENSE`。
- .NET 运行时：Microsoft .NET 8.0.28 自包含运行时，许可见 `licenses/DOTNET-LICENSE` 与 `licenses/DOTNET-THIRD-PARTY-NOTICES`。
