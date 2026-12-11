# 热点 VPN · Windows v1.0.3

电脑通过 iPhone 热点连接与 Shadowrocket 相同的 VPN 节点，使用 Windows TUN 接管普通软件的 TCP、UDP 和 DNS。

## 使用

1. 电脑连接 iPhone 热点。手机只负责提供网络，Shadowrocket 的 VPN 和代理共享不需要保持开启。
2. 完整解压程序包，运行 `PhoneVpn.exe`。创建虚拟网卡需要管理员权限，启动时会出现 Windows 权限提示；已包含 .NET 运行时。
3. 手机网关默认是 `172.20.10.1`，点击“检测热点连接”确认网卡已连接。
4. 点击“导入节点文件”，直接选择 Shadowrocket 导出的单个节点 JSON；也支持单个完整 `vless://` 链接或单个 Xray VLESS 出站 JSON。不要使用订阅网址。成功导入后会加密保存最近一个节点，下次启动自动加载。
5. 点击“连接全局隧道”。程序验证同一 VPN 节点的 TCP、UDP DNS 回包，均通过后再启用虚拟网卡。重新打开原先已联网的软件。
6. 用完点击“断开并恢复网络”。退出后电脑恢复普通网络。

## 节点保存

节点使用 Windows DPAPI 按当前用户加密，保存在 `%LOCALAPPDATA%\PhoneVpn\last-node.dat`，不依赖原始 JSON 的路径。重新导入会覆盖上次保存的节点。启动只加载节点，点击“连接全局隧道”后才联网。

## 连接方式

v1.0.1 把 TCP 交给手机代理共享，UDP 又通过该共享连接 VLESS 服务器。真实热点测试显示：共享 TCP 成功，嵌套 VLESS 的 REALITY 认证失败；同一节点通过热点直接连接时，TCP 和 UDP 均通过。

v1.0.2 去掉手机代理共享和嵌套转发：所有应用 → Windows TUN → 本机 VLESS/xHTTP/TLS 或 REALITY → 手机热点网络 → VPN 节点 → 目标。电脑仍使用用户导入的同一个 VPN 节点，但建立的是电脑自己的 VPN 连接，不复用手机 Shadowrocket 的会话。

导入仍保留正确的认证 UUID、公钥、Short ID、SNI 和 xHTTP 参数，没有跳过 REALITY 认证或关闭证书验证，也不再依赖手机的 1082 共享端口。错误会指出具体失败阶段。

## 支持范围与数据

- Windows 10/11 x64，当前支持 VLESS + xHTTP + TLS/REALITY。暂不支持 xHTTP 独立 `downloadSettings` 和过时的 `allowInsecure=1`。
- 绑定手机热点网卡，避免误用另一张以太网卡。没有直连备用出口。隧道运行时 WFP 阻止其它程序绕过隧道；回环、DHCP 等系统必需流量由核心放行。
- 接管普通软件的 TCP、UDP、DNS；其它 VPN、特殊驱动或虚拟机可能不兼容。Xray TUN 的 ping 响应不能证明远端可达。
- 主动断开、程序退出或核心异常退出后，电脑恢复普通网络；程序退出后没有持续的断网保护。核心仍运行但联网检测失败时，保留隧道，供用户重试或主动断开。
- 导入的节点使用 Windows 当前用户加密保存，启动时自动加载。连接时在 `%LOCALAPPDATA%\PhoneVpn\run-*\config.json` 生成受本机用户、管理员及 SYSTEM 权限保护的临时配置，正常断开后删除。强制终止可能留下目录，可关闭程序后自行清理。原始节点文件不会被修改或删除。
- Shadowrocket 原生 JSON 中，`password` 是 VLESS 认证 UUID，`uuid` 是本地记录编号。程序不会将凭据写入日志，也不会请求节点 `data` 字段中的订阅地址。

## 验证

- 使用用户真实节点和 iPhone 热点，生产连接代码的 TCP HTTPS、UDP DNS 回包测试均通过；全程未启用全局 TUN 或修改系统路由。
- 29 项配置断言（含用户原始 JSON 的本地校验）通过。
- 本地 VLESS/xHTTP/TLS 实际 TCP、UDP 收发，以及服务器停止后没有直连回退的测试通过。
- 用户已确认 v1.0.2 的全局 VPN 连接成功。v1.0.3 仅增加节点持久化，不改变连接路径。
- 节点加密保存、跨进程重新加载、覆盖更新、损坏存储恢复测试通过。

运行测试：

```powershell
$env:MSBuildEnableWorkloadResolver = 'false'
dotnet run --project tests/ConfigTests.csproj -- tests/work
python tests/integration.py
```

## 构建和第三方组件

源码在 `src`，构建脚本为 `build.ps1`，需要 .NET 8 SDK 和 Python 3。下载脚本固定官方 Xray 版本并核验发布元数据中的 SHA-256。

- Xray-core v26.11.9：[官方发布](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)、[对应源码](https://github.com/XTLS/Xray-core/tree/v26.11.9)、[源码归档](https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.zip)。原版二进制，未修改，MPL 2.0 许可见 `licenses/xray-LICENSE`。
- Wintun：随上述 Xray 官方发布包提供的签名 DLL，分发条款见 `licenses/Wintun-LICENSE`，项目见 [Wintun](https://www.wintun.net/)。
- .NET 运行时：自包含发行包包含 Microsoft .NET 8.0.28；许可见 `licenses/DOTNET-LICENSE` 和 `licenses/DOTNET-THIRD-PARTY-NOTICES`。
- 参考：[Xray TUN](https://xtls.github.io/config/inbounds/tun.html)、[Xray dialerProxy](https://xtls.github.io/config/transports/sockopt.html)、[社区对 Shadowrocket 共享 UDP 的测试](https://github.com/FrostSue/Phone-Tether-Tunnel)。本项目没有运行或复制该社区项目的安装/监控脚本。
