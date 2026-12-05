# Claude 桌面端 · 同一出口三协议版

这套 macOS 入口让 Claude 使用用户指定的公网 IPv4。Hysteria2、VLESS + REALITY、VLESS + TLS 各有一个本机回环监听，三路连接同一台 VPS。日常启动顺序是检查线路、核对出口和远端 DNS、用户确认、启动官方 Claude。macOS 网络扩展负责限制受管进程的出站连接。

## 代码从哪里看

| 任务 | 实现 |
| --- | --- |
| 窗口、确认、续期和退出 | [AppKit 入口](src/main.swift) · [会话后端](src/session_backend.py) · [授权时限](src/session_policy.py) |
| 主备切换、关闭已有连接、后台核查 | [网关改动](upstream/ccg_gate.py.ed) · [出口校验改动](upstream/ccg_guard.py.ed) · [源码还原工具](tools/assemble.py) |
| 检查服务与 DNS | [进入前检查](src/entry_preflight.py) · [DNS 观测](src/dns_probe.py) |
| 防火墙和苹果真机测试 | [出站规则](src/firewall/FilterDataProvider.m) · [真机服务核验](src/AppleDeviceResolver.swift) · [诊断日志](src/DeviceDebugLog.swift) |
| 启动官方客户端、登录浏览器 | [启动参数](src/launch.py) · [独立浏览器](src/browser_broker.py) |
| 构建、部署和回归 | [Xcode 工程定义](firewall-project.yml) · [部署生成器](tools/stage.py) · [测试源码](tests/) |

网络检测、网关和旧版故障切换依赖上游 Claude Code Guard。此目录保存本项目的改动，以标准 ed 补丁表示。组装脚本从固定 Git 提交读取四个 Python 文件，核对 SHA-256，应用补丁，再核对修改后的摘要。生成的完整 Python 源码可直接阅读、测试。上游代码的授权以原项目为准。[上游固定版本](https://github.com/xnydl/claude-code-guard/tree/ecf78f386c1af8b3a409355281a8c56e31d7a0f3) · [文件摘要](upstream/manifest.json)

## 在自己的 Mac 准备

需要 macOS 14 或以上、Xcode、XcodeGen、git 和 python.org 的签名版 Python 3.12。网关校验 TLS 时使用 certifi。可选的 FlClash 配置转换脚本使用 PyYAML。从仓库根目录运行以下命令。示例使用文档专用 IPv4，可以先完成离线验证。

```sh
cd same-exit
mkdir -p local
git clone https://github.com/xnydl/claude-code-guard.git local/claude-code-guard
python3 tools/assemble.py local/claude-code-guard
cp route-pins.example.json src/route-pins.json
/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 -m pip install --user certifi
/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 -B -m unittest discover -s tests -p 'test_*.py'
./build.sh --offline
```

## 部署自己的线路

1. 在 VPS 配置三个入口，分别监听 UDP 443、TCP 443、TCP 2443。准备 Hysteria2 密码、REALITY 的用户 UUID、公钥、short ID 和服务名，以及 TLS 的用户 UUID。Hysteria2 和 VLESS + TLS 的证书须与客户端填写的 TLS 名称匹配。[VPS 配置、AI 操作流程与故障测试](../VPS%20部署与故障切换.md)
2. 编辑本地的 `src/route-pins.json`。把 `expected_ip` 和 `expected_region` 改成独立确认的出口 IPv4 和两位地区代码。`server_ip` 是连接的 VPS 地址，`tls_name` 是证书名称，`interface` 是实际使用的物理网卡，`timezone` 用于界面显示。复制 `nodes.example.json` 到 `local/nodes.json`，填入上一步的参数。示例的 Hysteria2 使用 salamander，服务器采用普通认证时移除对应的两个 obfs 字段。
3. 取得支持这三种协议的 Mihomo 核心。在最终使用入口的 macOS 用户下执行下列命令，将最后一个参数换成该核心的绝对路径。生成器在 `prepared/` 写入权限受限的部署文件，按三路生成监听配置、核对其结构，将配置摘要写入 state.json。

   ```sh
   python3 tools/stage.py --nodes local/nodes.json --mihomo /absolute/path/to/mihomo
   /absolute/path/to/mihomo -t -d prepared/mihomo -f prepared/mihomo/config.json
   ```
4. 用自己的 Apple 开发者团队及 Bundle ID 设置 `CLAUDE_ENTRY_TEAM`、`CLAUDE_ENTRY_BUNDLE_ID`，运行 `./build.sh`，把签名后的入口安装到「应用程序」。宿主和扩展的签名授权见[桌面端说明](../桌面端.md)。更改出口参数后，同一份 route-pins.json 要同时用于重新构建宿主和生成后台文件。
5. 初装时退出入口和 Claude。创建权限 0700 的 `~/.claude-guard`，将 `prepared/` 中的 runtime、bin、logs、mihomo 和 state.json 原样复制进去，保留权限。把三个 plist 放进 `~/Library/LaunchAgents/`，程序在检查时启动它们。已有部署先备份相应目录和 plist，并核对当前端口占用。通过官方 Claude 支持的配置方式应用固定代理 `http://127.0.0.1:19199`。本版本启动时会检查当前应用的 Claude-3p 配置库中 egressProxyUrl 与该地址一致且未指定 PAC。缺少这项设置会使检查失败。
6. 打开签名入口，按 macOS 提示批准网络扩展和内容过滤。先检查再确认。用单独的测试会话依次模拟主路中断、出口 IP 不符、DNS 核查失败和三路全断，核对进入状态及已建立连接的关闭。撤回部署时使用入口菜单停用过滤，退出入口，再卸载这次添加的三个 LaunchAgent 并恢复备份。

## 切换规则和测试范围

- Hysteria2 最多独占最初 4 秒。首选失败或等满这段时间后开始检查备路。每个候选要通过实际连接、指定出口与远端 DNS 核验。同一轮里先完成全套核验的可用备路可以接管。
- 检查阶段的通行凭据限于检测服务。用户确认后才允许普通请求。出口不符、会话许可失效或线路证明过期会使网关关闭受管连接。三种传输共享 VPS，机器本身停机时三路都受影响。
- 苹果真机调试按签名、已配对设备、当前设备隧道和服务端口核验。现有持久日志覆盖受管 devicectl 的候选连接。Xcode 的自动化测试还有其他控制会话，当前记录不足以逐次判定它们的放行或拒绝。[防火墙判定与实机验收](../桌面端.md)
- 离线测试使用临时目录、模拟设备或回环服务。真实 VPS、DNS、VPN 切换和苹果测试控制会话要在用户自己的签名部署中验收。`tests/live_*.py` 用于单独的实机时段，回归命令只选择 `test_*.py`。
