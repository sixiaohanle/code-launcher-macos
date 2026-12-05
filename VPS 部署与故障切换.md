# VPS 部署与故障切换

这份指南从一台用户有权管理的 VPS 开始，直到 Mac 查到指定出口并通过断线验收。刚开始用公开桌面版时，先部署一条带认证的 HTTPS CONNECT 代理。三协议方案放在后半部分，适合需要额外传输备份的部署。

| 目标 | 组成 | 谁负责切换 |
| --- | --- | --- |
| 用公开桌面版连自建 VPS | Mac 专用入口 → HTTPS CONNECT → VPS 出网 | 公开版核对这一个入口和预期 IPv4 |
| 让同一个出口支持三种传输 | 独立客户端或网关 → Hysteria2、VLESS + REALITY、VLESS + TLS → 同一出口 | [三协议桌面入口](same-exit/README.md)负责核验和切换，或自备外部网关 |

## 第一步 · 准备 VPS

- 准备一台有固定公网 IPv4 的 Linux VPS、指向它的域名、可用的 SSH 登录和云防火墙管理权限。确定目标 IPv4 是 VPS 自己的公网出口，还是它上游的固定出口。记录 SSH 端口、现有占用和当前防火墙规则。
- 以下用 Debian 13 的 Squid OpenSSL 版举例。已有网站时，给代理选一个未占用的 TCP 端口，例如 8443。先用云防火墙把新端口限制给测试来源。Squid 启动和防火墙变更前，保留原 SSH 会话和可用的管理入口。[Debian 软件包](https://packages.debian.org/trixie/squid-openssl)
- 为代理域名取得可验证的 TLS 证书。证书的域名要和 Mac 端填写的 `tlsServerName` 一致。按机器已有的 ACME 流程配置自动续期。若用 Certbot 的 standalone HTTP-01，需要 TCP 80 可用。已有 Web 服务时则沿用它的验证方式，或用 DNS-01。续期后用 deploy hook 更新代理证书文件并重载 Squid。[Certbot 验证和续期](https://eff-certbot.readthedocs.io/en/stable/using.html)

## 第二步 · 建立带认证的 HTTPS CONNECT

在专用 VPS 上安装依赖。已有 Squid 或网站时，先备份配置、确认监听端口和服务用户，再合并配置。下面的 `htpasswd -c` 只用于首次创建独立密码文件，新增用户或改密码时去掉 `-c`。

```sh
sudo apt-get update
sudo apt-get install squid-openssl apache2-utils curl
sudo htpasswd -c /etc/squid/claude-proxy.passwd claude-proxy
sudo chown root:proxy /etc/squid/claude-proxy.passwd
sudo chmod 0640 /etc/squid/claude-proxy.passwd
```

用 `readlink -f /usr/sbin/squid` 核对运行版本。Debian 同时装有两种构建时，由 alternatives 选择。若未指向 `/usr/sbin/squid-openssl`，核对现有服务兼容性，再用 `sudo update-alternatives --config squid` 选择。把证书完整链和私钥部署到下方路径。示例采用 Debian 的 `proxy` 服务组，实际以服务配置为准。私钥和密码文件只给 root 与所需服务读取。代理密码在提示符内输入，由用户在 Mac 上存入钥匙串。

以下是独占 Squid 实例的最小配置，保存为 `/etc/squid/squid.conf`。现有实例应检查规则顺序和其他监听的影响。示例监听 TCP 8443，以用户名和密码认证，仅允许 CONNECT 到 HTTPS 端口。它先为入口的检测、API 和基础桌面访问放行一组域名。使用额外功能时，按应用实际需求增加已核实的域名。

```squid
https_port 8443 tls-cert=/etc/squid/tls/fullchain.pem tls-key=/etc/squid/tls/privkey.pem
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/claude-proxy.passwd

acl connect_method method CONNECT
acl https_destination port 443
acl named_targets dstdomain -n .anthropic.com .claude.ai www.cloudflare.com
acl private_destination dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 ::1/128 fc00::/7 fe80::/10 ff00::/8
acl authenticated proxy_auth REQUIRED

http_access deny !connect_method
http_access deny !https_destination
http_access deny !named_targets
http_access deny !authenticated
http_access deny private_destination
http_access allow authenticated
http_access deny all

cache deny all
access_log none
```

保留默认的目标 TLS 验证，按 VPS 实际网络另行阻断到自身、云元数据和管理网段的出站访问。用户的访问来源稳定时，在云防火墙里继续保留来源限制。检查已有配置没有额外对公网开放默认 HTTP 代理端口。[Squid TLS 监听](https://www.squid-cache.org/Doc/config/https_port/) · [Squid 访问控制](https://www.squid-cache.org/Doc/config/http_access/) · [目标匹配选项](https://www.squid-cache.org/Doc/config/acl/) · [Squid 代理认证](https://wiki.squid-cache.org/Features/Authentication)

先执行配置解析。新服务用 `systemctl enable --now squid` 启动；服务已运行且新配置解析成功时，执行 `systemctl reload squid`。用 `ss -ltnp` 看监听，用 `systemctl is-active squid` 核对状态。服务失败时查本机的 `journalctl -u squid -n 40`，交给 AI 的日志先遮盖用户名、IP 和其他识别信息。

```sh
sudo /usr/sbin/squid -k parse -f /etc/squid/squid.conf
sudo systemctl enable --now squid
sudo systemctl is-active squid
sudo ss -ltnp
```

验证失败时，先从云防火墙关闭这次新增的测试入口。若更新了已有实例，恢复它的配置与版本，重新解析后重载；若新建了独立实例，只停掉本次新增服务。核对原 SSH、网站和其他服务仍可用。

## 第三步 · 从 Mac 验证并导入

在 Mac 终端把域名改为自己的。第一条对允许目标的未认证请求应得到代理拒绝，通常是 HTTP 407。第二条会提示输入代理密码，成功后只输出一行 `ip=`。把它与事先确定的固定出口比对。代理 TLS 证书不可信时修正域名、证书链或续期部署。[curl 代理选项](https://curl.se/docs/manpage.html)

```sh
PROXY_URL='https://proxy.example.org:8443'
PROXY_USER='claude-proxy'

curl -q --noproxy '' --proxy "$PROXY_URL" --max-time 12 -sS -o /dev/null \
  -w 'CONNECT %{http_connect}\n' https://www.cloudflare.com/cdn-cgi/trace
TRACE=$(curl -q --noproxy '' --proxy "$PROXY_URL" --proxy-user "$PROXY_USER" \
  --max-time 12 -fsS https://www.cloudflare.com/cdn-cgi/trace) &&
  printf '%s\n' "$TRACE" | awk '/^ip=/{print; found=1} END{exit !found}'
```

从[线路示例](examples/desktop-route.json)复制一份到 Mac 本地，填入下面的信息，再到应用选择「导入线路」。程序使用 `serverIPv4` 建立连接，使用 `tlsServerName` 校验证书，按 `expectedIPv4` 比对最终出口。

| 字段 | 填写什么 |
| --- | --- |
| `serverIPv4` | Mac 实际连接的 HTTPS CONNECT 服务器公网 IPv4 |
| `port` | 上一步启用的 HTTPS CONNECT TCP 端口，本例是 8443 |
| `tlsServerName` | 代理 TLS 证书的域名 |
| `expectedIPv4` | 希望外站看到的固定出网 IPv4。直出时通常是 VPS 的公网出口 |
| `username` | 本例是 `claude-proxy`。首次检查时在应用的提示框里输入密码 |

先走[桌面端首次使用](桌面端.md#第一次使用)，批准系统扩展，运行「检查专线」。通过后再进入空闲的测试会话。分别核对普通 Mac 网络、Claude 的公网出口、断线后现有连接是否关闭，以及切换其他 VPN 后 Claude 是否仍受限制。带 DNS 验收时，用自己控制并临时加入目标清单的测试域名生成全新子域，结合权威 DNS 日志及 Mac 网络观察，确认查询由预期路径完成。测试后移除临时放行。只测到 IP 一致，还需要单独验证 DNS。恢复时重新检查，复查失败就保留阻断。

## 第四步 · 可选的三种传输备份

选择三协议入口时，从本节配置服务端，再按[三协议桌面入口说明](same-exit/README.md)生成 Mac 客户端配置。三条入口可以放在同一台 VPS 上，每条都配置到同一个预期的公网 IPv4 和已批准的解析路径。下表端口仅用于说明，实际先查端口占用。若一个 TCP 端口已由 HTTPS CONNECT 占用，就给 VLESS 的 TCP 监听换一个可用端口。

| 优先顺序 | 服务端和客户端需要对齐 | 示例监听 |
| --- | --- | --- |
| 1. Hysteria2 | 服务端启用 QUIC/UDP、TLS 证书和独立认证；客户端匹配服务器、端口、TLS 名称与认证 | UDP 443 |
| 2. VLESS + REALITY | 服务端设置 VLESS UUID、REALITY 私钥及服务参数；客户端填写匹配的 UUID、服务端公钥、服务名和 short ID | TCP 443 |
| 3. VLESS + TLS | 两端匹配 VLESS UUID、传输参数、TLS 域名和端口；客户端验证证书链 | TCP 2443 |

对于新的三协议部署，可以按 Hysteria2 官方服务端示例配置第一路，用支持两个 VLESS 入站的实现配置后两路。客户端可由独立 Mihomo 实例分别拨号。开始前核对选定版本，尤其是 REALITY，先验证实际握手再决定上线。证书私钥和 REALITY 私钥放服务端，客户端只取得相应的认证材料与公钥。三种协议的探测入口应可分别单测，绑定回环或私有套接字，并保持系统代理设置独立。[Hysteria2 服务端](https://hysteria.network/docs/getting-started/Server/) · [sing-box VLESS 入站](https://sing-box.sagernet.org/configuration/inbound/vless/) · [sing-box TLS 参数](https://sing-box.sagernet.org/configuration/shared/tls/) · [Mihomo Hysteria2](https://wiki.metacubex.one/en/config/proxies/hysteria2/) · [Mihomo VLESS](https://wiki.metacubex.one/en/config/proxies/vless/)

三协议入口按以下流程工作和验收。

1. **逐路测试。** 通过每条候选线路单独核对实际连接的服务器和协议、证书或公钥、固定公网 IPv4、目标可达性和远端 DNS。给每路及每轮设置总超时。任意一项明确不符，此路不得投入使用。
2. **优先主路。** 新会话先试 Hysteria2。首选可以独占约 4 秒；它明确失败或首选等待窗口到期时开始探测备路，整轮仍受总超时约束。优先使用符合策略且已通过全套检查的线路。不要用单次测速或 TCP 端口可达性决定放行。
3. **失效先阻断。** 当前线路失效时停止接收连接并关掉旧隧道；只有备用通过本轮检查才打开入口。三路全失败时保持断开。线路恢复后重新查验；健康备用在会话中保持使用，避免主备反复跳转。
4. **模拟故障。** 在独立测试环境逐路注入超时、出口不符和 DNS 失败，确认每段日志能指出线路、阶段、原因和耗时。再测三路同时失败、恢复、睡眠和重连。同一台 VPS 的断电、系统故障或公网 IP 变化会同时影响三路。三路备份解决的是传输层故障，还要回答是否需要容灾主机或固定出口设施。

仓库另有单路 HTTPS CONNECT 桌面版。若要让公开版使用带备份的链路，需在应用之外提供一条经过认证的 HTTPS CONNECT 入口，由入口后面的受管组件负责拨三条协议，并落实上面的停止转发和验收。三种协议的服务器端口不能直接填入公开版线路 JSON。

## 可直接交给 AI 的任务说明

先把下面的尖括号补齐。已有 SSH 和云防火墙权限的 AI 可以据此先检查再部署。用户自己输入密码，需要交互登录或系统批准时由用户完成。

> 我的 VPS 是我有权管理的机器。SSH 别名是 <SSH 别名>，系统是 <发行版和版本>，代理域名是 <域名>，预期公网出口是 <固定 IPv4>，本次选择 <单路 HTTPS CONNECT 或同一出口三协议>。
>
> 按《VPS 部署与故障切换》完成部署。先只读清点已有监听、云防火墙、TLS 证书及续期方式，保留 SSH 和现有服务。列出要写入的文件及回退方法，备份旧版，先验证配置再启动或重载，使用独立测试入口逐项验收。应保持原办公网络和其他 VPN 的设置。
>
> 若选择单路，交付带认证和证书校验的 HTTPS CONNECT 接口，并生成仅含地址、端口、TLS 域名、预期 IPv4 和用户名的本机线路 JSON。依据第三步验证未认证拒绝、认证后出口匹配、断线阻断及 DNS。若选择三协议，直接按第四步配置三路服务端，用仓库 same-exit 中的工具准备客户端、验证每条线路，再模拟故障与恢复。未通过的项目写实际错误和日志位置。
>
> 用本机钥匙串或服务端权限受限的文件保存凭据。交付时列出版本、配置文件位置、代理监听、测试结果和回退步骤。GitHub 只提交脱敏的模板与说明。
