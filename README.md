# 轻渡网关

轻渡网关面向使用 `fw4` 和 `apk` 的 ARM64 OpenWrt 路由器。原始 TCP、UDP 由 Linux 内核转发。轻渡维护 STUN 映射、接口和防火墙规则，Web 站点由进程内的 HTTP/HTTPS 服务和 WAF 处理。

使用 LuCI 时，用浏览器打开 [轻渡网关选项手册](LUCI-GUIDE.html)。可按页签查阅，也可搜索界面上的选项名、用途或示例，例如「源端口修改」「外网访问」「记录来源」。手册对应 Lite 0.3.9-r18。

## 功能

- Web 服务按域名和路径前缀分流，支持 HTTP/HTTPS 反代、多上游轮询、健康检查、上游请求头、路径改写、静态目录和重定向，可按站点开启访问日志。
- 轻量 WAF 检测路径穿越、SQL 注入、XSS、请求体大小、IP 允许与拒绝、User-Agent 规则和每 IP 限流。拦截模式会按阈值临时封禁来源地址。
- `coraza` 构建标签提供 Coraza 和 OWASP CRS LTS 规则。轻量版不包含 CRS 资源。
- 普通转发和 STUN 穿透均支持 IPv4、IPv6 和双向跨族 TCP/UDP。同一端口可分别用于不同协议、不同入口地址族。
- STUN 支持按顺序故障切换服务器，可将内网目标端口设为 `mapped`，并通过 qBittorrent Web API 同步监听端口。普通转发可跟随该端口，同族 TCP 也可转到路由器本机服务。
- IPv6 内网主机可按后缀和协议直接放行。地址跟随内网接口前缀，端口可固定或跟随 STUN 映射。
- [动态域名服务商](#r11-动态域名服务商)可从 WAN、WAN6、指定接口 IPv4/IPv6、内网主机 IPv6、已生效的 IPv6 放行、取址脚本、STUN 或按地址族查询的 HTTPS 服务取址。支持 TXT 的服务商还能发布含协议和端口的 STUN 地址。同一轮复用相同来源和目标的取址结果。
- SSL/TLS 支持本地 PEM、Let’s Encrypt 单域名与泛域名证书，可将根域及泛域名合签。Cloudflare DNS-01 通过临时 TXT 记录验证域名控制权。默认提前 30 天自动续期，可调为 1～60 天，支持单张操作与变更通知。
- 计划任务支持刷新转发、更新动态域名、检查证书、执行受限脚本、发送通用 Webhook 和 STUN 映射邮件。
- LuCI 总览显示运行状态、已启用的规则数量及各功能入口。各模块在规则列表单独管理，全局设置集中在「网关设置」。

## 目录

| 路径 | 作用 |
| --- | --- |
| `*.go` | 网关、WAF、STUN、DNS、证书和 Web 实现 |
| `files/etc/config/qingdu` | UCI 初始配置 |
| `files/etc/init.d/qingdu` | procd 服务定义 |
| `files/www/luci-static/resources/view/qingdu.js` | LuCI 管理页面 |
| `pack/apk.sh` | 使用 `apk-tools` v3 生成安装包 |
| `build.sh` | 交叉编译 Lite、Coraza 和 Android ARM64 手机端 |
| `*_test.go` | STUN、nft batch、WAF、代理、证书和 Cloudflare 测试 |

## 构建

交叉编译需要 Go 1.26 或更高版本。宿主机还需要支持 `mkpkg` 的 `apk-tools` v3。OpenWrt 运行时的 `apk` 用于安装，不包含 `mkpkg`。

```sh
ANDROID_CC=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang APK=/path/to/apk-static ARCH=aarch64_cortex-a53 ./build.sh
```

`ANDROID_CC` 指向 NDK 的 ARM64 API 29 编译器时，手机端支持 Android 10 及以上的系统 DNS。省略该变量可生成纯 Go 版本，在缺少常规解析配置的 Android 上需指定 `dns`。

构建结果位于本地的 `dist/`。GitHub Actions 自动构建两种 OpenWrt APK、Android ARM64 和 KernelSU 安装包，并上传 SHA-256 校验文件。构建产物可在对应的 [Actions 运行记录](https://github.com/xkcore123/gateway-lite/actions/workflows/build.yml) 下载。AX6 使用 `aarch64_cortex-a53`，其他 ARM64 目标应根据 `apk --print-arch` 的结果设置 `ARCH`。

开发时可以只交叉编译程序并运行隔离 OpenWrt 的测试二进制。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w -buildid=' -o qingdu .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o qingdu.test .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -tags coraza -o qingdu-coraza.test .
```

## 安装和启用

Lite 与 Coraza 使用相同包名，选一个安装。Lite 适合以端口转发为主的路由器，需要 OWASP CRS 时选 Coraza。procd 设置的 Go 内存软限制分别为 24 MiB 和 28 MiB，进程 RSS 还包括程序映像等内存。以下示例使用 r18 Lite。升级前备份当前 UCI、证书和凭据。回退时先恢复对应版本的配置，再装回原版 APK。

```sh
apk add --allow-untrusted --force-non-repository /tmp/luci-app-qingdu-0.3.9-r18-aarch64_cortex-a53-lite.apk
uci set qingdu.main.enabled='1'
uci commit qingdu
/etc/init.d/qingdu enable
/etc/init.d/qingdu restart
```

在 LuCI 的「网关设置 → 基本设置」填入实际逻辑接口名，默认是 `wan` 和 `wan6`。转发入口所在的防火墙区域须为 `wan`。旧配置省略 `family` 时，转发和 STUN 默认 IPv4，Web 站点默认双栈。

在总览选择业务入口，再点对应规则的「编辑」。「常用设置」按当前所选用途显示需要填写的字段。保存编辑窗口后，在列表勾选「启用」，再点页面底部的「保存并应用」。新建规则使用英文字母、数字或下划线命名，其他模块会按这个名字引用它。

用域名打开 qBittorrent 或 aria2 的网页时，在「Web 服务」查看访问域名、轻渡监听端口、后端网址和 HTTPS 证书。需要 qBittorrent 接收公网 BT 连接时，在「端口转发」或「STUN 穿透」查看对应 TCP、UDP 规则。需要自动更新 A、AAAA 或 STUN 的 TXT 记录时，在「动态域名」选择地址来源和 DNS 服务商。

LuCI 中的令牌、密码和 Webhook 凭据均可直接粘贴到输入框。输入框默认显示圆点，右侧按钮可在当前编辑期间显示或隐藏原文。保存时轻渡把凭据写入 `/etc/qingdu/secrets/` 的随机文件并只在配置中保存文件名，旧配置和手工编辑 UCI 仍使用凭据文件名。

### Android ARM64 手机端

KernelSU Next 安装 `qingdu-mobile-0.3.9-r18-ksu-arm64.zip`，配置在 `/data/adb/qingdu-mobile/mobile.conf`。Termux 可解压同版 `android-arm64.tar.gz`，复制 `mobile.conf.example` 为 `mobile.conf` 后运行 `./termux.sh`。配置变更后重启转发进程。[示例](cmd/qingdu-mobile/mobile.conf.example)

在「动态域名」新建两条同名记录，例如 `access.example.com`。AAAA 选「内网设备 IPv6（按 MAC）」、`lan` 和目标设备。另在「端口转发」放行 目标设备实际监听的 IPv6 TCP 端口。TXT 选「STUN 公网 IP 和端口（TXT）」及这项服务的 IPv4 TCP 映射，内容随映射变化。轻渡负责向 DNS 服务商写入记录。手机只填 `host=access.example.com` 和 IPv6 服务端口 `port=8443`。已有独立 TXT 名时仍可填 `txt`。

模块通过 Android 默认物理网络并行查询 AAAA 和 TXT，使用系统 DNS。可另配 `dns` 和 `dns-tls`。首次连接时解析，有活动连接时按 `interval` 复核，空闲时停止轮询。端口仅监听 `127.0.0.1`，三个入口共享一个进程、一份缓存和连接上限。

| 配置示例 | 新连接行为 |
| --- | --- |
| `listen=18080` | 自动。先连 AAAA 的 IPv6 和 `port`，失败或无候选时回退 TXT 的 IPv4 和映射端口。 |
| `listen4=18081` | 手选 IPv4。只拨 TXT 里的 `tcp://IPv4:映射端口`。 |
| `listen6=18082` | 手选 IPv6。只拨 AAAA 的地址和 `port`。 |

手选端口省略或为 0 时关闭。三个已启用的端口须互不相同。KernelSU 中点「操作」查看连接路线及两种记录的解析状态。命令行可用 `./qingdu-mobile -host access.example.com -check` 检查，至少有一种可用端点即返回 0。

例如本机服务监听 TCP `32056` 时，轻渡的 STUN 本地端口填 `32055`，目标选 `local`，服务端口填 `32056`。默认由系统把入站连接从 `32055` 转到 `32056`。勾选「源端口修改」后，内核将发往 STUN 和独立保活目标的 TCP 源端口改成 `32056`，新的外部连接直接进入本机服务。两种方式都使用「运行状态」显示的公网端口对外连接。

### Web 服务的外网访问

站点设置决定监听端口、域名和后端。新端口默认只监听。在「Web 服务」编辑主站点，按需加开 IPv4、IPv6 或双栈入口，在列表启用站点并保存应用。同一地址族和端口只需一个外网入口。编辑页显示该端口已启用的入口，页面下方「外网访问」列出共用站点，可调整启用状态、IPv6 取址接口和开放时段。

在 LuCI 移走、停用或删除该端口最后一个启用的站点后，保存并应用会一起关闭原入口。仍有 DDNS 或任务引用时，页面会列出需先调整的规则名。改端口后要在新端口上另选需要的外网入口。直接编辑 UCI 时需同步处理入口和引用。

新建的外网入口保存为 `config web_access`，使用 `family`、`port`、`enabled` 及可选的 `lookup`、`active_hours`。旧版同端口的 `target 'web'` 规则按原名称在这里管理，DDNS 与公网检测可继续引用。内核在 `input_wan` 放行 TCP，入口与监听端口不同时才需要在「端口转发」配置端口改写。

## 内核转发条件

| 入口 → 目标 | 内核处理 | 后端通常看到的来源 |
| --- | --- | --- |
| IPv4 → IPv4、IPv6 → IPv6 | nftables DNAT、conntrack | 客户端源地址，回程需经过网关 |
| IPv6 → 内网主机后缀 | `forward_wan` 精确放行，保留目标地址和端口 | 客户端源地址，回程需经过网关 |
| IPv4 → IPv6 | nftables、`qd46`、二次 DNAT 和地址伪装 | 路由器内网 IPv6 地址 |
| IPv6 → IPv4 | nftables、`qd64`、二次 DNAT 和地址伪装 | 路由器内网 IPv4 地址 |

同族 DNAT 在原 IP 头内改写目标地址和端口。跨族还需要转换 IP 头和传输层校验和，由固件中的 `nat46` 完成。自编译固件可选 `CONFIG_PACKAGE_kmod-nat46=y`，运行时应能看到 `/proc/net/nat46/control`。单独安装模块时要匹配正在运行的内核 ABI。跨族还需要 `ip` 能管理双栈主机路由、启用 IPv4 和 IPv6 转发并能路由到目标。

基础规则依赖 `inet fw4` 的 `dstnat`、`forward_wan`、`input_wan` 链。IPv6 入口另需 `mangle_prerouting`。跨族另需 `raw_prerouting`、`forward`、`srcnat` 和 `mangle_forward`。缺模块、缺相应链或转换接口、路由被占用时，对应规则显示停用原因。转换使用 `192.0.2.121` 至 `192.0.2.124` 和 `fd46:7164:1::1`、`fd46:7164:1::2`、`fd46:7164:2::1`、`fd46:7164:2::2`。

0.3.4 在 `mangle_prerouting` 中按原入口及后端的 IPv6 地址和端口匹配已 DNAT 的 TCP/UDP 回包，在路由查找前恢复原入口源地址，使回包能匹配使用源前缀约束的 WAN6 路由。IPv6 → IPv4 的回包匹配 `qd64` 的 IPv6 中转地址。可以在该链查看 `qd6_reply_tcp`、`qd6_reply_udp` 对应规则的命中计数。

0.3.3 调整了两对 IPv4 中转地址，避开 AX6 固件 MAP-T 补丁在 UDP 校验和计算中截断进位的问题。IPv4 转 IPv6 的请求和 IPv6 转 IPv4 的回包都经过这一转换步骤。若计算结果恰好为零，`raw_prerouting` 会在连接跟踪前按 RFC 8200 第 8.1 节将其编码为 `0xffff`。规则只匹配轻渡转换接口和对应的 IPv6 中转地址对。可用 `nft list chain inet fw4 raw_prerouting` 查看 `qd_x_csum` 和 `qd6_x_csum` 的命中计数。

### 如何判断公网能否连接

LuCI 总览按当前 WAN 地址提示运营商共享地址段（`100.64.0.0/10`）、私有 IPv4 或 IPv6 唯一本地地址（ULA）。

- 「内核转发已启用」表示路由器已装好规则。WAN 使用共享或私有 IPv4 时，公网发来的数据还需要上游把对应协议和端口映射到路由器。IPv6 入口需要可路由的 IPv6 地址及上游放行。
- 「已取得映射」显示 STUN 服务器观察到的地址和端口。外部客户端应使用这个端点，映射端口可能与路由器入口端口不同。能否连接还取决于上游 NAT 是否允许其他来源使用映射、运营商入站策略和目标服务的监听状态。

## UCI 示例

下面的配置演示 TCP 普通转发和 UDP STUN 转发。将地址、端口及服务器换成实际值，再启用规则。`server` 可填一个 STUN 服务器或用空格分隔多项，在 LuCI 也可每行填写一个。服务器须支持该规则的协议和地址族。启动时从第一项开始，失败后按顺序尝试，已连通的服务器继续保活。备用服务器故障时会继续轮转，列表末尾之后回到第一项。配置多台服务器时，展开「服务器检测 → 最近记录」可查看最近应答的服务器在生效列表中的序号。`target` 是内网服务地址。

```uci
config global 'main'
	option enabled '1'
	option wan 'wan'
	option wan6 'wan6'

config forward 'smb'
	option enabled '1'
	option proto 'tcp'
	option port '14445'
	option target '192.168.50.20'
	option dest '445'

config stun 'game_udp'
	option enabled '1'
	option proto 'udp'
	option server 'stun.example.com:3478 stun-backup.example.com:3478'
	option interval '15'
	option port '32152'
	option target '192.168.50.20'
	option dest '8443'
```

### r10 服务器池、租约和系统转发

- 多条规则共用 STUN 服务器时，在「网关设置 → STUN 与保活」填写每个地址族的默认服务器，每行一项。单条 STUN 规则的 `server` 留空时继承对应列表。TCP 专用服务器和额外保活按需填写。每条可指定 `timeout`（连接和应答各 1～10 秒，默认 4）、`attempts`（每轮最多新建连接 1～8 次，默认 2）、`retry_interval`（失败轮次间隔 1～60 秒，默认 5）。「测试服务器」使用临时源端口，在 20 秒内依次尝试到首个有效应答。公网回连请使用主动检测。
- 计划任务的 `action=script`、`schedule=@stun` 和 `mapping` 指向穿透规则。首次映射、端点变化或失效后重新建立时运行 `jobs` 下的脚本，通过 `STUN_规则名_IP`、`STUN_规则名_PORT` 读取端点。
- 需要上游路由器配合时，IPv4 可选填 `natpmp_gateway` 或 `upnp_url` 之一，前者填网关 IPv4，后者填 WANIPConnection:1 的 HTTP 控制地址、端口和路径。限私有或共享 IPv4。轻渡以该规则的出口地址、本地端口和协议申请 180 秒租约，定期续租，停用后等待租约到期。运行状态单列上游端口，DDNS 与通知使用 STUN 结果。
- 同族内网 DNAT 可在 `target` 中用空格分隔最多四个地址或域名，例如 `192.168.50.10 nas.example`。每分钟刷新域名，去重后保留最多四个合格地址。新连接由 nftables 随机选择后端，已有连接由 conntrack 维持。域名取址失败时移除相应目标，全部失效时暂停该入口。跨族规则使用单一 IP。
- 同族 DNAT 可选 `max_connections`（1～1000000）及 `rate_kib`（1～10000000 KiB/s）。规则的所有端口和后端合计，UDP 按连接跟踪条目计数，限速对双向合计超额的包执行丢弃。流量卸载可绕过限速。连接数上限依赖内核 `nft_connlimit`，启动检查未通过时暂停设置了上限的规则。确认内核支持后重启轻渡重新检查。
- LuCI 保存时核对系统 WAN 重定向的协议、地址族和端口重叠。提示后还需核对来源和地址等条件。`qingdu redirects` 只输出比对所需的规则摘要。

### 指定出口、连续端口和连接快照

- 在「STUN 穿透 → 保活与联动」可指定 STUN 出口。留空跟随「网关设置」的外网接口，`option lookup 'wan2'` 使用指定逻辑接口，`option lookup 'wan2 | 100.64.8.3'` 固定使用此接口已有的单播地址。r9 在运行时检查出口设备所属的 fw4 区域。接口或地址消失、设备离开 wan 区域时暂停对应映射，恢复后重新绑定。相同地址族、协议的本地端口仍须唯一。
- 指定出口时，轻渡先为本机 STUN 套接字的出接口、协议、源地址和端口建立 srcnat 例外，避免 WAN 伪装改写第二地址。运行状态显示成功应答数和映射变化次数。首次获取映射计入应答，后续公网地址或端口改变才计入变化。重建转发组或重启会重置计数。
- 「端口转发」可填 `port '15000-15009'` 和 `dest '8000-8009'`，按顺序逐个转发。每条最多 256 个连续端口。IPv6 主机后缀放行直接填写入口范围并省略 `dest`。STUN、Web 和跟随映射端口的规则用单端口。公网检测对范围只检查首端口。
- 点击「刷新转发连接与流量」或执行 `/etc/init.d/qingdu stats`，稍后在各条生效的转发及 STUN 规则旁查看采样时间、连接跟踪条数、原方向和应答方向字节数。轻渡按当时的入口和目标元组匹配 `/proc/net/nf_conntrack`，跨族转发只算第一段。UDP 会话、尚未过期的已关闭 TCP 连接也可能在表内。已过期的连接不再计入，硬件卸载可能影响计数。内核缺少字节计数时仅显示条数。

下面的跨族示例将 IPv6 入口的 TCP 端口转到内网 IPv4。反方向填 `family 'ipv4'` 和裸 IPv6 目标地址。STUN 规则同样支持 `nat46 '1'`。

```uci
config forward 'v6_to_v4'
	option enabled '1'
	option family 'ipv6'
	option nat46 '1'
	option proto 'tcp'
	option port '14445'
	option target '192.168.50.20'
	option dest '445'
```

### 目标端口跟随和本机 TCP 服务

下例为同一台主机分别保持 TCP 和 UDP 映射。两个协议的公网端口可能不同，外部客户端按各自的映射地址和端口连接。内网目标端口统一跟随 TCP 映射。TCP 映射失效时撤下两条转发，只有 UDP 映射失效时撤下 UDP 转发。

```uci
config stun 'bt'
	option enabled '1'
	option proto 'tcp'
	option port '15000'
	option server 'stun.example.com:3478'
	option target '192.168.50.10'
	option dest 'mapped'

config stun 'bt_udp'
	option enabled '1'
	option proto 'udp'
	option port '15000'
	option server 'stun.example.com:3478'
	option target '192.168.50.10'
	option dest 'mapped'
	option mapping 'bt'
```

在「STUN 穿透」将「内网服务端口」设为「跟随 STUN 公网端口（mapped）」，再指定「端口取自哪条 STUN 规则」。默认使用本规则取得的端口。引用其他规则时，来源须已启用，与本规则同地址族，均关闭跨族转发，且来源自身使用独立端口。Webhook、TXT 和公网检测使用各自的公网端点。普通 UDP 入口可继续使用 `config forward 'bt_udp'` 并省略 `server`，此时上游需另行提供 UDP 入站。

要联动 qBittorrent，只在提供端口的 `bt` 规则填写 `endpoint`，路径以 `/api/v2/app/setPreferences` 结尾。轻渡 POST 更新 `listen_port` 后，从同一反代前缀的 `app/preferences` 回读核对。该账号需具备读写权限。回读临时失败时先重试读取，端口不一致时才重新写入。外部应用若只发布一个端口，仍需确认它如何告知对端独立的 UDP 端口。

要将同族 TCP 入口转给路由器上的独立服务，填 `target 'local'`，`dest` 填固定端口。服务需在该入口地址或通配地址上监听。使用 STUN 时，`port` 与 `dest` 须不同。

`option rewrite_source '1'` 仅适用于同族 TCP 的 `local` 或 `web` 固定端口。仅在发起新连接前向 `srcnat` 的轻渡映射表写入短期匹配项，限定本机、出口、源地址与端口、实际连接的对端地址与端口。连接建立后由 conntrack 维持。防火墙放行、连接统计及上游租约采用服务端口。需支持 nftables `destroy element`；此选项默认关闭。

BT 的两条 STUN 映射按协议分别工作。发往实际 UDP 公网端口的数据可到达 qB；对端只知道 TCP 公网端口时，按此号码发来的 UDP 新连接需要同号的 UDP 映射。DHT 主动查询的回包可沿已有连接返回。

### IPv6 内网主机后缀放行

适用于内网设备有可路由的 IPv6 地址，前缀可能变化、主机后缀固定的场景。在 LuCI「端口转发」中选择 IPv6、关闭内核跨族转发，转发目标填 `::42` 这样的后缀，IPv6 取址接口填 `lan` 等内网逻辑接口。WAN 入口端口填主机实际监听端口，或填 `mapped` 并选择已启用、关闭跨族转发的 STUN 规则。后缀模式下省略 `dest`。

下例接上面的 `bt` 规则。`::42` 的 TCP 和 UDP 都跟随同一条 IPv4 TCP 映射的端口号，`::43` 独立放行 TCP 9556。IPv6 客户端连接主机当前的完整 IPv6 地址和放行端口。主机需监听该端口，并允许外部入站。

```uci
config forward 'bt6'
	option enabled '1'
	option family 'ipv6'
	option proto 'tcp'
	option lookup 'lan'
	option target '::42'
	option port 'mapped'
	option mapping 'bt'

config forward 'bt6_udp'
	option enabled '1'
	option family 'ipv6'
	option proto 'udp'
	option lookup 'lan'
	option target '::42'
	option port 'mapped'
	option mapping 'bt'

config forward 'fixed6'
	option enabled '1'
	option family 'ipv6'
	option proto 'tcp'
	option lookup 'lan'
	option target '::43'
	option port '9556'
```

- 后缀从 `::` 开始，后接一至四组十六进制数，避开 `::`、`::1`、IPv4 映射地址和路由器自身地址。轻渡从内网接口有效的全球单播地址中，选择首个掩码长度为 1～64 的地址，取其所在的 `/64` 与后缀组合。接到更大的委派前缀时也使用路由器在该接口所在的 `/64`。
- WAN6 与内网接口须解析到不同的三层设备。规则匹配入接口、出接口、目标 IPv6、协议和端口。取址失败时撤下对应放行，映射过期时撤下跟随该映射的放行。固定规则独立生效。重载或更换前缀后用新连接验证，已有会话可能继续由 conntrack 处理。
- 用 `nft list set inet fw4 qd_lan6_tcp` 和 `nft list set inet fw4 qd_lan6_udp` 查看跟随 IPv4 映射的放行。固定端口和跟随 IPv6 映射的规则在 `qd6_lan6_tcp`、`qd6_lan6_udp`。运行状态会显示完整端点或等待原因。

### 内网主机和脚本取址

从 `0.3.9-r6` 起，可在 LuCI「动态域名」选择下列来源。先选服务商、填入域名和凭据，再按来源填表。Cloudflare 的 Zone ID 可以留空，轻渡会按完整域名自动查找区域，API Token 需要 Zone Read 和 DNS Edit 权限。DynDNS2 仍需填写 HTTPS 更新地址和用户名。

| 地址来源 | UCI 选项 | 取址条件 |
| --- | --- | --- |
| 内网设备 IPv6（按 MAC） | `source 'mac6'`、`lookup 'lan'`、`target '02:11:22:33:44:55'` | 按设备 MAC 查指定内网接口的 IPv6 邻居表，只接受当前有效 /64 下的唯一公网地址。找不到或有多个候选时保留原记录。 |
| 内网主机 IPv6（固定后缀） | `source 'host6'`、`lookup 'lan'`、`target '::42'` 或 `target 'fe80::42'` | 主机公网地址与所填地址后 64 位相同。按上节的 /64 合成规则选择地址。此方式无需租约，主机离线仍可合成地址。 |
| 内网主机 IPv6（DHCPv6 租约） | `source 'odhcpd6'`、`lookup 'lan'`、`target` 填客户端 DUID | r7 可从 LuCI 选择租约，或按 `ubus call dhcp ipv6leases` 填连续或冒号分隔的十六进制。按设备和 DUID 查找已绑定、首选和有效寿命均有剩余的全球 IPv6。多个不同候选时暂停更新。纯 SLAAC 设备可用固定后缀或脚本。 |
| 脚本获取 IPv4 或 IPv6 | `source 'script4'` 或 `source 'script6'`、`script 'get_ip'` | 使用 `/etc/qingdu/lookup/get_ip`。文件名仅用字母、数字、下划线，最长 48 字符。使用 root 持有的普通可执行文件，建议权限 `700`。5 秒内向标准输出写一个对应地址族的公网 IP，最多 256 字节，成功退出。 |

`lookup` 填逻辑接口名，例如 `lan`。后缀和租约方式检查间隔为 30～86400 秒，脚本方式为 60～86400 秒。取址失败时暂停写入并保留服务商已有记录。固定后缀主机若需从外网访问，另按上节配置同一接口和后缀的 IPv6 放行，并核对实际监听端口。

### 跟随放行和单条同步

从 `0.3.9-r7` 起，LuCI「动态域名」的「地址来源」提供以下选项。网卡和租约列表在打开页面时获取，候选变化后可刷新页面。

| 地址来源 | UCI 选项 | 取址行为 |
| --- | --- | --- |
| 跟随已生效的 IPv6 主机放行或 Web 转发 | `source 'forward6'`、`mapping 'home6'` | 选择已启用的 IPv6 后缀放行或 `target 'web'` 的 IPv6 普通转发。防火墙同步成功后取入口 IPv6 更新 AAAA。主机后缀规则指向主机，Web 转发指向路由器。 |
| 指定逻辑接口 | `source 'interface4'` 或 `source 'interface6'`、`lookup 'wan'` 或 `lookup 'lan'` | 在下拉列表核对设备和地址，保存逻辑接口名。IPv4 优先取第一个有效公网地址。接口类和 `forward6` 的间隔为 30～86400 秒。 |
| 多个 HTTPS 查询地址 | `source 'https4'` 或 `source 'https6'`、`lookup 'https://a.example/ip https://b.example/ip'` | 1～5 个 HTTPS 地址，以空白分隔，按顺序查询。每个响应只含一个对应地址族的公网 IP。失败后切换下一个，整组共用 15 秒预算。间隔为 60～86400 秒。 |

r8 的「指定逻辑接口 IPv4 / IPv6」下可单独填写「网卡地址筛选」。留空沿用原取址逻辑。填写时按接口返回顺序排除失效、非公网和重复地址，再匹配规范化的 IP 文本。多个候选命中时取第一个。未命中会提示候选数并暂停更新。有对应的 IPv6 Web 放行时，选中地址还须与已生效的放行地址相同。

| LuCI 筛选 | UCI 示例 | 含义 |
| --- | --- | --- |
| `2` | `option lookup 'wan2 | 2'` | 第 2 个公网地址，编号从 1 开始 |
| `^2408` | `option lookup 'lan | ^2408'` | 以 2408 开头 |
| `*24` | `option lookup 'lan | *24'` | 以 24 结尾 |
| `::[12]$` | `option lookup 'lan | ::[12]$'` | Go 正则，地址以 ::1 或 ::2 结尾 |

筛选最多 128 字节，不含空白，默认忽略大小写。直接编辑 UCI 时竖线两侧各留一个空格。筛选仅用于路由器接口自己的地址。要直接发布内网主机的 AAAA，可用下面的配置。将域名、MAC 和凭据文件名替换为实际值，`zone` 可省略。

```uci
config ddns 'home_aaaa'
	option enabled '1'
	option provider 'cloudflare'
	option host 'home.example.com'
	option zone '0123456789abcdef0123456789abcdef'
	option secret 'dns_token'
	option source 'mac6'
	option lookup 'lan'
	option target '02:11:22:33:44:55'
	option interval '60'
```

既有 `host6` 规则若同一接口和后缀已有放行，或 `interface6` 与 Web 转发共用同一 `lookup`，会等待相应规则完成防火墙同步。要精确跟随某一条放行，可直接指定 `forward6`。

保存并应用后，点「试跑取址」检查当前来源和地址。脚本来源会实际执行取址脚本。点「立即同步」会联系服务商，Cloudflare 已有相同记录时跳过写入。命令行可用 `qingdu dns preview home_aaaa` 和 `qingdu dns sync home_aaaa`。命令成功表示已提交，结果在行内或 `/tmp/run/qingdu/status.json` 的 `dns_actions` 查看。手动任务和定时任务串行执行，服务重启或重载后清空手动结果。同步失败后约一分钟重试。

r7 在发布前检查公网地址，私网、共享 IPv4、ULA 和保留地址会暂停更新并保留原记录。上游 NAT 后的 STUN 客户端需要完整映射端点。`source 'stun'` 的 A 或 AAAA 仅携带 IP，`stun_txt` 记录携带协议、IP 和端口，需客户端主动读取。

### Web 路径和上游

在「Web 服务」先建主站，再添加子规则并设置「所属站点」和「路径前缀」。子规则使用主站的监听、证书、WAF 和访问日志，支持反代、静态目录和 307 重定向。最长完整路径段优先，`/api/docs` 优先于 `/api`，`/apis` 仍由主站处理。前缀以 `/` 开头，省略末尾斜杠。静态目录去掉匹配前缀，反代默认保留原路径和查询串。

```uci
config site 'api'
	option enabled '1'
	option mapping 'primary'
	option path '/api'
	option action 'proxy'
	option upstream 'http://192.168.50.10:8080 | http://192.168.50.11:8080'
```

将 `primary` 替换为实际主站名。主站和子规则的反代均可填一个地址，或用两边带空格的 ` | ` 分隔多个地址。每个监听按请求轮询，选中的上游连接失败时返回 502。会话依赖单个后端的站点可填单个地址。

r9 可在反代规则中设置以下选项。

- 「上游请求头」对应 `headers`，每行一个，例如 `X-Site: home`。替换客户端的同名头，最多 8192 字节。Host、来源和传输控制头由网关维护。
- 「改写路径前缀」对应 `rewrite`。上例填 `/v2` 时，`/api/items?q=1` 会转为 `/v2/items?q=1`。子规则填 `/` 可去掉匹配前缀，主站填写新前缀则加在原路径前。
- 「健康检查路径」对应 `health_path`，留空关闭。填 `/ready` 后，网关立即检查并每 30 秒向各上游的 `/ready` 发送 GET，单台超时 3 秒，仅 2xx 视为可用。开启后最多 8 个上游，仅在可用上游中轮询。等待首轮结果或全部不可用时入口返回 503。探测使用配置的请求头与 Host 策略，直接访问检查路径。

### r10 站点认证、响应头和超时

主站 `basic_secret` 引用 `/etc/qingdu/secrets/` 下的凭据文件，权限 `600`，内容为单行 `用户名:密码`。主站及所有子路径共用认证，校验通过后移除入口的 Authorization 头。反代 `response_headers` 每行一个响应头，替换上游同名头。`header_timeout` 为等待上游响应头的时间，1～300 秒，默认 30 秒。WebSocket 升级成功后可继续收发消息。

### IPv6 Web 入口、AAAA 和证书

在 WAN 开放轻渡站点时，新建同族 TCP 规则，目标填 `web`，目标端口填站点监听端口。WAF 仅检查 Web 请求。若外部客户端使用路由器 LAN 侧的公网 IPv6，按下表配置。WAN6 仍负责接收外网流量。

| 位置 | UCI 设置 |
| --- | --- |
| 动态域名 | `source 'interface6'`、`lookup 'lan'`，检查间隔 `interval` 可设为 `36` 秒，范围 30～86400 秒 |
| 普通转发 | `family 'ipv6'`、`proto 'tcp'`、`target 'web'`、`lookup 'lan'`，填入入口和站点端口。省略 `lookup` 时匹配 WAN6 地址 |

`lookup` 使用 OpenWrt 逻辑接口名。轻渡从 `ipv6-address` 和 `ipv6-prefix-assignment[].local-address` 中依次选取有效的公网 IPv6，跳过已弃用地址和 ULA。前缀变化后可用 `ubus call network.interface.lan status` 和 `nft list set inet fw4 qd6_web` 核对地址。取址失败时轻渡暂停发布并撤下对应 Web 入口，DNS 服务商保留原记录。

检查间隔控制取址频率。地址变化时轻渡立即同步，地址相同时默认每 24 小时复核。需要每小时同步时，添加 `action 'ddns'`、`schedule '@every 1h'` 的计划任务，作用于全部已启用的动态域名。Cloudflare 记录内容相同时跳过写入。

ACME 证书的 `host` 填 `*.example.com` 时只覆盖一级子域。要同时覆盖根域，在同一个字段填 `example.com *.example.com`，用空格分隔。站点引用这张证书的规则名。扩展域名期间，已被缓存证书覆盖的站点可以继续访问，新域名在合签证书加载后生效。

### 单张证书操作和变更通知

r9 的 ACME 证书可设置「提前续期天数」`renew_days`，范围 1～60，默认 30。保存并应用后，证书行内的「立即续签」会请求确认，确认后跳过续期窗口提交该证书的订单，会使用签发额度。PEM 证书对应的「重新加载」从本机重读证书与私钥，校验失败时继续提供已加载的证书。

命令行可执行 `qingdu cert renew 证书名`。请求入队后，在该行或 `/tmp/run/qingdu/status.json` 的 `cert_actions` 查看结果。

在「计划任务」选择 Webhook，触发时间填 `@cert`，关联已启用的证书。当成功加载的证书链指纹变化时发送，支持 `{rule}`、`{fingerprint}` 和 `{expires}`，分别为证书规则名、证书链的 SHA-256 和叶证书的 UTC 到期时间。失败 10 秒后重试，保留最新待发事件。

## Web 访问日志

在「Web 服务」编辑站点时打开「记录访问日志」，或设置 `option access_log '1'`。日志默认关闭。开启后每个请求写一行 JSON，字段包括 UTC 时间、连接来源 IP、站点规则名、主机名、请求方法、路径、HTTP 状态、响应正文字节数及耗时（毫秒）。记录的 IP 来自当前连接。路径最多保留 2048 字节，查询参数、请求头和请求正文均省略。已匹配站点的 WAF 拒绝和上游错误也会记录。

在路由器上以 root 执行 `tail -f /tmp/run/qingdu/access.log` 查看。当前文件达到 1 MiB 时轮转到 `access.log.1`，保留一份旧日志。两份文件权限均为 `600`，所有已开启的站点共用这两份文件。日志位于临时文件系统，重启路由器或卸载轻渡会清理。

## r11 动态域名服务商

r12 保存和检查配置时会核对同一服务商、区域、凭据文件、完整名称、类型和有效线路上的重复写入。旧配置命中新检查时暂停冲突项，停用重复项或调整线路后重新应用。Cloudflare 同名同类型的多条规则须分别绑定不同记录 ID。任意脚本和 HTTP 回调由使用者核对目标。预装脚本可选填主域名、TTL、线路和凭据文件名。

LuCI → 轻渡 → 动态域名。`host` 填完整记录名，`domain` 填服务商实际托管的区域名。根记录两者相同。LuCI 直接在凭据输入框粘贴单行凭据，轻渡会负责安全保存。直接编辑 UCI 时，再将凭据文件放到 `/etc/qingdu/secrets/`，属主 root、权限 `600`，在 `secret` 里填写文件名。先「试跑取址」，再用「立即同步」提交。常规 DDNS 失败后约一分钟重试，查询和写入均使用配置的出站网络和代理。

下表接口支持单条 A、AAAA 和 `stun_txt`。新接入的管理 API 也支持 `source=static`、`record_type=TXT`。`ttl` 默认 600 秒，可设 1～86400 秒，服务商套餐和 API 限制优先。`line` 留空走默认线路。

| 服务商与 UCI `provider` | LuCI 凭据输入框或 UCI 凭据文件内容 | 线路和记录行为 |
| --- | --- | --- |
| Cloudflare `cloudflare` | API Token，或 `账号邮箱:Global API Key` | `zone` 可留空自动查找，完整 `host` 必填。可指定记录 ID，网卡多值同步仅清理本规则标记的地址。TTL 规则见下节。 |
| 阿里云 DNS `alidns`、ESA `aliesa` | `AccessKeyId:AccessKeySecret` | AliDNS 用线路标识。ESA 杭州接口自动匹配站点，同一条 A/AAAA 更新时保留另一地址族。CNAME 接入的站点新建地址记录按 Web 代理处理。 |
| 腾讯云 DNSPod V3 `dnspod`、EdgeOne `edgeone` | `SecretId:SecretKey` | V3 沿用 `dnspod` 并接受 `tencentcloudV3` 别名。DNSPod 填线路名称，EdgeOne 填 Location。 |
| DNSPod 国内传统接口 `dnspodcn`、国际接口 `dnspodcom` | `令牌ID:令牌` | 分别使用 `dnsapi.cn` 和 `api.dnspod.com`。默认线路分别为 `默认` 和 `default`。 |
| 百度智能云 `baiducloud`、华为云 `huaweicloud` | `AK:SK` | 使用公网 DNS API，线路默认 `default`、`default_view`。华为云多值记录集暂停更新。 |
| 京东云 `jdcloud`、火山引擎 `volcengine` | `AccessKey:SecretKey` | 使用 `cn-north-1`，京东云填数字线路 ID，默认 `-1`。火山引擎填 Line，默认 `default`。 |
| DNS.LA `dnsla`、西部数码 `west` | `API ID:密钥`、`用户名:API 密码` | DNS.LA 填 lineId，西部数码填线路代码，西部数码的线路和 TXT 使用 ASCII。 |
| Name.com `namecom`、NameSilo `namesilo` | `用户名:API Token`、单行 API Key | 同名同类型单值同步。 |
| Porkbun `porkbun`、Spaceship `spaceship` | `API Key:API Secret` | Spaceship 只处理自定义记录，先增加新值，再按旧值精确清理。若清理失败，当前进程记住本次替换，重试时校验两值。重启后遇多值需人工核对。 |
| Vercel `vercel` | 单行 Bearer Token | 使用令牌默认账户的 DNS 区域。 |
| DNSHE 管理 API `dnshe` | `API Key:API Secret` | `domain` 填已注册子域。仅 AliDNS 托管可指定线路。支持创建和修改。 |

其他地址更新接口如下。

| 服务商与 UCI `provider` | 凭据与配置 |
| --- | --- |
| DNSHE 单记录 `dnshe_token`、DuckDNS `duckdns`、dynv6 `dynv6`、FreeMyIP `freemyip` | 单行令牌。DNSHE 令牌需事先绑定正确的主机和地址族，由服务商管理 TTL。DuckDNS 填完整的 `.duckdns.org` 子域。 |
| Dynadot `dynadot` | 单行 DDNS 密码。填写 `domain` 和 `host`，根记录仅在两者相同时更新。 |
| deSEC `desec`、GoDaddy `godaddy` | 单行 Token、`API Key:Secret`。填写 `domain`，须已有单值记录集。deSEC 默认 TTL 3600 秒。 |
| No-IP `noip`、Dynu `dynu`、PubYun `pubyun`、DynDNS2 `dyndns` | 填 `user`，凭据文件存密码。自定义 DynDNS2 另填 HTTPS `endpoint`。 |

新管理 API 在查询失败、列表分页不完整或同名同类型同线路匹配多条时暂停同步。TXT 请选择独立记录名，已有相同内容或相同协议的有效 STUN 端点才允许更新。Cloudflare 固定记录使用指定记录 ID。`provider=script` 可调用 `/etc/qingdu/providers/` 下预装的脚本，标准输入为含 `host`、`type`、`value`、`domain`、`line`、`ttl`、`secret_file` 的 JSON。脚本接口收到的是凭据文件名，退出码非零或超过 15 秒判失败。证书 DNS-01 在证书页单独选择 Cloudflare、阿里云 DNS 或腾讯云 DNSPod。

## r10 动态域名和请求选项

- 网卡筛选可填 `@unique` 要求唯一，或用 `@min`、`@max` 从合格地址中按数值选一个。`force_interval` 指定强制复核间隔 60～2592000 秒，默认 86400 秒。
- Cloudflare 的 `ttl` 留空保留现值，`1` 自动或 `60`～`86400` 秒。A/AAAA 可用 `proxied` 选择 `0` 仅 DNS 或 `1` 代理。留空时新建为仅 DNS，更新沿用原值。开启代理需要自动 TTL。
- `provider=callback` 使用自定义 HTTP API。`endpoint`、`headers`、`payload` 可用 `{host}`、`{rule}`、`{type}`、`{value}` 和 `{secret}`。自定义 API 的凭据文件名填 `api_secret`，任务 Webhook 填 `secret`。服务商请求与 `@ddns` 结果通知各自配置。
- 两种请求均可指定 `proxy`（HTTP、HTTPS 或 SOCKS5 地址及端口）、`timeout`（1～15 秒）、`success`（2xx 响应正文前 16 KiB 中区分大小写的子串）、`retries`（0～20 次）、`retry_interval`（1～3600 秒）。留空采用默认值。自定义 DNS API 默认 60 秒后重试，达到上限后等下次检查。Webhook 事件默认 10 秒后重试，定时任务默认等下次调度。手动「发送测试」只发一次真实请求，单独显示结果。

## 通用 Webhook

「什么时候执行」可选预设触发方式或「自定义时间或间隔」。自定义支持五段 Cron、`@every` 和带时区的 `@once`。计划任务里的「执行前延时」按秒设置。等待期间重载相同的启动或单次任务，会沿用原触发时刻。自动通知在等待期间收到新的映射、DDNS 结果或证书变化时，按最新变化重新计时。手动「发送测试」立即发出。

在「计划任务」中选 Webhook，可填写五段 Cron、`@every 1h`，也可使用 `@stun`、[`@ddns`](#ddns-同步结果通知) 或 [`@cert`](#单张证书操作和变更通知)。`@stun` 绑定已启用的 STUN 规则，在首次建立、地址或端口改变、映射失效后重新建立时发送。默认请求超时 5 秒，HTTP 2xx 表示送达。映射触发的 Webhook 与 qBittorrent 联动默认在失败后间隔 10 秒重试，DDNS 默认间隔 1 分钟重试。定时任务默认按下次调度执行。

```uci
config job 'notify_udp'
	option enabled '1'
	option action 'webhook'
	option schedule '@stun'
	option mapping 'game_udp'
	option method 'POST'
	option endpoint 'https://example.com/hooks/{rule}'
	option headers 'Content-Type: application/json'
	option payload '{"proto":"{proto}","ip":"{ip}","port":{port}}'
```

- `method` 可选 POST、GET、PUT、PATCH、DELETE、HEAD。公网地址使用 HTTPS，HTTP 仅限私有或回环 IP。
- 路径、查询参数、请求头和请求体支持 `{rule}`、`{proto}`、`{ip}`、`{port}`、`{addr}`。带端口的 IPv6 地址采用 `[地址]:端口` 格式。请求头每行一个，按 Content-Type 处理 JSON 或表单转义。
- `{secret}` 从 `/etc/qingdu/secrets/` 读取。选项 `secret` 只填文件名，凭据用单行文本，权限设为 `600`。定时发送固定内容时可省略 `mapping`。

### DDNS 同步结果通知

r8 在「计划任务」选择 Webhook、触发时间填 `@ddns`、关联已启用的动态域名规则。首次同步、内容变化、失败原因变化及恢复会发送通知。同一结果去重，试跑取址不触发。收到 HTTP 2xx 视为送达，失败 10 秒后重试，待发结果以最新状态为准。重启后重新报告首次结果。

```uci
config job 'notify_home'
	option enabled '1'
	option action 'webhook'
	option schedule '@ddns'
	option mapping 'home_aaaa'
	option endpoint 'https://example.com/hooks/{rule}'
	option headers 'Content-Type: application/json'
	option payload '{"host":"{host}","type":"{type}","value":"{value}","status":"{status}","error":"{error}"}'
```

`{rule}` 为 DDNS 规则名，`{host}` 为域名，`{type}` 为 A、AAAA 或 TXT。成功时 `{status}` 为 `success`，`{value}` 为地址或完整的 STUN TXT 端点。失败时状态为 `error`，记录值留空，`{error}` 提供原因。可用 `{secret}` 引用回调自己的凭据文件。

## STUN 映射邮件

在「计划任务」选择「STUN 映射邮件」，再选要跟踪的已启用 STUN 规则。页面会自动设置 `@stun`。首次获得映射、地址或端口发生变化、已失效的映射重新建立时发送。邮件正文为 `协议://IP:端口`。服务器接受正文后记录送达状态，同一有效映射去重。失败后约 1 分钟重试，若期间映射更新则改为按配置的延时通知新地址。

SMTPS 使用隐式 TLS 1.2 或以上和 SMTP AUTH PLAIN，发件邮箱同时作为登录账号。服务器证书须受路由器信任。将 SMTP 授权码写入 `/etc/qingdu/secrets/smtp_password`，权限设为 `600`，LuCI 仅填写文件名。下例使用前面配置的 `game_udp`。

```uci
config job 'mail_udp'
	option enabled '1'
	option action 'mail'
	option schedule '@stun'
	option mapping 'game_udp'
	option server 'smtp.example.com:465'
	option email 'sender@example.com'
	option recipient 'recipient@example.com'
	option secret 'smtp_password'
```

## 公网主动可达性检测

在「计划任务」中选「公网可达性检测」，关联已启用的普通端口转发或 STUN 规则。保存并应用后，点击「检测已启用的公网任务」，结果会更新在任务的「运行状态」中。触发时间填 `@manual` 时仅手动检测，填 `@every 5m` 或五段 Cron 时也按时检测。

```uci
config job 'check_game_udp'
	option enabled '1'
	option action 'check'
	option schedule '@manual'
	option mapping 'game_udp'
	option endpoint 'https://probe.example.com:8443/probe'
	option secret 'probe_token'
```

- STUN 检测使用当前映射的公网 IP 和映射端口。普通转发检测使用当前公网 WAN IP 和规则的入口端口，指定 `lookup` 的 IPv6 Web 规则使用所选接口的公网 IPv6。跟随映射的普通转发在内网目标端口变化后清空旧检测结果。WAN IPv4 为共享或私有地址时，普通规则会提示需要上游映射。
- IPv6 后缀放行的检测目标是合成后的主机 IPv6 地址与当前放行端口。前缀或端口变化后，探测机的 `-allow` 也要包含新端点。
- TCP 检测以外部节点完成握手为准。UDP 向实际后端发送随机载荷，收到原样回显才确认可达。UDP 业务通常有自己的请求格式，未收到匹配回显时显示「未确认可达」。
- 运行状态显示检测时间和端点。WAN、STUN 映射、规则就绪状态变化或重新应用配置后，需要对当前端点重新检测。

在和路由器网络独立的公网主机上运行探测端。IPv4 和 IPv6 检测分别要求探测主机有对应地址族的出站连接。以下命令使用项目的 Go 工具链构建探测端，在公网主机上运行生成的程序。

```sh
go build -trimpath -o qingdu-probe ./cmd/qingdu-probe
./qingdu-probe -listen :8443 -cert /path/to/fullchain.pem -key /path/to/privkey.pem \
  -token-file /path/to/probe_token -allow 'tcp/<公网IPv4>:<端口>,udp/[<公网IPv6>]:<端口>'
```

TLS 证书须受 OpenWrt 信任并匹配检测地址。生成独立随机令牌，使用 32 到 128 个 URL 安全字符，将相同令牌写到探测端的 `-token-file` 和路由器的 `/etc/qingdu/secrets/probe_token`，文件权限均为 `600`。探测端只连接 `-allow` 中明确授权的协议、地址和端口。可从任务当前状态读取待检测端点。公网地址或 STUN 映射端口变化后，更新探测节点的允许列表并重启探测端。

## 运行验证

服务状态保存于 `/tmp/run/qingdu/status.json`。以下命令可以检查配置、服务和 nft 规则。

```sh
/usr/sbin/qingdu check
/etc/init.d/qingdu status
cat /tmp/run/qingdu/status.json
nft list map inet fw4 qd_tcp
nft list map inet fw4 qd_udp
nft list set inet fw4 qd_pass_tcp
nft list set inet fw4 qd_pass_udp
nft list map inet fw4 qd6_tcp
nft list map inet fw4 qd6_udp
```

跨族规则还可检查 `qd_x_tcp`、`qd_x_udp`、`qd6_x_tcp` 和 `qd6_x_udp`。正常每 30 秒续期，nft 元素超时为 45 秒。STUN 连续 40 秒没有有效响应时撤回映射。

### 防火墙重载

APK 通过 fw4 的 `table-pre` 声明集合和映射。0.3.4 起，DNAT 用 `chain-pre/dstnat` 加入，先于 `jump dstnat_wan` 匹配，避免 WAN 区域的 Full Cone 提前处理轻渡入口。IPv6 回包规则位于 `chain-post/mangle_prerouting`，其余引用通过对应链的 `chain-post` 加入。服务在 `/tmp/run/qingdu/fw4-ipv4/` 和 `/tmp/run/qingdu/fw4-ipv6/` 写入集合声明和引用规则。转发地址、端口和 STUN 映射由内核中的限时元素维护。`fw4 reload` 保留这些元素时，引用规则随防火墙一起生效，元素的剩余有效期继续倒计时。

`fw4 restart` 会删除整张表。完整重启、固件关闭 `auto_includes` 或只手动复制主程序时，轻渡依靠每 3 秒一次的状态检查重新同步规则，新连接可能短暂中断。可用 `fw4 print | grep 90-qingdu` 检查包含位置，再核对 `nft list chain inet fw4 dstnat` 和外部新连接。

### 停服与卸载

从 0.3.5 起，`apk del luci-app-qingdu` 在停止服务后再次执行 `/usr/sbin/qingdu cleanup`，即使进程被 `SIGKILL` 或 UCI 已修改，也会按两种地址族的规则定义清理。清理会核对 nft 对象名称和类型，用 ifindex 标记确认 `qd46` 和 `qd64` 的归属。接口释放时内核一并撤销中转路由。卸载钩子还会删除 procd 残留的 PID 文件。

服务停止后可重复运行 `/usr/sbin/qingdu cleanup`。正在运行的实例持有排他锁时，清理命令会拒绝执行。`/tmp/run/qingdu/instance.lock` 保留原文件，以便并发启动和清理始终使用同一把锁。

## 参考项目

功能设计参考了 Lucky/XiaoJV WAF 的 Web、证书、STUN、计划任务和入口防护模块，也对比了 Gately、Natter、`ngx_waf`、`luci-app-natter` 和 `openwrt-ngwaf` 的公开实现。轻渡的内核转发和用户态 Web/WAF 分层针对 OpenWrt 小闪存和有限内存做了收缩。
