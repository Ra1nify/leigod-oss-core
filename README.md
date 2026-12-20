# leigod-oss-core

OpenWrt / Linux 上雷神加速器（`5438` 协议）轻量零依赖开源核心。Go 编写，直接实现 `5438` 协议。

## 核心功能

| 功能 | 说明 |
| :--- | :--- |
| `5438` 协议 | 雷神 0x83 握手 + XOR 传输 |
| TPROXY 数据面 | Linux `IP_TRANSPARENT` TCP + UDP 透明代理，单个共享 `UDP_ASSOCIATE` 会话 |
| SOCKS5 桥接 | 标准 SOCKS5（TCP + UDP Associate），供 mihomo / sing-box 等 TUN 前端接入 |
| 智能分流 | `/client/startacc` 的 LRS1 允许/拒绝规则 + SNI / HTTP Host 嗅探；`smart`、`geoip`、`global` |
| 节点故障转移 | 备用节点自动切换；UDP 会话跨切换保持，持续写失败后重拨 |
| 状态与自检 | 本地 HTTP API（`/version`、`/status`、`/connections`）、`-selftest` |

附带：环境变量凭据（`LEIGOD_USER` / `LEIGOD_PASS`）、可选 JSON 规则文件、TCP 0 字节回退重放。

## 结构体

```text
leigod-oss-core/
├── main.go          标志位、启动、模式分发
├── protocol.go      5438 握手、节点故障转移、共享 UDP 会话
├── routing.go       LRS1 解析、SNI/Host 嗅探、smart/geoip/global 决策
├── tproxy_linux.go  TPROXY TCP/UDP 监听（Linux）
├── socks5.go        SOCKS5 TCP + UDP Associate（桥接模式）
├── status.go        HTTP API：/version、/status、/connections
├── build_pkg.py     无需 SDK 的 APK/IPK 打包
└── *_test.go        routing、protocol、wrapper 测试
```

## 运行日志（脱敏）

```text
2026/12/20 01:52:43 [FAILOVER] switched active node -> <node-ip>:5438
2026/12/20 01:52:44 [FAILOVER] switched active node -> <node-ip>:5438
2026/12/20 19:28:15 [ROUTING] mode=smart base_allow=always hosts=ignore lrs1_allow=58 lrs1_deny=18 cdn_redirect=1 hosts_seen=2 blocked=0 direct_cn=true fake_ping_port=5335
2026/12/20 19:28:15 leigod-oss-core v1.2.4 ready (mode=tproxy, routing=smart, tcp_fallback=true, base_allow=always, hosts=ignore, lrs1_allow=58, lrs1_deny=18, upstream=<node-ip>:5438, spares=3, fake_ping_port=5335)
2026/12/20 19:28:16 [UDP] shared session ready: relay=<node-ip>:<port> token=<redacted>
```

## 模式

- **TPROXY 核心（`-mode tproxy`，默认）**：Linux `IP_TRANSPARENT` TCP + UDP 透明代理，单个共享 `UDP_ASSOCIATE` 会话，UDP 缓冲 4 MB，备用节点自动故障转移。
- **桥接模式（`-mode bridge`）**：在 `127.0.0.1:17894` 提供 RFC 1928 SOCKS5（TCP + UDP Associate），供 mihomo、sing-box、clash-rs 等 TUN 前端接入。

两种模式均提供本地 HTTP 状态 API（`-api 127.0.0.1:19093`）：`/version`、`/status`、`/connections`，内置 `-selftest`。

## 路由模式（`-routing`）

| 模式 | 行为 |
| :--- | :--- |
| `smart`（默认） | 80/443 的 SNI / HTTP Host 嗅探、`/client/startacc` 的 LRS1 规则、游戏原始 UDP/TCP 加速 |
| `geoip` | 绕行中国 IP 与 Fake-IP 段，其余海外流量加速 |
| `global` | 全部非局域网流量走雷神 |

`-rules /path/rules.json` 加载额外按游戏规则（`lrs1_blobs`、`custom_allow`、`custom_deny`）。自定义允许/拒绝优先于缓存绕行结论。

LRS1 指令：`w=`、`sublinedomain=`（附属平台加速）为允许规则；`b=` 为拒绝；`cdnredirectdomains=` 按拒绝/绕行处理（如 `community.akamai.steamstatic.com`）；`hosts=` 按 `-hosts-mode` 处理；`direct=`、`fakepingport=` 解析后经 `/status` 上报（direct-CN 由宿主机 nftables 中国 IP 绕行执行；fake-ping 仅记录，不伪造回复）。

## 用法

```sh
leigod-oss-core \
  -mode tproxy \
  -tproxy 0.0.0.0:17893 \
  -socks5 127.0.0.1:17894 \
  -api 127.0.0.1:19093 \
  -upstream 58.215.110.187:5438 \
  -spare 58.215.110.176:5438,58.215.110.190:5438 \
  -user USER123456 -pass PASS123456789012 \
  -routing smart -tcp-fallback=true -mark 0x99
```

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-mode` | `tproxy` | `tproxy` 或 `bridge` |
| `-routing` | `smart` | `smart`、`geoip` 或 `global` |
| `-rules` | | 可选 JSON 规则文件 |
| `-tcp-fallback` | `true` | 经 mark=0 直连/代理重放 0 字节被丢弃的 TCP 连接 |
| `-base-allow` | `off` | 内置白名单：`off`（仅服务器 LRS1）、`fallback`（LRS1 为空时）、`always` |
| `-hosts-mode` | `ignore` | LRS1 `hosts=` 处理：`ignore`、`bypass`（直连/拒绝）、`block`（本地阻断） |
| `-tproxy` | `0.0.0.0:17893` | TPROXY TCP+UDP 监听地址 |
| `-socks5` | `127.0.0.1:17894` | SOCKS5 监听地址（桥接模式/出口 IP 探测） |
| `-api` | `127.0.0.1:19093` | 状态 API 地址（空 = 禁用） |
| `-upstream` | | 主雷神节点 `ip:port` |
| `-spare` | | 逗号分隔备用节点 |
| `-user` / `-pass` | | 雷神 5438 凭据 |
| `-mark` | `0x99` | 上游 socket 的 SO_MARK（`0` = 禁用） |
| `-timeout` | `10s` | 上游拨号/握手超时 |
| `-verbose` | `false` | 详细日志 |
| `-selftest` | `false` | 运行独立 TCP+UDP 自检后退出 |
| `-version` | `false` | 打印版本后退出 |

凭据也可经环境变量传入（避开 `ps` 输出）：`LEIGOD_UPSTREAM`、`LEIGOD_USER`、`LEIGOD_PASS`。

## 构建

要求 Go 1.21+。

```sh
# 本地构建
go build -trimpath -ldflags="-s -w" -o leigod-oss-core .

# 交叉编译到 OpenWrt 路由器
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags="-s -w -X main.version=v1.2.4" -o leigod-oss-core .
```

## 打包

- **OpenWrt Buildroot**：`Makefile` 对接 `golang-package.mk`。
- **无需 SDK 的 APK/IPK**：`build_pkg.py` 生成 OpenWrt 25.12 `apk` 与 22.03-24.10 `opkg` 包：

```sh
python3 build_pkg.py --binary leigod-oss-core --version 1.2.4 \
  --arch aarch64_cortex-a53 --format both --out dist
```

## OpenWrt 集成

TPROXY 模式下，宿主机提供 nftables/TPROXY 规则，将所选局域网设备重定向到 `:17893`，示例：

```nft
table inet leigod_oss {
  chain prerouting {
    type filter hook prerouting priority mangle - 5; policy accept;
    iifname "br-lan" ether saddr { aa:bb:cc:dd:ee:ff } \
      meta l4proto { tcp, udp } tproxy ip to :17893 accept
  }
}
```

另需 TPROXY 策略路由：

```sh
ip rule add pref 50 iif br-lan fwmark 0x99 lookup 199
ip route add local 0.0.0.0/0 dev lo table 199
```

`luci-app-leigod` 包自动完成上述配置。

## 测试

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

## 许可证

Apache License 2.0。见 [LICENSE](LICENSE)。
