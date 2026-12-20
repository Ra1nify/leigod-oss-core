# leigod-oss-core

Lightweight, zero-dependency open-source core for Leigod Accelerator (`5438` protocol) on OpenWrt / Linux.

Written in Go, it speaks Leigod's `5438` proxy protocol directly, so no external proxy
core is required.

## Modes

- **TPROXY Core (`-mode tproxy`, default)**: standalone Linux `IP_TRANSPARENT` TCP + UDP
  transparent proxy with a singleton shared `UDP_ASSOCIATE` session, 4 MB UDP socket
  buffers and automatic spare-node failover.
- **Bridge Mode (`-mode bridge`)**: exposes a standard RFC-1928 SOCKS5 (TCP + UDP
  Associate) listener on `127.0.0.1:17894` for external TUN frontends (`mihomo`,
  `sing-box`, `clash-rs`).

Both modes also expose a local HTTP status API (`-api 127.0.0.1:19093`) with
`/version`, `/status` and `/connections` endpoints, plus a built-in `-selftest` probe.

## Routing modes (`-routing`)

| Mode | Behavior |
| :--- | :--- |
| `smart` (default) | SNI / HTTP Host sniffing on 80/443, LRS1 allow/deny rules from `/client/startacc`, raw game UDP/TCP accelerated |
| `geoip` | Bypass China IP and Fake-IP ranges, accelerate all other overseas traffic |
| `global` | Force all non-LAN traffic through Leigod |

`-rules /path/rules.json` loads extra per-game rules (`lrs1_blobs`, `custom_allow`,
`custom_deny`). Custom allow/deny always take precedence over cached bypass decisions.

LRS1 directives understood by the core: `w=` and `sublinedomain=` (auxiliary
platform acceleration) are allow rules, `b=` is deny, `cdnredirectdomains=` is
treated as deny/bypass (CDN-static domains such as
`community.akamai.steamstatic.com`), `hosts=` is handled per `-hosts-mode`, and
`direct=` / `fakepingport=` are parsed and reported via `/status` (direct-CN is
additionally enforced by the host nftables China-IP bypass; fake-ping is
passively recorded, not spoofed).

## Usage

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

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-mode` | `tproxy` | `tproxy` or `bridge` |
| `-routing` | `smart` | `smart`, `geoip` or `global` |
| `-rules` | | Optional JSON rules file |
| `-tcp-fallback` | `true` | Replay 0-byte dropped TCP connections via mark=0 direct/proxy |
| `-base-allow` | `off` | Built-in allow list: `off` (server LRS1 only), `fallback` (only when LRS1 is empty), `always` |
| `-hosts-mode` | `ignore` | LRS1 `hosts=` handling: `ignore`, `bypass` (direct/deny), `block` (reject locally) |
| `-tproxy` | `0.0.0.0:17893` | TPROXY TCP+UDP listen address |
| `-socks5` | `127.0.0.1:17894` | SOCKS5 listen address (bridge mode / exit-IP probe) |
| `-api` | `127.0.0.1:19093` | Status API address (empty disables) |
| `-upstream` | | Primary Leigod node `ip:port` |
| `-spare` | | Comma-separated spare nodes |
| `-user` / `-pass` | | Leigod 5438 credentials |
| `-mark` | `0x99` | SO_MARK for upstream sockets (`0` disables) |
| `-timeout` | `10s` | Upstream dial/handshake timeout |
| `-verbose` | `false` | Verbose logging |
| `-selftest` | `false` | Run isolated TCP+UDP self-test and exit |
| `-version` | `false` | Print version and exit |

Credentials can also be supplied through the environment to keep them out of
`ps` output: `LEIGOD_UPSTREAM`, `LEIGOD_USER`, `LEIGOD_PASS`.

## Build

Go 1.21+ is required.

```sh
# Native build
go build -trimpath -ldflags="-s -w" -o leigod-oss-core .

# Cross-compile for an OpenWrt router
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags="-s -w -X main.version=v1.2.4" -o leigod-oss-core .
```

## Packaging

- **OpenWrt Buildroot**: the `Makefile` integrates with `golang-package.mk`.
- **Zero-SDK APK/IPK**: `build_pkg.py` produces OpenWrt 25.12 `apk` and
  22.03-24.10 `opkg` packages:

```sh
python3 build_pkg.py --binary leigod-oss-core --version 1.2.4 \
  --arch aarch64_cortex-a53 --format both --out dist
```

## OpenWrt integration

In TPROXY mode the host must provide the nftables/TPROXY rules that redirect the
selected LAN devices to `:17893`, for example:

```nft
table inet leigod_oss {
  chain prerouting {
    type filter hook prerouting priority mangle - 5; policy accept;
    iifname "br-lan" ether saddr { aa:bb:cc:dd:ee:ff } \
      meta l4proto { tcp, udp } tproxy ip to :17893 accept
  }
}
```

plus the policy route required by TPROXY:

```sh
ip rule add pref 50 iif br-lan fwmark 0x99 lookup 199
ip route add local 0.0.0.0/0 dev lo table 199
```

The `luci-app-leigod` package automates this setup.

## Testing

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
