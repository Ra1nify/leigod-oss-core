# leigod-oss-core

Lightweight, zero-dependency open-source core for Leigod Accelerator (`5438` protocol) on OpenWrt / Linux.

## Modes

- **TPROXY Core (`-mode tproxy`, default)**: Standalone Linux `IP_TRANSPARENT` TCP + UDP transparent proxy directly speaking Leigod's `5438` protocol with singleton shared `UDP_ASSOCIATE`, 4 MB UDP socket buffers, and automatic spare-node failover. Zero external proxy dependencies.
- **Bridge Mode (`-mode bridge`)**: Exposes a standard RFC-1928 SOCKS5 (TCP + UDP Associate) listener on `127.0.0.1:17894` for external TUN frontends (`mihomo`, `sing-box`, `clash-rs`).

Both modes also expose a lightweight local HTTP status API (`-api 127.0.0.1:19093`) with `/version`, `/status`, and `/connections` endpoints, plus a built-in `-selftest` probe.

## Build

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o leigod-oss-core .
```
