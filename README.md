# snakey-protocol

UDP-based fast and secured connection protocol.

snakey is a generic tunnel: it carries whole IP packets between a device and a
server, like a VPN. It has two transports and you choose per situation.

| | Fast path | WebSocket path |
|---|---|---|
| Runs over | HTTP/3 on QUIC, UDP | WebSocket on TLS, TCP |
| Standard | MASQUE CONNECT-IP ([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html)) | [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) with a second TLS 1.3 session inside |
| Good for | speed, low delay | passing through an HTTP CDN (for example Cloudflare) so the server's address stays hidden; networks that block UDP |
| Server's address | visible to whoever watches the device | hidden behind the CDN |
| To strangers | silent: no reply without the knock | looks like an empty web server |

On both, each device has its own key pair, the server lists the keys it
accepts, the device accepts exactly one server key, and everything is TLS 1.3
from the Go standard library.

- [SPEC.md](SPEC.md): the design, the wire formats, what is verified, and what is not. Start with §14 for what is built.
- [docs/USAGE.md](docs/USAGE.md): set up a server and a device.

## Status

Experimental. A first implementation of both transports exists and passes its
tests, including a run over real network interfaces on Linux. It has not been
run on a router, on a Mac, through Cloudflare, or against WireGuard for speed,
and it has had no security review. See SPEC.md §13 and §14.

## Layout

```
snakey/auth        device keys, pins, mutual TLS, the knock
snakey/transport   fast path (HTTP/3, CONNECT-IP) and fallback between transports
snakey/cdn         WebSocket path with inner TLS
snakey/shape       padding at the start of a connection
snakey/tunnel      what both transports share: session, device, router
snakey/tun         the operating system's TUN interface (Linux, macOS)
cmd/snakey         the program: setup wizards, device management, server, client
scripts/e2e.sh     end-to-end test over real interfaces (Linux, root)
```

## Quick start

```
snakey setup server      # on the server: asks a few questions, prints an invite
snakey setup client      # on each device: paste the invite, get a pin
snakey device add -name phone    # on the server: paste the pin
```

Details in [docs/USAGE.md](docs/USAGE.md).

## Build and test

Needs Go 1.26 or newer.

```
go build ./cmd/snakey
go test ./...
sudo sh scripts/e2e.sh        # Linux; needs iproute2 and ping, iperf3 optional
```

The library is importable on its own. An application with its own packet
source implements `tunnel.Device` and calls `transport.Dial` and `tunnel.Pump`.
snakey uses a patched copy of quic-go (in `third_party/quic-go`, see
`SNAKEY-PATCH.md` there) that turns off congestion control on the fast path, or picks BBR
(`transport.CongestionBBR`).
Go applies `replace` lines only in the main module, so a program that imports
snakey must add the same line to its own `go.mod`:

```
replace github.com/quic-go/quic-go => <path to a copy of snakey>/third_party/quic-go
```

Speed against WireGuard and OpenVPN on emulated links: [docs/BENCHMARK.md](docs/BENCHMARK.md).
