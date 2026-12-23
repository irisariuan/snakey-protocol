# snakey-protocol

UDP-based fast and secured connection protocol.

snakey is a generic tunnel: it carries whole IP packets between a device and a
server, like a VPN. It is a family of five protocols, each named after a
snake, and you choose per situation (a client can try them in order).

| | Mamba | Cobra | Viper | Boa |
|---|---|---|---|---|
| Config name | `mamba` | `cobra` | `quic` | `ws` |
| Runs over | plain UDP | plain TCP, several connections | HTTP/3 on QUIC, UDP | WebSocket on TLS, TCP |
| Built on | Noise IK ([noise spec](https://noiseprotocol.org/noise.html)), like WireGuard | Noise IK, like Mamba | MASQUE CONNECT-IP ([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html)) | [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) with a second TLS 1.3 session inside |
| Bytes added per packet (inside UDP/TCP) | 20 | 18 | 26 up, 42 down | about 51 to 55, plus TCP |
| First data | in the very first packet | in the first message after TCP connects | after 2 round trips | after TCP + TLS + WebSocket + inner TLS |
| Good for | the least overhead, quick reconnects | speed on networks that block UDP | looking like ordinary HTTP/3 | passing through an HTTP CDN (for example Cloudflare) so the server's address stays hidden |
| Server's address | visible | visible | visible | hidden behind the CDN |
| To strangers | silent | silent | silent: no reply without the knock | looks like an empty web server |
| Keys | its own X25519 key pair per device and server | the Mamba keys | the device's TLS key | the device's TLS key |

**Krait** (`krait`) is the fifth: Mamba for a server that nothing can connect
to. Neither a port nor the router has to be opened. Both sides swap their
addresses, sealed, at a small meeting point (yours, or a free Cloudflare
Worker) and then connect directly, the way a WebRTC call does. See
[docs/KRAIT.md](docs/KRAIT.md).

Every device has its own keys, the server lists the keys it accepts, and the
device accepts exactly one server key. Viper and Boa are TLS 1.3 from the Go
standard library; Mamba is Noise from github.com/flynn/noise.
[docs/MAMBA.md](docs/MAMBA.md) explains Mamba and compares the sizes byte by
byte; [docs/COBRA.md](docs/COBRA.md) explains Cobra and how it limits
head-of-line blocking. Both offer opt-in passthrough (`"passthrough": true`):
already encrypted payloads (TLS, QUIC) cross with only their headers
encrypted, which saves CPU but lets someone watching both ends match those
bytes.

- [SPEC.md](SPEC.md): the design, the wire formats, what is verified, and what is not. Start with §14 for what is built.
- [docs/USAGE.md](docs/USAGE.md): set up a server and a device.
- [docs/HOPS.md](docs/HOPS.md): chain servers, so that traffic leaves from the last one.

## Status

Experimental. All five protocols exist and pass their tests, including a run
over real network interfaces on Linux, and all but Krait were measured against WireGuard and
OpenVPN ([docs/BENCHMARK.md](docs/BENCHMARK.md)). They have not been run on a
router, on a Mac, or through Cloudflare, and have had no security review. See SPEC.md §13 and §14.

## Layout

```
snakey/auth        device keys, pins, mutual TLS, the knock
snakey/mamba       Mamba (Noise IK over plain UDP)
snakey/cobra       Cobra (Noise IK over plain TCP, parallel lanes)
snakey/krait       Krait (ICE and STUN, then Mamba on the path found)
snakey/krait/meet  its meeting point, in Go and for Cloudflare Workers
snakey/passthru    which packets may skip the second encryption (opt-in)
snakey/transport   Viper (HTTP/3, CONNECT-IP) and fallback between protocols
snakey/cdn         Boa (WebSocket with inner TLS)
snakey/shape       padding at the start of a connection
snakey/tunnel      what the protocols share: session, device, router
snakey/hop         chains of servers: passing traffic on to a next one
snakey/tun         the operating system's TUN interface (Linux, macOS)
cmd/snakey         the program: setup wizards, device management, server, client
scripts/e2e.sh     end-to-end test over real interfaces (Linux, root)
scripts/hop-e2e.sh  a chain of three servers (Linux, root)
scripts/krait-e2e.sh  Krait through two simulated home routers (Linux, root)
scripts/service-test.sh  installs a server as a systemd/launchd service (CI)
```

## Quick start

Get the program from [releases](https://github.com/irisariuan/snakey-protocol/releases)
(Linux amd64/arm64/armv7, macOS). Later: `sudo snakey upgrade`.

```
snakey setup server      # on the server: asks a few questions
snakey device pair       # on the server: shows 5 colored icons, waits for a device
snakey setup client      # on the device: press Enter, pick the server, type
                         # the icons it shows: paired
snakey device add phone          # other way: paste invite and device code by hand
snakey device                    # on the server: menu to list, add, remove, rename devices
sudo snakey service install server   # start at boot (systemd, launchd)
```

Details in [docs/USAGE.md](docs/USAGE.md).

## Build and test

Needs Go 1.26.12 or newer (the latest 1.26 patch; Go 1.26.0 and 1.26.1 corrupt memory on Windows UDP reads).

```
go build ./cmd/snakey
go test ./...
sudo sh scripts/e2e.sh        # Linux; needs iproute2 and ping, iperf3 optional
sudo sh scripts/krait-e2e.sh  # Linux; also needs iptables and openssl
sudo sh scripts/hop-e2e.sh    # Linux; also needs python3
```

The library is importable on its own. An application with its own packet
source implements `tunnel.Device` and calls `transport.Dial` and `tunnel.Pump`.
snakey uses a patched copy of quic-go (in `third_party/quic-go`, see
`SNAKEY-PATCH.md` there) that turns off congestion control on Viper, or picks BBR
(`transport.CongestionBBR`).
Go applies `replace` lines only in the main module, so a program that imports
snakey must add the same line to its own `go.mod`:

```
replace github.com/quic-go/quic-go => <path to a copy of snakey>/third_party/quic-go
```

The copy of connect-ip-go in `third_party/connect-ip-go` (one added method,
see `SNAKEY-PATCH.md` there) is part of the snakey module and needs no line.

Speed against WireGuard and OpenVPN on emulated links: [docs/BENCHMARK.md](docs/BENCHMARK.md).
