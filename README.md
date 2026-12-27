# snakey-protocol

snakey is an encrypted tunnel between a device and a server, like a VPN. It
carries whole IP packets, so every program works through it. It is a family of
five protocols, each named after a snake. A client tries them in the order you
choose and uses the first that works.

```
 device                                            server
 ──────                                            ──────
 apps ─▶ snakey client ══ encrypted tunnel ══▶ snakey server ─▶ home network
                          Mamba · Krait ·                        or internet
                          Cobra · Viper · Boa
```

snakey is a project of its own. It is also the tunnel that
[Snake](https://github.com/irisariuan/snake) (for routers) and the
[Snake Apps](https://github.com/irisariuan/snake-app) use, as a library.

> **Status: experimental.** snakey has had no independent security review. What
> is tested, and what is not, is in [SPEC.md §13 and §14](SPEC.md#13-open-items-and-unverified-claims).

## Quick start

You need a server and a device that run Linux or macOS. Download the program
from the [releases](https://github.com/irisariuan/snakey-protocol/releases) and
install it on both ([how](docs/USAGE.md#1-install)). Then:

```sh
# on the server
sudo snakey setup server            # asks a few questions
sudo snakey service install server  # run it now and at every start
sudo snakey device pair             # shows 5 colored icons and waits

# on the device
sudo snakey setup client            # type a name, press Enter, pick the server, type the icons
sudo snakey service install client  # connect now and at every start
```

The first command also prints what is left to do by hand, such as opening a
port. [docs/USAGE.md](docs/USAGE.md) explains each step.

## Which protocol?

| You want | Use | Why |
|---|---|---|
| Speed | **Mamba** | Plain UDP with the least overhead. Data is in the first packet. |
| No open port on the server's router | **Krait** | Both sides call out to a small meeting point, then connect directly. |
| To get through a network that blocks UDP | **Cobra** | Plain TCP, over several connections at once. |
| To look like ordinary HTTP/3 | **Viper** | HTTP/3 on QUIC. |
| To hide the server's address | **Boa** | WebSocket, which can go through a CDN such as Cloudflare. |

| | Mamba | Krait | Cobra | Viper | Boa |
|---|---|---|---|---|---|
| Name in the config | `mamba` | `krait` | `cobra` | `quic` or `viper` | `ws` or `boa` |
| Runs over | UDP | UDP | TCP | UDP (HTTP/3) | TCP (WebSocket on TLS) |
| Encryption | Noise IK | Noise IK | Noise IK | TLS 1.3 | TLS 1.3 inside TLS 1.3 |
| Bytes added per packet¹ | 20 | 20 | 18 | 26 up, 42 down | about 51 to 55 |
| Server's address | visible | visible to the meeting point and its devices | visible | visible | hidden behind the CDN |
| To strangers, the server | is silent | is silent | is silent | is silent | looks like an empty web server |
| Keys | X25519 | the Mamba keys | the Mamba keys | the device's TLS key | the device's TLS key |

¹ Inside UDP or TCP.

Every device has its own keys. The server lists the devices it accepts, and a
device accepts only one server key.

## Documentation

| | |
|---|---|
| **Use it** | |
| [Set up a server and a device](docs/USAGE.md) | Install, pair, run as a service, upgrade, manage devices |
| [What the client does on your device](docs/CLIENT.md) | Kill switch, DNS, sleep, following the server's changes |
| [Chains of servers](docs/HOPS.md) | Let traffic leave from a server further on |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | What to check when it does not connect |
| **Look it up** | |
| [Commands](docs/CLI.md) | Every command and flag |
| [Configuration](docs/CONFIG.md) | Every field of `server.json` and `client.json` |
| **Understand it** | |
| [Specification](SPEC.md) | Design, wire formats, threat model, what is tested |
| [Mamba](docs/MAMBA.md) · [Krait](docs/KRAIT.md) · [Cobra](docs/COBRA.md) | How each works, byte by byte |
| [Benchmarks](docs/BENCHMARK.md) | Speed against WireGuard and OpenVPN |

The same documents are in the [wiki](https://github.com/irisariuan/snakey-protocol/wiki),
which is copied from this repository. Change them here, not there.

## Build and test

You need Go 1.26.12 or newer. (Go 1.26.0 and 1.26.1 corrupt memory in UDP reads
on Windows.)

```sh
go build ./cmd/snakey
go test ./...
```

The end-to-end tests make real network interfaces in network namespaces. They
need Linux, root, iproute2 and ping. The Krait test also needs iptables and
openssl, and the tests of chains need python3:

| Script | Tests |
|---|---|
| `sudo sh scripts/e2e.sh` | Each protocol, the wizards, the kill switch |
| `sudo sh scripts/krait-e2e.sh` | Krait through two simulated home routers |
| `sudo sh scripts/hop-e2e.sh` | A chain of three servers |
| `sudo sh scripts/fasthop-e2e.sh` | The direct session past a chain |
| `sudo sh scripts/pass-e2e.sh` | Short-lived access for another device |

`scripts/service-test.sh` installs a real system service, so run it only on a
machine you can throw away.

### Layout

| Folder | What is in it |
|---|---|
| `cmd/snakey` | The program: wizards, server, client, device management |
| `snakey/mamba`, `cobra`, `krait`, `cdn` | Mamba, Cobra, Krait and Boa |
| `snakey/transport` | Viper, and trying protocols in order |
| `snakey/krait/meet` | Krait's meeting point, in Go and for Cloudflare Workers |
| `snakey/tunnel` | What the protocols share: session, device, router |
| `snakey/auth` | Keys, pins, mutual TLS, the knock |
| `snakey/pair` | Pairing by icons |
| `snakey/pass` | Passes: short-lived access that a device gives another |
| `snakey/hop` | Chains of servers |
| `snakey/passthru` | Which packets may skip the second encryption (opt-in) |
| `snakey/shape` | Padding at the start of a connection |
| `snakey/tun` | The network interface on Linux and macOS |
| `bench` | The benchmark and its raw results |
| `third_party` | Patched copies of quic-go and connect-ip-go |

### Use it as a library

A program with its own source of packets implements `tunnel.Device`, then calls
`transport.Dial` and `tunnel.Pump`.

snakey needs its patched quic-go (it turns off congestion control on Viper, see
[SNAKEY-PATCH.md](third_party/quic-go/SNAKEY-PATCH.md)). Go uses `replace` lines
only from the main module, so add one to your own `go.mod`:

```
replace github.com/quic-go/quic-go => <path to a copy of snakey-protocol>/third_party/quic-go
```

The patched connect-ip-go is part of the snakey module and needs no such line.
