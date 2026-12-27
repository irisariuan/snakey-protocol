# Configuration

Every field of the two config files. The [wizards](USAGE.md) write both files, so
you need this page only to change something by hand.

- The files are JSON. An unknown field is an error, so a typing mistake shows at
  once.
- Paths in a file are relative to that file.
- Each field is optional unless this page says otherwise.

[Server](#server-serverjson) · [Device](#device-clientjson) · [Other files](#other-files) · [Make the keys by hand](#make-the-keys-by-hand)

## Server: `server.json`

A server that offers all five protocols:

<!-- check: server -->
```json
{
  "name": "home",
  "identity": {"cert": "server.crt", "key": "server.key"},

  "mamba_listen": ":7443",
  "mamba_key": "PRIVATE LINE OF snakey mambakey",
  "cobra_listen": ":7443",
  "krait": {"meet": "https://meet.example.com"},

  "quic_listen": ":443",
  "knock_key": "OUTPUT OF snakey knockkey",

  "ws_listen": "127.0.0.1:8443",
  "ws_path": "/A-LONG-RANDOM-STRING",

  "addresses": ["10.99.0.1/24"],
  "routes": ["10.99.0.0/24", "192.168.1.0/24"],
  "dns": ["192.168.1.1"],

  "devices": [
    {
      "name": "phone",
      "pin": "sha256:THE DEVICE'S PIN",
      "mamba_key": "THE DEVICE'S PUBLIC MAMBA KEY",
      "addresses": ["10.99.0.2"]
    }
  ]
}
```

A running server takes changes of `devices`, `routes` and `dns` when it reloads
(`snakey service reload server`, or the signal `SIGHUP`). Every other change
needs a restart.

### The tunnel

| Field | Meaning | Default |
|---|---|---|
| `identity` | **Required.** The server's `cert` and `key` files (`snakey keygen`) | |
| `addresses` | **Required.** The server's own addresses in the tunnel, with the network's prefix length | |
| `devices` | The devices the server accepts, see [below](#devices) | none |
| `routes` | The networks that devices reach through the tunnel. `["0.0.0.0/0"]` is all IPv4 traffic | the tunnel network only |
| `dns` | DNS servers for the devices. Each is reached through the tunnel, also when `routes` does not cover it | none |
| `name` | What devices see this server called | the machine's name |
| `mtu` | The largest packet in the tunnel, 576 to 1372. Use the same number on the devices | 1280 |
| `tun` | The name of the network interface. Set it if you run two on one Linux machine | `snakey0` on Linux, the next free `utunN` on macOS |
| `next` | Pass the devices' traffic on to another server, see [HOPS.md](HOPS.md). It has `config` (the client config for that server) and `routes` | off |

### Protocols

Set at least one of the `…_listen` fields or `krait`. A protocol without its
field is off.

| Field | Meaning | Default |
|---|---|---|
| `mamba_listen` | UDP address of Mamba, such as `:7443` | off |
| `mamba_key` | The server's private Mamba key. Mamba, Cobra and Krait need it | |
| `mamba_no_offload` | Turns off UDP offload (GSO and GRO) for Mamba and Krait. Linux only. Costs about 20% speed on a fast link and lowers the delay a little | `false` |
| `cobra_listen` | TCP address of Cobra, such as `:7443` | off |
| `cobra_lanes` | The most TCP connections for one device | 16 |
| `cobra_congestion` | The kernel's congestion control for what the server sends, such as `bbr`. Linux only | the kernel's own |
| `krait` | Turns Krait on: `meet` (the meeting point's URL), `stun` (a list of `host:port`) and `listen` (a UDP address). See [KRAIT.md](KRAIT.md) | off |
| `quic_listen` | UDP address of Viper, such as `:443` | off |
| `knock_key` | Viper's shared secret (`snakey knockkey`). Viper needs it | |
| `congestion` | Congestion control for what Viper sends: `none` or `bbr` | `none` |
| `ws_listen` | TCP address of Boa | off |
| `ws_path` | The path of the WebSocket, starting with `/`. Make it long and random. Boa needs it | |
| `ws_tls` | The server does the outer TLS itself, with its own key. Only without a CDN in front | `false` |
| `passthrough` | Mamba, Cobra and Krait do not encrypt a second time what is already encrypted. Saves CPU, costs [some privacy](COBRA.md#passthrough-opt-in) | `false` |
| `shape` | Padding at the start of a connection. An object, such as `"shape": {"off": true}`. `off` turns it off. Its other fields set limits: `packets` (32), `max_chaff` (2) and `max_pad` (512) | on |

### The two ways to offer Boa

| | Behind a CDN or Cloudflare Tunnel | Straight to the server |
|---|---|---|
| Hides the server's address | yes | no |
| `ws_listen` | `127.0.0.1:8443` | `:443` |
| `ws_tls` | leave out: the CDN does the outer TLS | `true` |
| On the device | `"url": "wss://tunnel.example.com/PATH"` | also `"pin_outer": true` |

Behind a CDN, point its host name at `http://127.0.0.1:8443`. With a
[Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) nothing listens on
your public address. The CDN sees the path and how much traffic there is. It
cannot read the tunnel, which has a TLS session of its own inside.

**Boa has not been tested through Cloudflare itself yet**, only on a direct
connection and through a local stand-in for a CDN.

### Devices

| Field | Meaning |
|---|---|
| `name` | **Required.** The device's name |
| `pin` | **Required.** The device's pin (`snakey keygen` prints it) |
| `addresses` | **Required.** Its address in the tunnel, one for each IP version. It must be inside the tunnel network |
| `mamba_key` | Its public Mamba key. Without it the device cannot use Mamba, Cobra or Krait |
| `may_issue` | The device may hand out passes. Default `false` |

### Passes

| Field | Meaning | Default |
|---|---|---|
| `pass_port` | TCP port of the pass service on the tunnel addresses. It also answers `snakey path` | 7444 |
| `pass_grace` | How many seconds a pass stays good after its session ended. `-1` is none | 30 |

## Device: `client.json`

<!-- check: client -->
```json
{
  "identity": {"cert": "phone.crt", "key": "phone.key"},
  "server_pin": "sha256:THE SERVER'S PIN",

  "transports": ["mamba", "cobra", "viper", "boa"],

  "mamba": {
    "addr": "home.example.com:7443",
    "server_key": "THE SERVER'S PUBLIC MAMBA KEY",
    "key": "PRIVATE LINE OF snakey mambakey ON THIS DEVICE"
  },
  "cobra": {"addr": "home.example.com:7443"},
  "quic": {
    "addr": "home.example.com:443",
    "knock_key": "THE SERVER'S KNOCK KEY"
  },
  "ws": {"url": "wss://tunnel.example.com/THE-SAME-PATH"}
}
```

| Field | Meaning | Default |
|---|---|---|
| `identity` | **Required.** This device's `cert` and `key` files | |
| `server_pin` | **Required.** The server's pin | |
| `transports` | Which protocols to try, in this order. Each must have its block below | every protocol with a block: Mamba, Krait, Cobra, Viper, Boa |
| `no_kill_switch` | Lets traffic use the normal network while the tunnel is down | `false` |
| `no_server_dns` | Leaves the system's DNS settings alone | `false` |
| `no_routes` | Only makes the interface: no routes, no kill switch, no DNS | `false` |
| `no_invite_updates` | Does not save a changed server address, port or key in this file | `false` |
| `fast_hop` | Also connects straight to the last server of a chain, see [HOPS.md](HOPS.md#fast-hop-skip-the-servers-between) | `false` |
| `mtu` | The same number as on the server | 1280 |
| `tun`, `passthrough`, `shape` | As on the server | |

[What the client does on your device](CLIENT.md) explains the kill switch and DNS.

Each try has 5 seconds, and Krait 10. A silent server never says no, so a
protocol that the network blocks costs all of its time. Leave such protocols out
of `transports`. With `["boa"]` alone, the device never contacts the server's own
address.

### Protocol blocks

| Block | Fields |
|---|---|
| `mamba` | `addr`, `server_key`, `key`; `no_offload` |
| `krait` | `meet`, `room`; `stun`, `server_key`, `key`, `no_offload` |
| `cobra` | `addr`; `server_key`, `key`, `lanes` (1 to 16, default 4), `congestion` |
| `quic` (Viper) | `addr`, `knock_key`; `server_name`, `congestion` (`none` or `bbr`) |
| `ws` (Boa) | `url`; `pin_outer` (the server has `ws_tls`; never with a CDN) |

- `server_name` is the TLS name that Viper sends. The default is the host in `addr`.
- `no_offload` does what `mamba_no_offload` does on the server.
- `krait` and `cobra` take `server_key` and `key` from the `mamba` block when they
  have none of their own.
- `congestion` here is for what the device sends (uploads). On the server it is
  for downloads. On lossy links, uploads with Viper's `bbr` were sometimes much
  slower ([BENCHMARK.md](BENCHMARK.md)).

## Other files

| File | Written by | What it is |
|---|---|---|
| `snakey-server/endpoints.json` | the server wizard | The addresses that devices dial. The invite is made from it. After a change of a port or address in `server.json`, change it here too |
| `snakey-server/devices/NAME/` | `device add`, when it makes the key on the server | A finished device folder. Move it to the device, and leave no copy |
| `snakey-server/next/` | `snakey next set` | This server's config as a device of the next server |
| `client.state.json` | the client | The last addresses and routes, for the kill switch at the next start. Not written with `no_kill_switch` or `no_routes` |
| `client.dns-backup.json` | the client | The DNS settings from before, while the client runs |

## Make the keys by hand

The wizards do all of this.

```sh
snakey keygen -name server   # server.crt, server.key, and a pin
snakey mambakey              # a private and a public key
snakey knockkey              # for Viper; the same on the server and all devices
```

| Goes to | From the server | From each device |
|---|---|---|
| the server | its `.crt` and `.key`, its private Mamba key, the knock key | the pin and the public Mamba key |
| the device | the pin, the public Mamba key, the knock key | its `.crt` and `.key`, its private Mamba key |

Pins and public keys are not secret. The `.key` files, private Mamba keys and
the knock key are.

Without the wizard there is no `endpoints.json`, and `snakey device invite`,
`device add` and `device pair` stop with an error. Either list the devices in
`server.json` yourself, or write the file next to it:

```json
{
  "mamba_addr": "vpn.example.com:7443",
  "cobra_addr": "vpn.example.com:7443",
  "quic_addr": "vpn.example.com:443",
  "ws_url": "wss://tunnel.example.com/PATH",
  "order": ["mamba", "cobra", "quic", "ws"]
}
```

Leave out what the server does not offer. `"pin_outer": true` belongs to a server
with `ws_tls`. `order` becomes the `transports` of a device whose key is made
on the server. `snakey setup client` asks the person instead.

On a device without an invite, `snakey setup client` asks for the server's
details one by one when you type `manual` instead of the invite. It knows only
Viper and Boa then. For Mamba, Cobra or Krait, use an invite or write
`client.json` yourself.
