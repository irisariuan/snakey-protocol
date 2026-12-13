# Using snakey

snakey has three protocols, named after snakes: **Mamba** (plain UDP, the
smallest overhead, data in the first packet), **Viper** (HTTP/3 over UDP,
config name `quic`) and **Boa** (WebSocket over TLS, can go through a CDN,
config name `ws`). A server can offer any of them; a device tries them in the
order it is given.

This sets up one server and one device. Run the server and client as root: they
create a network interface.

Tested on Linux x86-64. The macOS interface setup compiles but has not been run.

## The quick way: the setup wizards

The wizards ask a few questions and write everything described in the rest of
this page.

```
 server                                  device
 ──────                                  ──────
 snakey setup server
   → server.json, server key
   → prints an invite ───────────────▶  snakey setup client
                                           (name, paste the invite)
                                           → device key, client.json
 snakey device add -name phone  ◀──────── prints a device code
   (shows the invite again,               (snakey-device:…: pin + Mamba key)
    then paste the device code)
 snakey server -config …                 snakey client -config …
```

On the server:

```
snakey setup server
```

It asks which protocols to offer (Viper, Mamba, Boa behind Cloudflare or a
CDN, Boa straight to the server), the name devices dial, the tunnel's
network, and what devices may reach. It writes a `snakey-server` folder, lists
what is left to do by hand (firewall, forwarding, pointing the tunnel at the
local port), and prints an **invite**: one line that tells a device where the
server is. The invite is the same for every device. Keep it private; it does
not let anyone in by itself.

On each device:

```
snakey setup client
```

It asks for a name and the invite, makes the device's key on the device, writes
a `snakey-client` folder and prints a **device code**: one line,
`snakey-device:…`, holding the device's pin and its Mamba public key. Nothing in
it is secret. Without an invite it asks for the server's details one by one.

A snake router or the snake app works the same way: paste the invite there
first, and it then shows its device code.

Back on the server, allow the device and restart the server:

```
snakey device add -name phone      # shows the invite, then paste the device code
```

Other device commands (all take `-dir`, default `snakey-server`):

```
snakey device list
snakey device remove -name phone
snakey device invite               # print the invite again
snakey device add -name tv         # press Enter at the code question to make
                                   # the key on the server instead: it writes
                                   # devices/tv/ to copy to the device
```

`device add` also takes a bare pin; on a server that offers Mamba it then asks
for the device's Mamba key separately. A device without one is refused by
Mamba, so a device that tries Mamba first waits for it to time out
(`mamba: context deadline exceeded`) before it falls back.

The server reads its config when it starts, so restart it after adding or
removing a device.

The rest of this page is the same setup by hand.

## 1. Make the keys

On the server:

```
snakey keygen -name server
snakey knockkey
snakey mambakey
```

On each device (the private key never leaves it):

```
snakey keygen -name phone
snakey mambakey
```

`keygen` writes `NAME.crt` and `NAME.key` and prints a **pin**, a hash of the
public key. The server needs each device's pin; each device needs the server's
pin and, for the fast path, the knock key. Pins are not secret. The `.key`
files and the knock key are.

`mambakey` prints a private and a public key for Mamba only. The private key
goes into its own side's config; the public key goes to the other side (the
server lists each device's public key, each device holds the server's).

## 2. Server

`server.json`:

```json
{
  "identity": {"cert": "server.crt", "key": "server.key"},

  "knock_key": "…output of snakey knockkey…",
  "quic_listen": ":443",

  "mamba_key": "…private line of snakey mambakey…",
  "mamba_listen": ":7443",

  "ws_listen": "127.0.0.1:8443",
  "ws_path": "/…a long random string…",

  "addresses": ["10.99.0.1/24"],
  "routes": ["10.99.0.0/24", "192.168.1.0/24"],
  "dns": ["192.168.1.1"],

  "devices": [
    {"name": "phone", "pin": "sha256:…", "mamba_key": "…the phone's Mamba public key…", "addresses": ["10.99.0.2"]}
  ]
}
```

```
snakey server -config server.json
```

- `quic_listen` turns Viper on (UDP). `mamba_listen` and `mamba_key` turn
  Mamba on (UDP, another port). Leave both out to never expose a UDP port. A
  device without `mamba_key` cannot use Mamba.
- Mamba lets the Linux kernel join and split its datagrams (UDP GSO/GRO),
  which is the fastest way to move them. It is on wherever the kernel
  supports it and turns itself off if the network card cannot. Add
  `"mamba_no_offload": true` to turn it off (slightly lower delay under load,
  about 20% less speed).
- `ws_listen` and `ws_path` turn the WebSocket path on (TCP). Leave them out if
  you do not use it.
- `addresses` is the server's own address in the tunnel network.
- `routes` is what devices reach through the tunnel. `["0.0.0.0/0"]` sends all
  of a device's IPv4 traffic through it. Left out, devices reach only the
  tunnel network.
- `dns` are the resolvers devices are told to use. Devices reach them through
  the tunnel: an address outside `routes` gets its own route.
- To remove a device, delete its entry and restart the server.

snakey only moves packets between the tunnel and the server's network stack.
For devices to reach other machines, the server must forward and, usually,
translate addresses. On Linux, for example:

```
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -j MASQUERADE
```

### The two ways to offer the WebSocket path

**Behind a CDN or a Cloudflare Tunnel** (hides the server's address). Keep
`ws_listen` on `127.0.0.1` and leave `ws_tls` out: the CDN provides the outer
TLS and forwards plain HTTP to snakey. Point the CDN's hostname at
`http://127.0.0.1:8443`. With a
[Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/concepts/) nothing
listens on your public address at all. The CDN can see the path and the amount
of traffic, but the tunnel's content is inside a second TLS session that ends
at your server. **This has not been run through Cloudflare yet.**

**Directly** (no CDN; a TCP fallback for networks that block UDP). Set
`"ws_listen": ":443"` and `"ws_tls": true`. The server then uses its own key
for the outer TLS, and the device sets `"pin_outer": true`.

## 3. Device

`client.json`:

```json
{
  "identity": {"cert": "phone.crt", "key": "phone.key"},
  "server_pin": "sha256:…the server's pin…",

  "transports": ["mamba", "quic", "ws"],

  "mamba": {
    "addr": "home.example.com:7443",
    "server_key": "…the server's Mamba public key…",
    "key": "…private line of this device's snakey mambakey…"
  },

  "quic": {
    "addr": "home.example.com:443",
    "knock_key": "…the server's knock key…"
  },
  "ws": {
    "url": "wss://tunnel.example.com/…the same ws_path…"
  }
}
```

```
snakey client -config client.json
```

- `transports` is the order to try; each protocol may be written by its
  config name or its snake name (`"viper"` = `"quic"`, `"boa"` = `"ws"`).
  `["mamba", "quic", "ws"]` (the default when left out) prefers the lightest
  and falls back after 5 seconds each. `["ws"]` never contacts the server's
  own address. Leave out a protocol to never use it.
- `"no_offload": true` in the `mamba` block turns off UDP offload on this
  device, like `mamba_no_offload` on the server.
- The device gets its address and routes from the server. Add
  `"no_routes": true` to get the interface without any routes.
- **DNS.** While the client runs, the system uses the server's `dns`
  resolvers, through the tunnel, so name lookups do not go to the local
  network's resolver. On Linux with systemd-resolved (when /etc/resolv.conf
  names only its 127.0.0.53 stub) the tunnel interface gets the servers and
  the `~.` domain; otherwise /etc/resolv.conf is rewritten. On macOS every
  network service gets them with `networksetup`, as wg-quick does. The old
  settings are saved next to the config (`<config>.dns-backup.json`) and come
  back when the client stops, or at its next start if it was killed.
  `"no_server_dns": true` leaves the system's DNS alone; `no_routes` does too.
  With the kill switch on, the server's DNS stays in place while the tunnel is
  down, so lookups are dropped rather than sent to the local resolver.
  DNS over HTTPS or TLS that an app or browser does by itself is not affected.
- If the tunnel drops, the client reconnects, waiting 1 to 30 seconds between
  attempts.

### Sleep, reconnecting and the kill switch

```
 tunnel up ──▶ tunnel lost ──────────────▶ tunnel up again
               interface and routes stay
               packets for the tunnel are dropped, not sent in the clear
```

- **Short sleep** (under about 45 seconds): the session survives. Between 45
  and 60 seconds it may or may not.
- **Longer sleep:** the server drops the session. When the device wakes, the
  client sees that the clock jumped by more than 30 seconds, gives the old
  session up at once and dials again. It does not wait for a timeout.
- **Kill switch.** The client puts its interface and routes in place before
  it connects and keeps them until it stops. While the tunnel is down, traffic
  that belongs in the tunnel is dropped, not sent over the normal network.
  - It blocks what the server's routes cover. With `"routes": ["0.0.0.0/0"]`
    that is all IPv4 traffic except the local network.
  - If all IPv4 goes through the tunnel and the server routes no IPv6, all
    IPv6 is blocked as well, so it cannot go around the tunnel.
  - On its very first run a device does not know the server's routes yet, so
    it blocks **everything** until the first connection. After that it
    remembers the routes (in `client.state.json`, next to the config) and
    blocks exactly those at the next start.
  - It lasts as long as the `snakey client` process. If the process stops or
    crashes, the interface goes away and traffic uses the normal network. It
    is not a firewall rule that survives the program.
- `"no_kill_switch": true` turns it off: the interface exists only while the
  tunnel is up. The client wizard asks.
- Tested by pausing the client process for about a minute and by stopping the
  server, not yet by putting a real laptop or phone to sleep.

## Things to know

- **Clocks.** The fast path's knock depends on the time. If a device's clock is
  more than about a minute off, the server stays silent and the device falls
  back or fails.
- **Packet size.** The tunnel carries packets up to 1280 bytes by default
  (`"mtu"`, the same value on both sides, at most 1372). The fast path needs a
  network path that carries UDP payloads of MTU + 80 bytes.
- **Congestion control (optional BBR).** By default the fast path sends
  tunnelled packets as soon as they are ready, like WireGuard; the connections
  inside the tunnel do their own congestion control. `"congestion": "bbr"`
  paces the fast path with BBR instead. It is set per direction: in the
  server's config it covers what the server sends (downloads), under `"quic"`
  in a device's config it covers what the device sends (uploads). BBR keeps a
  sender inside the tunnel that ignores congestion (a UDP flood) from filling
  the link, but on lossy links uploads were sometimes much slower with it (see
  [BENCHMARK.md](BENCHMARK.md)). The WebSocket path runs over TCP and ignores
  this setting.
- **Padding.** The first 32 packets of each connection are padded or mixed with
  dummy packets. `"shape": {"off": true}` turns that off.
- **A silent server looks like a dead one.** A wrong knock key, a wrong clock
  or blocked UDP all show up the same way on the device: a timeout.
