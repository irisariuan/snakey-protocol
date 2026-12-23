# Using snakey

snakey has five protocols, named after snakes: **Mamba** (plain UDP, the
smallest overhead, data in the first packet), **Krait** (Mamba for a server
behind a router you cannot change, see [KRAIT.md](KRAIT.md)), **Cobra** (plain
TCP), **Viper** (HTTP/3 over UDP,
config name `quic`) and **Boa** (WebSocket over TLS, can go through a CDN,
config name `ws`). A server can offer any of them; a device tries them in the
order it is given.

This sets up one server and one device. Run the server and client as root: they
create a network interface.

Tested on Linux x86-64. The macOS interface setup compiles but has not been run
in a tunnel; CI starts a server as a launchd service on macOS.

## Install

Download the program for your system from the
[releases](https://github.com/irisariuan/snakey-protocol/releases):
`snakey-linux-amd64`, `snakey-linux-arm64`, `snakey-linux-armv7`,
`snakey-darwin-arm64` (Apple silicon) or `snakey-darwin-amd64` (Intel Mac).
There is no Windows build: the program's network interface code covers Linux
and macOS only.

```
sudo install -m 755 snakey-linux-amd64 /usr/local/bin/snakey
snakey version
```

Each release lists the SHA-256 of every file in `SHA256SUMS`, and GitHub keeps
a signed record of which workflow run built each file. To check a download
yourself:

```
sha256sum -c --ignore-missing SHA256SUMS   # on macOS compare: shasum -a 256 snakey-darwin-arm64
gh attestation verify snakey-linux-amd64 -R irisariuan/snakey-protocol
```

Or build it: `go build -o snakey ./cmd/snakey` (Go 1.26; keep the `replace`
line in go.mod, it points at the patched quic-go in `third_party/`).

### Upgrade

```
sudo snakey upgrade          # latest release
snakey upgrade -check        # only say whether there is a newer one
sudo snakey upgrade -version v0.1.0   # a given release, also to go back
```

`snakey upgrade` asks GitHub for the latest release (prereleases are skipped
unless named with `-version`), downloads the file for this system next to the
running program, checks it against the release's `SHA256SUMS`, runs it once
(`version`) to see that it starts here, then renames it over the old program.
If a check fails nothing is changed. Afterwards it restarts the snakey services
installed with `snakey service` that run this same file (`-no-restart` to
leave them). It uses `HTTPS_PROXY` if set.

`SHA256SUMS` comes from the same release as the program, so it catches a broken
download, not a release that was tampered with on GitHub; for that, check the
attestation as above.

## Run as a service

To start the server or a client at boot and bring it back if it stops:

```
sudo snakey service install server -config snakey-server/server.json
sudo snakey service install client -config snakey-client/client.json
```

`-config` defaults to the folder the wizard writes (`snakey-server/server.json`
or `snakey-client/client.json` under the current folder). The config is read
once at install, so a mistake shows now. The service runs the program from where
it is when you install it, so put it somewhere it stays, such as
`/usr/local/bin`.

```
sudo snakey service restart server   # after editing the config or the devices
snakey service status server
sudo snakey service uninstall server # stops it; config and keys stay
```

| | Linux | macOS |
|---|---|---|
| Service manager | systemd | launchd |
| File | `/etc/systemd/system/snakey-server.service` | `/Library/LaunchDaemons/io.github.irisariuan.snakey-server.plist` |
| If it stops | restarted after 5 s if it failed (`Restart=on-failure`) | restarted (`KeepAlive`; launchd waits at least 10 s between starts) |
| Output | `journalctl -u snakey-server -f` | `/var/log/snakey-server.log` |

Linux systems without systemd (OpenWrt, router firmware) are not covered:
start `snakey server` from the system's own init scripts. Windows has no build
(see Install).

## The quick way: the setup wizards

The wizards ask a few questions and write everything described in the rest of
this page.

### Pairing by icons

The easiest way to add a device: nothing to copy.

```
 server                                  device
 ──────                                  ──────
 snakey device pair                      snakey setup client
   shows 5 icons in color, for example     (name, then press Enter)
   Red Key · Blue Router ·
   Green Globe · Red Fork · Yellow Bell
   waits up to 10 min,                   picks the server from the list,
   listed on the local network ◀──────── or types its address
   (or type its address / scan
    its QR code)
                                         types the 5 icons, in order
   → device added                        → client.json, ready to connect
```

Nothing to confirm on the server: the right icons are the proof. Colors and
names can be cut short (`b rout`), in any case, with spaces or commas between
them. A terminal draws the icons, since the apps and the router page show no
names; at the question on the device, `?` lists all 64 with their names.

How it stays safe: the two sides make a one-time key together and then prove
to each other that they know the same icons, without sending them (SPAKE2,
RFC 9382, tied to that key). Someone who does not see the server's screen, on
the network or in between, can only guess: 5 icons out of 64, each in one of 5
colors, are right 1 time in 320^5 (about 3.4 trillion). A wrong entry ends the server's wait, typing
mistakes included; run `snakey device pair` again and it shows new icons. The
device checks the server in the same way. So if you typed the icons right and
they are still refused, someone may be in between: pair on a network you trust.

**With an older version on one side** the two compare icons, as they did
before. The device then shows 7 icons of its own and says that the server has
an older version. On the server, an older device never takes over: the server
says that one connected and from where, and asks whether to compare icons with
it. Answer n if you did not expect it. After a y on both sides that the icons
are the same, the device is added. These icons come from the one-time key, to
which the device commits before it sees the server's half (as in ZRTP, RFC
6189 section 4.4.1.1, and Matrix's emoji verification), so someone in between
gets one blind guess here too. For that a wait takes one older device, and none
after a connection that broke off halfway; the server says so when it turns one
away.

Versions 0.6 and 0.7 enter 7 icons without colors, which newer ones cannot take.
A newer device then compares icons with such a server. Such a device still asks
for 7 icons at a newer server, which says so after 5 seconds: stop on the device then
and connect again, and the two compare.

The nearby list uses multicast DNS (service `_snakey-pair._tcp`, as Bonjour
does); the server waits on TCP port 7445. From away, that port must reach the
server. The 64 icons and their numbers are in `snakey/pair/icons/`,
their groups and the colors in `snakey/pair/icons.go`.

The other way, by copying two lines:

```
 server                                  device
 ──────                                  ──────
 snakey setup server
   → server.json, server key
   → prints an invite ───────────────▶  snakey setup client
                                           (name, paste the invite)
                                           → device key, client.json
 snakey device add phone  ◀────────────── prints a device code
   (shows the invite again,               (snakey-device:…: pin + Mamba key)
    then paste the device code)
 snakey server -config …                 snakey client -config …
```

On the server:

```
snakey setup server
```

It asks which protocols to offer (Viper, Mamba, Krait, Boa behind Cloudflare or a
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

It asks for a name, then press Enter to pair by icons (above), or paste the
invite, or type `manual` to give the server's details one by one. With an
invite it makes the device's key on the device, writes
a `snakey-client` folder and prints a **device code**: one line,
`snakey-device:…`, holding the device's pin and its Mamba public key. Nothing in
it is secret.

A snake router or the snake app works the same way: paste the invite there
first, and it then shows its device code.

Back on the server, allow the device:

```
snakey device add phone            # shows the invite, then paste the device code
```

### Managing devices

`snakey device` on its own opens a menu with everything below. Each command
also works on its own:

```
snakey device list                 # name, address, protocols, pin (-json for scripts)
snakey device show phone           # one device in full
snakey device add tv               # press Enter at the code question to make the
                                   # key on the server: it writes devices/tv/ to
                                   # copy to the device
snakey device add phone -pin sha256:… -mamba-key …   # no questions
snakey device add phone -address 10.99.0.20          # pick the address
snakey device remove phone         # asks first (-yes to skip)
snakey device rename phone pixel   # the device keeps its key
snakey device address pixel 10.99.0.30
snakey device invite               # print the invite again
```

`device add` also takes a code or a bare pin with `-pin`. With a bare pin on a
server that offers Mamba, give the device's Mamba key too (`-mamba-key`, or
when asked). A device without one is refused by Mamba, so a device that tries
Mamba first waits for it to time out (`mamba: context deadline exceeded`)
before it falls back.

Names can go after the command or with `-name`. The server's folder is
`-dir`; without it, `./snakey-server` is used, or else the folder of the config
the installed server service runs (see Run as a service), so on a server set up
with `snakey service` the commands work from any folder.

The server reads its config when it starts. After a change, if the server runs
as a service with this config, `snakey device` offers to restart it
(`-restart` does it without asking, `-no-restart` leaves it); otherwise restart
the server yourself.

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
- `"krait": {"meet": "https://…"}` with `mamba_key` turns Krait on: devices
  connect with no port open or forwarded. It needs a meeting point;
  [KRAIT.md](KRAIT.md) says how to run one.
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

To send devices' traffic on through another snakey server instead, see
[HOPS.md](HOPS.md); this server then needs neither line.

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
  Left out, it is every configured one in the order `["mamba", "krait",
  "cobra", "quic", "ws"]`, which prefers the lightest and falls back after 5
  seconds each (10 for Krait). `["ws"]` never contacts the server's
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
  - If all IPv4 goes through the tunnel, the IPv6 the server does not route is
    blocked as well, so it cannot go around the tunnel.
  - On its very first run a device does not know the server's routes yet, so
    it blocks **everything** until the first connection. After that it
    remembers the routes (in `client.state.json`, next to the config) and
    blocks exactly those at the next start.
  - It lasts as long as the `snakey client` process. If the process stops or
    crashes, the interface goes away and traffic uses the normal network. It
    is not a firewall rule that survives the program.
- `"no_kill_switch": true` turns it off: the interface exists only while the
  tunnel is up. The client wizard asks. IPv6 is still blocked
  as above while the tunnel is up. If this computer's own IPv4 runs over IPv6
  (464XLAT in a program, another VPN underneath), that cannot work with
  `0.0.0.0/0`: use narrower `routes`, or `"no_routes": true` and your own.
- Tested by pausing the client process for about a minute and by stopping the
  server, not yet by putting a real laptop or phone to sleep.

## Things to know

- **Clocks.** The fast path's knock depends on the time. If a device's clock is
  more than about a minute off, the server stays silent and the device falls
  back or fails.
- **Clocks and Krait.** The server refuses a device whose clock is more than an
  hour off. A device whose clock was set back is refused until the clock
  passes the time of its last connection, or the server restarts.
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
