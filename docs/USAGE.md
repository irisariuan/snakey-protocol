# Using snakey

This sets up one server and one device. Run the server and client as root: they
create a network interface.

Tested on Linux x86-64. The macOS interface setup compiles but has not been run.

## 1. Make the keys

On the server:

```
snakey keygen -name server
snakey knockkey
```

On each device (the private key never leaves it):

```
snakey keygen -name phone
```

`keygen` writes `NAME.crt` and `NAME.key` and prints a **pin**, a hash of the
public key. The server needs each device's pin; each device needs the server's
pin and, for the fast path, the knock key. Pins are not secret. The `.key`
files and the knock key are.

## 2. Server

`server.json`:

```json
{
  "identity": {"cert": "server.crt", "key": "server.key"},

  "knock_key": "…output of snakey knockkey…",
  "quic_listen": ":443",

  "ws_listen": "127.0.0.1:8443",
  "ws_path": "/…a long random string…",

  "addresses": ["10.99.0.1/24"],
  "routes": ["10.99.0.0/24", "192.168.1.0/24"],
  "dns": ["192.168.1.1"],

  "devices": [
    {"name": "phone", "pin": "sha256:…", "addresses": ["10.99.0.2"]}
  ]
}
```

```
snakey server -config server.json
```

- `quic_listen` turns the fast path on (UDP). Leave it out to never expose a UDP
  port.
- `ws_listen` and `ws_path` turn the WebSocket path on (TCP). Leave them out if
  you do not use it.
- `addresses` is the server's own address in the tunnel network.
- `routes` is what devices reach through the tunnel. `["0.0.0.0/0"]` sends all
  of a device's IPv4 traffic through it. Left out, devices reach only the
  tunnel network.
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

  "transports": ["quic", "ws"],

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

- `transports` is the order to try. `["quic", "ws"]` prefers speed and falls
  back after 5 seconds. `["ws"]` never contacts the server's own address.
  `["quic"]` never uses the CDN.
- The device gets its address and routes from the server. Add
  `"no_routes": true` to get the interface without any routes.
- The server's DNS resolvers are logged but not applied to the system.
- If the tunnel drops, the client reconnects, waiting 1 to 30 seconds between
  attempts.

## Things to know

- **Clocks.** The fast path's knock depends on the time. If a device's clock is
  more than about a minute off, the server stays silent and the device falls
  back or fails.
- **Packet size.** The tunnel carries packets up to 1280 bytes by default
  (`"mtu"`, the same value on both sides, at most 1372). The fast path needs a
  network path that carries UDP payloads of MTU + 80 bytes.
- **Padding.** The first 32 packets of each connection are padded or mixed with
  dummy packets. `"shape": {"off": true}` turns that off.
- **A silent server looks like a dead one.** A wrong knock key, a wrong clock
  or blocked UDP all show up the same way on the device: a timeout.
