# What the client does on your device

`snakey client` creates a network interface and routes the server's networks
into it. This page describes what else changes on the device while it runs.

## The kill switch

Traffic that belongs in the tunnel never uses the normal network, also not while
the tunnel is down.

```
 client starts ─▶ connecting ─▶ tunnel up ─▶ tunnel lost ─▶ up again ─▶ client stops
      └──────────── interface and routes stay in place ───────────┘         └ normal
        while the tunnel is down, packets for it are dropped                  network
```

- **It blocks what the server's `routes` cover.** With `0.0.0.0/0` that is all
  IPv4 traffic, except the local network and the server itself.
- **IPv6 too.** If all IPv4 goes through the tunnel but the server does not route
  IPv6, IPv6 is blocked, so that it cannot go around the tunnel.
- **On the very first start** the client does not know the server's routes, so it
  blocks everything until it has connected once. It keeps the routes in
  `client.state.json` for the next start.
- **It lasts as long as the client runs.** If the program stops or crashes, the
  interface goes away and traffic uses the normal network. It is not a firewall
  rule that stays.

`"no_kill_switch": true` turns it off. The interface then exists only while the
tunnel is up. IPv6 is still blocked, as above, during that time.

If the device gets its IPv4 through IPv6 (464XLAT in a program, or another VPN
underneath), a tunnel with `0.0.0.0/0` cannot work. Use narrower `routes`.

## DNS

While the client runs, the system asks the server's DNS servers, through the
tunnel. The local network's resolver does not see your lookups.

| System | How |
|---|---|
| Linux with systemd-resolved | The tunnel interface gets the servers and the domain `~.` |
| Other Linux | `/etc/resolv.conf` is rewritten |
| macOS | Every network service gets them, with `networksetup` |

- The old settings are saved next to the config, in `client.dns-backup.json`. They
  come back when the client stops, or at its next start if it was killed.
- While the tunnel is down with the kill switch on, lookups are dropped too.
- A DNS server on the server's own public address is not used, because that
  address is reached outside the tunnel. The log says so.
- An app or browser that does its own DNS over HTTPS or TLS is not affected.

`"no_server_dns": true` leaves the system's DNS alone.

## Sleep and lost connections

The client connects again by itself. It waits 1 second after the first failure,
and up to 30 seconds after several.

| What happened | What the client does |
|---|---|
| A short time without network | The session goes on. The limit is about 6 s for Cobra when its connections broke, 10 s for Krait, 35 s for Mamba, 45 s for Viper and 60 s for Boa |
| The device slept for more than 30 s | It connects again at once when the device wakes |
| The server restarted (Mamba) | It notices after 3 s without an answer and makes a new handshake |
| The server changed its routes or DNS | It takes them during the session |
| The server changed its address, ports or keys | It saves the new ones in `client.json`, unless `no_invite_updates` is set |

The last row works when the server was set up with the wizard, and the device
was connected when the server changed or restarted. The addresses and ports come
from `endpoints.json`, not from `server.json`. If you change a port or an address
there, change it in [both files](CONFIG.md#other-files), then restart the server.

## Clocks

| Protocol | The device's clock may be off by |
|---|---|
| Viper | about a minute. Otherwise the server stays silent |
| Krait | an hour. If the clock was set back, the server refuses the device until it passes the time of its last connection, or until the server restarts |
| Mamba, Cobra | any amount, but a clock that was set back has the same effect as with Krait |
