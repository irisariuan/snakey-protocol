# Krait: reaching a server behind a router nobody can change

The other protocols need the server to be reachable: an open port, a
forwarded port, or a CDN. Krait needs none of these. Both sides only ever
call out:

```
            1  "I am here"                       2  "my addresses", sealed
  server ───────────────▶  meeting point  ◀─────────────── device
         ◀─── the device's ───          ─── the server's ──▶

  server ◀═══════════ 3  straight through both routers ═══════════▶ device
                         Mamba, over UDP
```

This is how a WebRTC call connects two homes. Krait takes that part of
WebRTC, ICE ([RFC 8445](https://www.rfc-editor.org/rfc/rfc8445.html)) with
STUN ([RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html)), and runs
[Mamba](MAMBA.md) on the path it finds. The meeting point carries two short
sealed messages per connection and none of the traffic; a tunnel that is up
stays up without it.

## When it works

| Server's router | Device's network | Direct path |
|---|---|---|
| ordinary home router | ordinary home or office router, public address | yes |
| ordinary home router | gives every connection another outside port ("symmetric NAT": some mobile and company networks) | usually not |
| any | UDP blocked | no |
| either | both sides have IPv6, and their firewalls let answers in | yes, no matter what the IPv4 side does |
| the device is in the server's own home | | yes, straight over the home network |

There is no relay (TURN) yet, so "no" means the device goes on to its next
protocol. Boa behind a CDN is a good one to have behind Krait: it needs no
open port either, and gets through where UDP does not.

## Setting it up

You need a meeting point: one public `https://` address, reachable by both
sides. It may be small; it is idle nearly always.

**On Cloudflare Workers** (`snakey/krait/meet/worker`). It uses a Durable
Object that sleeps while the server waits. By Cloudflare's published limits
this fits the free plan.

```
cd snakey/krait/meet/worker
# put your server's room into ROOMS in wrangler.toml
npx wrangler deploy
```

**On any machine with a public address:**

```
snakey meet -listen :443 -cert meet.crt -key meet.key -stun :3478 -room ROOM
```

or behind a web server that does the TLS, with `-listen 127.0.0.1:8080`.
A renewed certificate is taken up without a restart. `-stun` also runs a STUN server there, so that nobody else's is needed.

The server's room is printed by `snakey setup server` and each time the
server starts. A meeting point without a room list serves anyone's rooms.
With one, strangers are refused; on Cloudflare a refused request still counts
towards the account's daily requests, as for any public Worker.

**Server** (`server.json`). Choose "Krait only" in `snakey setup server`, or
add this next to the other protocols; `mamba_key` is needed, `mamba_listen`
is not:

```json
"mamba_key": "…",
"krait": {"meet": "https://meet.example.com"}
```

| Setting | Meaning |
|---|---|
| `meet` | the meeting point |
| `stun` | STUN servers, `["host:port"]`. Left out: `stun.cloudflare.com:3478` |
| `listen` | UDP address. Left out: any free port |

**Devices** get everything from the invite. By hand, in `client.json`:

```json
"krait": {"meet": "https://meet.example.com", "room": "…", "server_key": "…", "key": "…"}
```

A device that already has a `transports` list needs `"krait"` added to it:
an invite never adds to a list the device chose.

The keys are the Mamba ones, and may be left out if there is a `mamba` block.
Passes (`snakey pass`) do not carry Krait.

## Who sees what

| | Sees | Does not see |
|---|---|---|
| Meeting point | the server's and the devices' public addresses, when they connect, the room's name | the messages, the devices' names or keys, the tunnel |
| STUN server | that an address asked for itself | anything else |
| Stranger who scans the server | nothing: no answer to anything not signed | |
| Stranger who knows the room | whether the server is online | its addresses |

The meeting point is not trusted: it can refuse to work, but it cannot read
or change the messages, or stand in for either side. The server tells its
addresses only to devices on its list, and says no to everyone else.

The room's name comes from the server's Mamba key, and a removed device still
knows it. It cannot get in or learn anything new, but it can keep the
meeting point busy with junk. A new `mamba_key` gives a new room (and new
invites for all devices).

A device on the list can make the server send some small signed test packets
to addresses the device names, also inside the server's network; it sees none
of what comes back unless it is there itself. And while a device connects, the
addresses of the meeting point, the STUN servers and the server are reached
outside the tunnel for a few seconds, by every program on the device, as the
server's address is with the other protocols. (Not in an application that binds the
sockets itself, `Target.Control`: there only they go outside.)

## Wire format

**Room.** `secret = HMAC-SHA256(server's Mamba private key, "snakey-krait
room secret/1")`; `room = hex(SHA-256(secret))`. The server shows the secret
to wait in the room, so nobody else can take its place. HTTP details:
`snakey/krait/meet/meet.go`.

**Offer and answer.** One Noise exchange,
`Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `snakey-krait/1`, with the
Mamba keys: message 1 holds the device's offer, message 2 the server's
answer. The payload is a 2-byte length and JSON (`v`, `t`, ICE user name and
password, `c` the addresses), filled up to a multiple of 256 bytes. `t` is
the device's clock; the server takes no offer that is not newer than that
device's last one, or that is more than an hour off its own clock.

**Checks.** STUN Binding requests with short-term credentials, as in ICE,
from the very sockets that will carry the traffic. The device leads
(controlling); 80 ms after the first path works it takes the best one: the
home network before the public address. A private address is tried only if
this machine is on that network.

**Traffic.** Mamba's handshake and data packets, unchanged, on that socket:
20 bytes per packet. The first two bits of a STUN message and its fixed
cookie tell it from Mamba. A device whose packets go unanswered for 10
seconds gives the path up and meets the server again.

## Why not all of WebRTC?

A WebRTC data channel is SCTP inside DTLS inside UDP. Krait leaves both
out, for three reasons:

1. **It would be a second encryption** next to one that is here already,
   with certificates to swap and more bytes per packet.
2. **Speed.** Measured with `pion/webrtc` v4.2.30 (the usual Go library),
   an unordered channel without retransmission, against Mamba over the same
   in-process link, 1200-byte packets:

   | Link | Data channel | Mamba |
   |---|---|---|
   | 50 Mbit/s, 15 ms, no loss | 50.0 | 50.0 |
   | 50 Mbit/s, 15 ms, 1% loss | 49.0 | 49.5 |
   | 50 Mbit/s, 50 ms, 1% loss | 45.7 | 49.5 |
   | as fast as it goes | about 460 | about 1800 |

   So on an ordinary home line the difference is small. It matters on fast
   lines, and for the battery and processor of small devices.
3. **Android.** `pion` needs a package that a normal Go build does not link
   there (`github.com/wlynxg/anet: invalid reference to net.zoneCache`).

It follows that a web browser cannot be a Krait client.

## Tested, and not

- `scripts/krait-e2e.sh`: two simulated home routers (Linux NAT, dropping
  everything uninvited) with the same private network on both sides: connects,
  survives the loss of the meeting point, takes the short way inside the
  home, keeps the kill switch across a server restart, and reports two
  symmetric NATs as hopeless.
- The Cloudflare version passes the same tests as the Go one in Cloudflare's
  runtime on one machine (`worker/test.sh`). It has not been deployed.
- Not run between real homes, on a mobile network, or over IPv6.
- No security review.
