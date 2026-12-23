# snakey protocol — design specification (draft)

Status: **draft, first implementation exists**. This document records the
agreed design. [§14](#14-implementation-status) says which parts are built and
tested and which are not. Every external technical claim is backed by a primary
source, linked inline. Items that are **not yet verified** are listed in
[§13](#13-open-items-and-unverified-claims) and must not be relied on until
checked.

snakey is a **generic** tunnelling protocol. It is not tied to any other
project. One motivating use is reaching a home router from a public network,
but the protocol and this repository stand on their own.

---

## 1. Goals and non-goals

### Goals

1. **Low latency and higher throughput than common VPN protocols**
   (WireGuard, OpenVPN) on an unfiltered network.
2. **Privacy**: an observer learns neither the tunnelled content nor the
   destinations inside the tunnel.
3. **Reach through network filters** (corporate/school networks that block UDP
   or inspect TLS) — a **secondary, best-effort** capability. The primary
   deployment is Japan, where no national filter is expected, so this must never
   cost the fast path its speed.
4. **Generic payload**: carry whole IP packets (like a normal VPN) and, later,
   individual proxied streams.
5. Ship as a written spec, an importable Go library, and one standalone
   `snakey` program that runs as either client or server.

### Non-goals

- snakey is **not** marketed as a guaranteed defence against a nation-state
  censor doing active probing and traffic analysis at scale. Some measures here
  raise that bar, but that adversary is explicitly out of scope for guarantees.
- No custom cryptography. All confidentiality and authentication come from
  TLS 1.3.

### The central trade-off (stated plainly)

No single tunnel is both the fastest and the most filter-resistant. snakey
runs **two paths** and picks the best one available:

```
 PRIMARY  HTTP/3 over QUIC (UDP 443)      ← fast lane
   1-RTT start, no head-of-line blocking,
   connection migration, unreliable datagrams for IP packets
   → aims to match/beat WireGuard, clearly beat OpenVPN-over-TCP

 FALLBACK HTTP/2 or HTTP/1.1 over TLS (TCP 443)  ← reach lane
   used when UDP/QUIC is blocked (common on the networks above)
   carries the tunnel inside TCP, so it slows on loss (TCP-over-TCP);
   this is inherent to every TCP tunnel, not a snakey defect

 CDN      WebSocket over TLS (TCP 443)             ← CDN / IP-hiding lane
   carries the tunnel inside a WebSocket so it can pass through an
   HTTP CDN (e.g. Cloudflare), which hides the server's real IP;
   TCP-based, and the CDN terminates the outer TLS (see §6.5)
```

Goal 1 (speed) is delivered on the UDP path, which is the normal case at home
and on most public Wi-Fi. On a heavy filter that blocks UDP, snakey stays
*working* via the fallback but is no longer the fastest tunnel. This is an
accepted, documented limit, not a bug.

---

## 2. Threat model

**Primary environment: Japan, no national censorship expected.** The design is
driven by privacy against a passive observer, not by circumvention. The
enterprise/school filter case below is kept as a **secondary, best-effort**
capability and must not slow the fast path.

Adversaries snakey is designed to resist:

- **Passive on-path observer** (ISP, Wi-Fi operator) — *primary*: sees only
  what looks like an ordinary HTTP/3 or HTTPS session to a web server, and
  learns neither the content nor the destinations inside the tunnel.
- **Enterprise / school filter with TLS inspection** — *secondary / best
  effort*: these deployments
  deliberately block QUIC on UDP 80/443 to force browsers down to TLS they can
  read ([Palo Alto internet-gateway best practice][pan-block]), and they
  inspect TLS by terminating it and re-signing with their own CA — creating two
  separate sessions, client↔firewall and firewall↔server
  ([Palo Alto SSL Forward Proxy][pan-sslfp]). That same document states the
  firewall **cannot decrypt sessions that use client authentication or pinned
  certificates**. snakey uses exactly those two properties as its defence (see
  [§6](#6-cryptography-and-authentication)).
- **Active prober** that connects to a suspected snakey server to see how it
  answers. The server must give an unauthenticated prober nothing useful
  (see [§6.4](#64-behaviour-toward-unauthenticated-peers)).

Out of scope for guarantees: a national firewall performing statistical traffic
analysis and large-scale active probing. Reference research on why that
adversary is hard, and what it keys on, is cited so the design stays honest:
fully-random/"fully encrypted" traffic is itself a blocking signal
([Wu et al., USENIX Security 2023][wu2023]); a TLS handshake nested inside a
tunnel is fingerprintable and padding/multiplexing alone are limited
([Xue et al., USENIX Security 2024][xue2024]); QUIC Initial packets are
decrypted and filtered by SNI at the border ([Zohaib et al., USENIX Security
2025][zohaib2025]).

---

## 3. Terminology

- **Client** — the endpoint that initiates (e.g. a laptop or a router).
- **Server** — the endpoint that terminates the tunnel and forwards traffic.
- **Viper** — the fast path: HTTP/3 / QUIC / UDP with CONNECT-IP (§4.2).
  Config name `quic`.
- **Boa** — the CDN path: WebSocket over TLS / TCP with inner TLS (§4.4).
  Config name `ws`.
- **Mamba** — plain UDP with a Noise IK handshake, data in the first packet
  and a 20-byte data header (§4.6, [docs/MAMBA.md](docs/MAMBA.md)). Config
  name `mamba`.
- **Cobra** — plain TCP with Mamba's handshake and keys, several TCP
  connections per session against head-of-line blocking, 18 bytes per packet
  (§4.7, [docs/COBRA.md](docs/COBRA.md)). Config name `cobra`.
- **Krait** — Mamba on a direct path found with ICE through a meeting point,
  for a server that cannot be reached (§4.8, [docs/KRAIT.md](docs/KRAIT.md)).
  Config name `krait`.
- **Fast path** — Viper (older name, still used in this document).
- **Reach path** — HTTP/2 or HTTP/1.1 over TLS / TCP transport.
- **IP mode** — whole IP packets are tunnelled (default).
- **Stream mode** — individual TCP connections (and UDP flows) are proxied.

---

## 4. Transport

### 4.1 Standards base

The tunnel uses **MASQUE CONNECT-IP**, the IETF standard for carrying IP packets
inside HTTP ([RFC 9484][rfc9484]). This gives snakey a real HTTP session as its
outer shape — the best available disguise *as* HTTP — and lets tested libraries
carry the risky parts. The Go implementation is
[`connect-ip-go`][connectipgo] (v0.8.0, 2026‑11‑24, MIT), built on
[`quic-go`][quicgo] (v0.67.0, requires Go 1.26).

### 4.2 Fast path — HTTP/3

- QUIC on UDP port 443, HTTP/3, Extended CONNECT (RFC 9484 §3).
- IP packets ride in **HTTP Datagrams / QUIC DATAGRAM frames** (unreliable), so
  a lost inner packet is not retransmitted by the tunnel — the inner protocol
  decides. RFC 9484 §10 recommends HTTP/3 precisely so the DATAGRAM frame can be
  used.

### 4.3 Reach path — HTTP/2 / HTTP/1.1 over TLS

> **Not built.** `connect-ip-go` v0.8.0 implements CONNECT-IP over HTTP/3 only
> (its README: "allowing the proxying of IP packets in HTTP/3"), so there is no
> library to carry this path. The WebSocket transport of §4.4 is the TCP
> transport that exists: used without a CDN (the server's own TLS on TCP 443) it
> does the reach path's job when UDP is blocked. This section is kept as design
> only.

- RFC 9484 is defined over HTTP/2 (Extended CONNECT) and HTTP/1.1 (Upgrade)
  as well as HTTP/3; over HTTP/1.x, opportunistic packet sending is disallowed
  for request-smuggling reasons (RFC 9484 §11).
- Over TCP, IP packets travel in HTTP Datagram **capsules** on the request
  stream (reliable, ordered). This is the TCP-over-TCP path and its performance
  limit is accepted per [§1](#the-central-trade-off-stated-plainly).

### 4.4 CDN path — WebSocket over TLS

A third transport lets snakey run **through an HTTP CDN** (the user has
Cloudflare domains). The tunnel is carried inside a **WebSocket**
([RFC 6455][rfc6455]) over TLS on port 443. A CDN proxies this as ordinary web
traffic and answers from the CDN's own addresses, so the server's real IP is
not exposed.

- **Supported by Cloudflare on all plans, free included**, proxied "without
  additional configuration" ([Cloudflare WebSockets][cf-ws]). No Spectrum or
  Enterprise plan is needed for this (unlike raw TCP/UDP).
- **TCP-based**, so this is a reach / IP-hiding lane, not a speed lane. The same
  TCP-over-TCP limit as the fallback path applies.
- **MASQUE CONNECT-IP is not used here.** A CDN will not pass Extended CONNECT
  or HTTP Datagrams through to the origin; it connects to the origin over
  HTTP/1.1 or HTTP/2 ([Cloudflare: HTTP/2 to origin][cf-h2]), never HTTP/3. So
  the WebSocket carries the tunnel payload directly (IP packets, framed, or
  stream-mode data) rather than CONNECT-IP capsules.
- **Keepalive:** the CDN closes idle WebSockets, so this mode sends periodic
  pings ([Cloudflare WebSockets][cf-ws]).
- **End-to-end security:** because the CDN terminates the outer TLS, this mode
  needs an inner layer — see [§6.5](#65-cdn-mode-inner-layer).

#### Wire format inside the WebSocket

The WebSocket carries binary messages. Their bytes, joined, are the inner
TLS 1.3 stream of [§6.5](#65-cdn-mode-inner-layer). Inside that stream the
tunnel is a sequence of frames:

```
 type (1 byte) | length (2 bytes, big endian) | body (length bytes)

 type 0  packet      body = one IP packet
 type 1  padded      body = packet length (2 bytes) | IP packet | padding
 type 2  parameters  body = JSON, server → client, always the first frame:
                     {"v":1,"addresses":[…],"routes":[…],"dns":[…],"mtu":1280}
 type 3  keepalive   body is ignored
```

A receiver ignores frame types it does not know. Each side sends a keepalive
when it has sent nothing for 10 to 20 seconds and gives the session up after 60
seconds without any frame. The server sends nothing before the inner handshake
has succeeded. Requests for any other path, and requests that are not a
WebSocket upgrade, get the plain 404 of an empty web server.

This mode is **optional** and off by default. It is selected explicitly for a
CDN endpoint; it does not replace the direct fast path, which stays primary for
everyone not behind a CDN.

### 4.6 Mamba — plain UDP

Added after this spec was agreed, on request: authorization and data in the
first packet, asymmetric keys, the smallest header. It does not look like
HTTP; it trades disguise for size and speed.

- Handshake `Noise_IK_25519_ChaChaPoly_BLAKE2s` (Noise spec, pattern `IK`):
  message 1 already carries the first IP packet, encrypted to the server's
  static key (zero-RTT payload, Noise destination level 2: replayable, no
  forward secrecy against theft of the server's key). Replays are refused by
  a per-device timestamp, and the packet is dropped if the timestamp is more
  than a minute from the server's clock.
- WireGuard-style mac1; the server answers nothing that fails.
- Data: 4-byte truncated counter + ChaCha20-Poly1305, 20 bytes per packet, no
  session index (sessions found by source address, roaming by trial
  decryption).
- Separate X25519 key pair per device and per server (the person's choice).
- Goodbye: a client that closes sends a data packet whose plaintext is the
  single byte 0 (never an IP packet, never a keepalive), twice; the server
  ends the session at once instead of after 60 s of silence. Older servers
  drop it. A client that vanishes without closing is still noticed only
  after 60 s.
- Full wire format, timers, and a byte-by-byte comparison with Viper, Boa and
  WireGuard: [docs/MAMBA.md](docs/MAMBA.md).

### 4.7 Cobra — plain TCP

Added on request (2026-12-15): a fast protocol over TCP, for networks that
block UDP. The person's choices: several parallel TCP connections against
head-of-line blocking, plain encrypted bytes on the wire, and the Mamba keys.

- Handshake as Mamba (§4.6) on the first TCP connection, prologue
  `snakey-cobra/1`, with a masked length after `e` and mac1 at the end;
  message 2 carries a fresh lane secret and the number of lanes granted.
- Lanes: the other connections join with single-use 16-byte tokens derived
  from the lane secret; each flow sticks to one lane in both directions.
- Frames: 2-byte length masked by a ChaCha20 keystream, ChaCha20-Poly1305
  with the frame number as nonce: 18 bytes per packet.
- Short queues: `TCP_NOTSENT_LOWAT` 128 KiB, 256 packets per lane, drop
  when full. Optional kernel congestion control (`bbr`).
- Opt-in passthrough (also on Mamba): payloads already encrypted end to end
  get only their headers encrypted (`snakey/passthru`).
- Details and the comparison with Boa: [docs/COBRA.md](docs/COBRA.md).

### 4.8 Krait — through routers nobody can change

Added on request (2026-12-22): a protocol based on WebRTC, for a server that
has no open port and a router that cannot be configured.

- From WebRTC: ICE checks (RFC 8445) with STUN (RFC 8489), and an offer and
  an answer swapped through a third party. Not DTLS and SCTP: Mamba (§4.6)
  runs on the UDP path the checks open.
- The meeting point (`snakey/krait/meet`, Go and Cloudflare Workers) passes
  on one message each way, sealed with Noise IK and the Mamba keys. It is not
  trusted, and no traffic goes through it.
- No relay (TURN): with a port-changing NAT on one side and an ordinary one on
  the other there is usually no path, and the client goes on to its next
  protocol.
- Wire format, what each party sees, and measurements:
  [docs/KRAIT.md](docs/KRAIT.md).

### 4.9 Chains of servers

Added on request (2026-12-23): a server can pass its devices' traffic on to a
next server, as an ordinary device of that one.

- No change on the wire: a chain is a row of independent sessions, over any of
  the protocols. Each server in it decrypts and encrypts again, so it is
  trusted as the last one is. (Sessions nested in each other, which would hide
  the traffic from the servers in the middle, are not built.)
- The passing server translates addresses itself (`snakey/hop`), so equal
  tunnel networks do not clash and the next server needs no routes back.
- It fails closed: without a session to the next server, its traffic is dropped.
- Fast hop: a device can have a direct session with a server further on, with a
  pass (§6.7) that each server asks of the next one. A token for a server
  further on is version 2 and lists what the skipped servers serve themselves
  (`through`); programs that do not know it refuse it and use the chain.
- Setup, limits and details: [docs/HOPS.md](docs/HOPS.md).

### 4.5 Path selection

On connect, the client attempts the fast path and the reach path and uses the
first that completes a tunnel (a "happy-eyeballs"-style race; exact timing is an
implementation detail of the library, to be tuned). If UDP 443 is blocked, the
fast path simply fails and the reach path is used. Re-probe for the fast path
periodically so a device that moved to a better network upgrades itself.

As built today: the client tries its configured transports **in order**, one
after the other, with a 5 second limit each (10 for Krait), and takes the first that works. A
silent server never says no, so a blocked fast path costs the full 5 seconds
before the fallback starts. Racing and periodic re-probing are not built. When
a device connects again on another transport the server moves it over and
closes the old session.

---

## 5. Payload modes

| Mode | What it carries | How | Status |
|------|-----------------|-----|--------|
| **IP mode** (default) | whole IP packets via a virtual interface (TUN) | CONNECT-IP + HTTP Datagrams | v1 |
| **Stream mode** | one TCP connection per stream; UDP flows separately | CONNECT / CONNECT-UDP ([RFC 9298][rfc9298]) | later |

On the direct fast and reach paths these ride MASQUE CONNECT-IP. On the
[CDN path](#44-cdn-path--websocket-over-tls) the same IP-mode or stream-mode
payload is carried directly inside the WebSocket instead (no CONNECT-IP).

IP mode is chosen as the default because a generic tunnel is most useful as a
plain network interface that every protocol works over. Stream mode is additive
and does not change IP mode.

Address assignment and route advertisement use the CONNECT-IP capsules already
implemented in `connect-ip-go` (ADDRESS_ASSIGN, ADDRESS_REQUEST,
ROUTE_ADVERTISEMENT; also DNS/PREF64 from draft-ietf-masque-connect-ip-dns).

---

## 6. Cryptography and authentication

### 6.1 Encryption

- **TLS 1.3 only**, as provided by Go's `crypto/tls`. No second hand-rolled
  layer. Go 1.24+ enables the post-quantum hybrid key exchange
  **X25519MLKEM768** by default ([Go 1.24 release notes][go124]), so the key
  exchange is already post-quantum without extra work.

### 6.2 Device identity — mutual TLS

- **One key pair per device** (the client's answer). Each device holds its own
  certificate/key; the server keeps a list of allowed client certificates.
- Authentication is **mutual TLS**: the server requests a client certificate in
  the TLS handshake and refuses any peer without a valid one. The credential
  never travels in the clear — it is part of the encrypted handshake.
- Revoking one device = removing one entry from the allow-list; other devices
  are untouched.

### 6.3 Server identity — pinning

- The client **pins** the server's certificate (or its issuing key). If a
  middlebox swaps the certificate (TLS inspection), the client detects the
  mismatch.

### 6.4 Behaviour toward unauthenticated peers

The user asked for a server that reveals nothing to strangers ("stay silent").
Combined with mutual TLS, the intent is: a peer that cannot present a valid
client certificate learns nothing and gets no tunnel.

#### The knock (fast path)

A QUIC server has to answer a client's first packet to run the handshake, so
by default anyone can see that a QUIC server is there. snakey closes that with
a **knock**:

- Server and clients share a 32-byte **knock key**.
- Every QUIC packet with a long header (that is every packet of a handshake)
  carries a Source Connection ID that the client chooses freely and that
  travels in the clear ([RFC 8999 §5.1][rfc8999], [RFC 9000 §7.2][rfc9000]).
  A snakey client sets it to a 20-byte token:

  ```
  token = nonce (8 random bytes) | HMAC-SHA256(knock key,
              "snakey knock v1" | nonce | window)[0:12]
  window = Unix time / 60 s, as 8 bytes big endian
  ```

- The server checks the token on the raw UDP payload **before** the QUIC stack
  sees the packet. A long-header packet without a valid token for the current
  window, the one before or the one after is dropped. Nothing is sent back: no
  handshake, no version negotiation, no error. Short-header packets go to the
  QUIC stack, which ignores the ones that belong to no connection; no stateless
  reset key is configured, so it does not answer those either.

This is verified in code: `quic-go` v0.67.0 takes the client's first Source
Connection ID from `Transport.ConnectionIDGenerator` (`transport.go`), and
reads packets through a `ReadBatch` method when the socket it is given has one
(`internal/udp/conn_oob.go`), which is where the filter sits. A test sends a
full QUIC handshake without a knock, one with a wrong key, and raw probes, and
checks that the server sends zero packets.

The knock is **not** the authentication. That is still mutual TLS. The knock
only decides whether the server answers at all.

**Honest limits:**

- **Replay.** Someone who records a client's packet can replay its token for up
  to about three minutes and get a QUIC handshake reply. They learn that a QUIC
  server exists there, which they already saw by watching the client, and they
  cannot finish the handshake.
- **Clocks.** Client and server clocks must agree to within about a minute. A
  device with a wrong clock gets silence.
- **One key for all devices.** A removed device still knows the knock key. It
  can make the server answer, but mutual TLS refuses it. Changing the knock key
  means updating every device.
- **A 20-byte connection ID** is allowed by QUIC v1 but is longer than most
  clients use, so it is one more thing that makes the client's packets
  recognisable as snakey to someone who knows snakey.
- On the WebSocket path the listening TCP port still accepts connections; the
  server there answers like an empty web server ([§4.4](#44-cdn-path--websocket-over-tls)).
  Behind a Cloudflare Tunnel there is no listening port on the public address
  at all.

**Other limits:**
- On a network that **forces** TLS inspection, mutual TLS cannot be
  man-in-the-middled (the firewall has no client certificate to present
  upstream), so the firewall must either **bypass** the session uninspected or
  **drop** it. On strict networks it drops. Therefore mutual TLS guarantees the
  session **cannot be read**, not that it **always gets through**. Where a
  network drops undecryptable TLS outright, only the behaviour of the outer
  session (looking like ordinary traffic to a tolerated destination) can help,
  and that is a weaker, best-effort property.

### 6.5 CDN mode inner layer

This applies only to the [CDN path](#44-cdn-path--websocket-over-tls). A CDN
such as Cloudflare terminates the outer TLS — it holds the certificate for the
domain and decrypts the traffic to proxy it. Two consequences:

- The direct-mode auth (server pinning + mutual TLS, [§6.2](#62-device-identity--mutual-tls)/[§6.3](#63-server-identity--pinning))
  cannot be end-to-end here: the client's TLS terminates at the CDN, not the
  server, and client certificates are not forwarded to the origin.
- Without extra work, the CDN can read the tunnel.

So CDN mode runs an **inner encrypted channel** end-to-end between client and
server, inside the WebSocket. This is the "inner layer" deliberately **not**
used in direct mode ([§6.1](#61-encryption)); it is scoped to CDN mode, where a
middlebox genuinely sits in the path. The inner channel carries the real device
authentication (per-device keys) and encryption, so the CDN relays ciphertext it
cannot read.

**Decided (2026-12-12): the inner channel is a second TLS 1.3 session**, Go's
`crypto/tls` again, with ALPN `snakey-ws/1`. It uses the same device keys, the
same allow-list and the same pinned server key as the fast path, so a device
needs one key pair for both transports and nothing new is invented. The cost is
TLS record overhead twice and, as [Xue et al.][xue2024] describe, a TLS
handshake inside a tunnel is a recognisable pattern; start-of-connection
padding ([§7](#7-traffic-shape-hardening)) is applied to it.

### 6.6 Session setup

- **0-RTT is off** at first. Every connect waits one round trip before data
  flows, which removes 0-RTT replay risk; a tunnel lives for hours, so one saved
  RTT matters little. QUIC connection migration keeps a session alive across
  network changes without a new handshake.

#### Server changes during a session

The server sends a device its session parameters (tunnel addresses, routes,
DNS, MTU, gateways and the server's current invite) when the session starts.
A server that sets `Updates` in them also sends changes while the session runs,
to a device that says it takes them:

| Protocol | Device says it takes updates | Server sends a change | Invite |
|---|---|---|---|
| Mamba | control `0 'w'` after each handshake | control `0 'u'` rev, len, JSON; device confirms with `0 'a'` rev; resent each second, session cut after 5 tries | in the parameters |
| Krait | as Mamba | as Mamba | as Mamba |
| Cobra | control `0 'w'` on its lanes | control `0 'u'` rev, len, JSON (TCP, no confirmation) | in the parameters |
| Boa | frame type 5 | frame type 4 (JSON, like frame type 2) | in the parameters |
| Viper | request header `Snakey-Updates: 1` | ROUTE_ADVERTISEMENT and DNS capsules (RFC 9484) | response header `Snakey-Invite`; a change ends the session (the gateways are in `Snakey-Gateways`) |

Routes, DNS and the invite change in place. A change of addresses or MTU ends
the session instead, and the device connects again; so does any change for a
device that did not say it takes updates. A Mamba device also compares the
parameters in every message 2 (a server that restarted answers its next
handshake with the new ones) and ends the session when the addresses or MTU
differ, instead of keeping its old address while the server drops its packets.
Message 2 also names the server session's update numbering (`MambaSession`)
and the newest update it carries (`MambaRev`): a device keeps a newer update
it already took in the same numbering, and starts over on a new one (both
optional; older devices ignore them).
A Mamba server remembers for the whole session that the device takes
updates (a rekey does not reset it; a device that restarts within the
session on a build without updates is cut after the 5 tries instead). In the first 5 s after a handshake, a
change for a device whose `0 'w'` has not arrived yet waits for it, and the
session is cut only if it never comes. A Mamba server that ends a session
tells the device so (`0 'x'`, sent twice, unless the device said goodbye
itself), and a device that knows it connects again at once; older devices
drop it like any packet that is not IP.

The `snakey` program: `snakey server` reloads its devices, routes and DNS on
SIGHUP (`snakey service reload server`; `snakey device` commands offer it), and
announces the invite of `endpoints.json`. Other config changes wait for a
restart; as it stops, the server tells connected devices the invite of the
config on disk, so a restart with new ports, protocols or keys does not strand
them. `snakey client` applies route and DNS changes and saves a changed invite
into its config (`no_invite_updates` keeps the file as it is).

---

### 6.7 Passes — short-lived access issued by another device

A device that the server already allows can ask the server for a **pass**: a
short-lived right for *another* device to connect, without handing over any
key. Package `snakey/pass`.

1. The new device (the guest) makes its own key pair (and Mamba key) and gives
   only the public halves to an issuing device.
2. The issuing device asks the server over its own tunnel: an HTTP request to
   the server's tunnel address, TCP port 7444 by default (`pass_port`). The
   server knows the caller by the request's source address, which inside the
   tunnel is the caller's own tunnel address: the router drops packets whose
   source does not belong to the session (§ `tunnel.Router`). The service is
   bound to the tunnel addresses only. Mamba and Boa now tell clients the
   server's tunnel addresses (`gateways` in the session parameters; older
   clients ignore it; Viper does in a response
   header). For older servers `pass.Gateways` guesses from the announced DNS
   and routes.
3. A server answers only devices it lets issue (`"may_issue": true` in the
   device entry; **off by default**). It books a temporary device for exactly
   the keys named, with its own free tunnel address and the issuer's routes
   and DNS. It never books a key that already belongs to a fixed device.
4. The issuing device hands the guest a **token** (`snakey-pass:` + base64url
   JSON: pass id, server pin, endpoints, knock key, Mamba server key). The
   token holds no private key and is useless with any other key pair.
5. The guest connects normally with its own keys, within **5 minutes** of
   issue. A pass serves one device. When its session ends (the guest
   disconnected, or its network changed), the pass stays good for a **grace
   time of 30 seconds** (`pass_grace` in the server config, in seconds; `-1`
   for none), so the guest can connect again with the same keys; after that
   it ends, and a reconnect needs a new pass. (An attempt that fails before
   its session starts does not use the pass.) All along, the pass lives only
   while the issuer **renews** it at least every
   **2 minutes**. When renewal stops, or the issuer cancels it, the server ends
   the guest's session (`tunnel.Router.Kick`) and refuses it from then on.

What the issuer bases renewal on is its own business (for example, a
heartbeat from the guest). An issuer may hold at most 32 passes; asking again
for the same keys replaces the old pass. Guests cannot issue.

Honest limits: the knock key travels in the token (it is shared by every
device anyway, §6.4); passes live in the server's memory, so a server restart
ends them all; the caller check trusts the source address, so the pass
service must never be reachable from outside the tunnel.

## 7. Traffic-shape hardening

- **Pad the start of each connection.** Random padding is applied to the first
  packets, where the tell-tale "handshake inside a tunnel" pattern sits
  ([Xue et al.][xue2024] show this region is what fingerprinting keys on). Small
  bandwidth cost, no added latency. Steady-state traffic is not reshaped (the
  same research finds padding alone has limited value, so paying for it
  everywhere is not worth the speed loss for this threat model).
- **How it is applied.** The first 32 packets in each direction are shaped.
  On the WebSocket path each of those frames gets 0 to 512 random bytes of
  padding (frame type 1, [§4.4](#44-cdn-path--websocket-over-tls)). On the fast
  path IP packets travel as QUIC datagrams in the standard CONNECT-IP format,
  which has no padding field, so 0 to 2 dummy packets of random size ("chaff")
  are sent next to each of those packets instead. A chaff packet is a
  well-formed IP packet with protocol number 253 (reserved for experiments by
  [RFC 3692][rfc3692]); the receiving endpoint drops every protocol-253 packet
  that arrives from the tunnel, so real traffic with protocol 253 cannot be
  tunnelled. RFC 3692 means these numbers for experiments, not for shipped
  products; chaff never leaves the two tunnel endpoints, but a registered
  CONNECT-IP way to pad would be the cleaner fix. The QUIC handshake itself is not touched: QUIC already pads a
  client's first packets to 1200 bytes ([RFC 9000 §14.1][rfc9000]).
- **Connection fingerprint:** v1 uses the Go TLS/QUIC stack as-is ("plain Go
  everywhere"). Note for review: against enterprise DPI that flags unknown TLS
  clients this is a weakness; browser-mimicking libraries exist
  ([uTLS][utls] for TLS; [uquic][uquic] for QUIC) but uquic's last release is
  May 2024 and is treated as stale. Revisit only if measurements show the plain
  fingerprint is actually blocked.
- **Domain hygiene:** use an **aged** domain. Brand-new domains are a standard
  block category ("Newly Registered"/"Newly Observed") on enterprise filters
  ([FortiGuard categories][forti-nrd]).

---

## 8. Congestion control

- **Decision so far: no congestion control on the outer QUIC connection.**
  The IP packets in the tunnel belong to connections (TCP, QUIC, games, calls)
  that already run their own congestion control. RFC 9484 §10 says proxied
  traffic meets at least two controllers and that the outer connection **MAY
  disable congestion control for packets that carry only QUIC DATAGRAM
  frames**. snakey does this, the same model as WireGuard, which has no
  congestion control of its own.
- **Why, measured:** with stock `quic-go` (Reno on everything, DATAGRAM frames
  included) the fast path ran at **2.8 Mbit/s** on an emulated 50 Mbit/s link
  with 60 ms RTT and 1% loss, where WireGuard ran at 39 Mbit/s. Reno cuts its
  window to 70% on every loss (`renoBeta = 0.7` in its
  `reno_sender.go`), so random loss starves the tunnel, and the inner TCP
  then backs off a second time. With the outer controller off, the same link
  gives about 40 Mbit/s, level with WireGuard. Method and full numbers:
  [docs/BENCHMARK.md](docs/BENCHMARK.md).
- **How:** stock `quic-go` has no switch for this (v0.67.0 offers NewReno
  and Prague); its congestion package is internal. snakey carries a vendored copy with a small patch in
  `third_party/quic-go` (see `SNAKEY-PATCH.md` there) that adds
  `quic.Config.SnakeyCongestionControl` (`"none"` here). The switch covers the whole
  connection, so the few stream frames (the CONNECT-IP request and capsules)
  are not paced either; they are tiny. Loss recovery for stream frames, and
  flow control, are unchanged. A `replace` line in `go.mod` points at the copy.
  Go applies `replace` only in the main module, so a program that imports the
  snakey library must add the same line, or it fails to build (it does not
  silently fall back to Reno).
- **What this gives up:** like WireGuard, the outer connection no longer slows
  down by itself. A sender inside the tunnel that ignores congestion (a UDP
  flood) fills the link and the bottleneck queue, as it would without a
  tunnel.
- **BBR, optional:** `"congestion": "bbr"` turns on BBR version 1 for the
  fast path, per direction (server config: what the server sends; device
  config: what the device sends). The default stays off. The code is
  Hysteria's BBR (MIT licence, from `apernet/hysteria`
  `core/internal/congestion/bbr`), moved into the patched quic-go as
  `internal/congestion/bbr`, together with the hook it needs from
  `apernet/quic-go`: every ACK and loss is handed to it as one batch
  (`OnCongestionEventEx`) and it sees the bytes in flight when a packet is
  sent. Measured: downloads match the default; uploads on lossy links were
  sometimes far slower ([docs/BENCHMARK.md](docs/BENCHMARK.md)). It would
  matter most for stream mode (§5), where snakey itself carries TCP data in
  QUIC streams. Why not the fork itself: the tag
  `v0.65.0` that the Go module proxy serves for [`apernet/quic-go`][apernet]
  has no congestion-control hook in its public API; the Hysteria project pins
  an untagged commit of that fork (`v0.65.1-0.20261109005002-2895f039137a`)
  and keeps its BBR in its own tree; that fork is one minor version behind the
  `quic-go` v0.66.0 that `connect-ip-go` v0.8.0 requires. The reference
  algorithm is [draft-ietf-ccwg-bbr][bbr]; the port is version 1, as in
  Chromium's QUIC, not that draft.

---

## 9. MTU

- If the tunnel carries IPv6, the tunnel link MTU must be **at least 1280
  bytes** (RFC 9484 §7.2).
- An IP packet that will not fit in a single QUIC DATAGRAM frame is **not** sent
  in a DATAGRAM capsule; it is dropped and an ICMP "Packet Too Big" is returned
  to the inner sender (RFC 9484 §10.1). `connect-ip-go` already builds these
  ICMP replies.
- As built: the tunnel MTU is one number per server (default 1280, at most
  1372) and the client must be configured with the same number on the fast
  path. QUIC packets start at tunnel MTU + 80 bytes, so a full-size tunnel
  packet fits from the first packet on without waiting for path MTU discovery.
  The path between client and server must therefore carry UDP payloads of that
  size (1360 bytes by default); on a path that cannot, the fast path fails to
  connect and the client falls back.
- `quic-go` performs Path MTU Discovery (RFC 8899) and exposes
  `InitialPacketSize` / `DisablePathMTUDiscovery` for tuning on constrained
  links.

---

## 10. Deliverables and repository layout

The repo delivers a spec, a library, and one program (the client's answer).
Proposed layout (no other project's code is imported):

```
snakey-protocol/
  SPEC.md                 ← this document
  go.mod                  ← module github.com/irisariuan/snakey-protocol
  snakey/                 ← library packages (importable)
    transport/            ← fast-path + reach-path + CDN(WebSocket) dialing, racing
    tunnel/               ← CONNECT-IP wiring over connect-ip-go
    cdn/                  ← WebSocket-over-TLS transport + inner channel (CDN mode)
    auth/                 ← mutual-TLS config, client allow-list, pinning
    shape/                ← start-of-connection padding
  cmd/snakey/             ← standalone client/server binary
  docs/                   ← diagrams, test notes
```

First real test targets (the client's answer: **both**):

1. Device → home router (router runs the server).
2. Router → rented cloud server (router is the client).

The protocol is identical in both directions; only the test setup differs.

### Deployment modes (kept, user selects per situation)

Both transports ship and the operator chooses per situation; neither is removed:

- **Fast UDP** — direct HTTP/3 / QUIC to the server. Lowest latency and highest
  throughput. Exposes the server's IP and needs an open port 443. Use on trusted
  networks and when speed matters most.
- **Slower WS** — WebSocket over TLS behind a CDN (Cloudflare), ideally via
  Cloudflare Tunnel so no inbound port is open and the server's IP is never
  exposed. TCP-speed, with the inner encrypted channel ([§6.5](#65-cdn-mode-inner-layer))
  so the CDN cannot read the tunnel. Use when the home IP must stay off the
  public radar.

The client can be configured with both endpoints and pick, or prefer one.

---

## 11. Compatibility with existing tools

snakey is standalone. Any project (including a router daemon or a client app)
can later import the `snakey` library or run the `snakey` binary. No assumption
is made about those projects here, and none of their code lives in this repo.

---

## 12. Build order (proposed, for after this spec is approved)

1. Module skeleton + `transport` (fast path, then reach path, then racing).
2. `tunnel` — CONNECT-IP in IP mode over a TUN device.
3. `auth` — mutual TLS, client allow-list, server pinning.
4. `shape` — start-of-connection padding.
5. BBR fork/patch evaluation and wiring (measure Reno first, as a baseline).
6. `cmd/snakey` client/server, then the two test setups.
7. Stream mode (CONNECT / CONNECT-UDP) as a later addition.

---

## 13. Open items and unverified claims

These are **not** relied on anywhere above as settled fact:

1. **Silent server at the QUIC layer** — *resolved by the knock (§6.4), with
   the limits listed there.* Not checked: how the knock behaves through NATs
   and middleboxes that rewrite or inspect QUIC headers, and on a real router.
2. **Mutual TLS vs forced TLS inspection** — confirm, per target network, that
   the firewall bypasses rather than drops client-cert sessions; where it drops,
   snakey cannot pass and this must be stated to the user (§6.4).
3. **BBR for quic-go** — *built as an option (§8), off by default.* Open: why
   BBR's uploads on lossy links sometimes stay slow after a period of
   ACK-only traffic; no BBR version 2 or 3.
4. **Stream mode** — not built. CONNECT-UDP (RFC 9298) support in the chosen
   libraries not yet checked (§5).
5. **0-RTT replay specifics** — RFC 9001 §9.2 wording not yet read in full
   (source page was truncated); not needed while 0-RTT is off, but required
   before it is ever enabled.
6. **Router reachability** — a home server needs inbound UDP+TCP 443; whether
   the router has a public IP (vs CGNAT) and whether 443 is free (router web UI
   / remote-access features may hold it) is unknown pending the user's answers.
7. **CDN mode inner channel** — *resolved: inner TLS 1.3, framing in §4.4.*
   Not checked: the transport has **not been run through Cloudflare** yet, only
   directly and through a local stand-in for the CDN.
8. **CDN terms / performance** — Cloudflare's idle-timeout value (keepalive
   interval) and whether the intended traffic volume fits Cloudflare's terms of
   service for the free proxy are unconfirmed (§4.4).
9. **Router CPU crypto** — whether the user's router CPU has hardware AES
   (affects whether AES-GCM or ChaCha20-Poly1305 is the faster cipher) is
   unknown pending the router model. Go has arm64 AES assembly but no 32-bit ARM
   AES assembly.

10. **Speed against WireGuard and OpenVPN** — *measured on emulated links on
    one machine ([docs/BENCHMARK.md](docs/BENCHMARK.md)).* Not measured: real
    links, the router's arm64 CPU, kernel WireGuard (the comparison used
    wireguard-go), and the WebSocket path through Cloudflare.
11. **Outer congestion control for datagrams** — *built: off, through a patched
    copy of quic-go (§8).* The patch must be carried to each new quic-go
    release by hand until quic-go offers such a switch itself.
12. **Platforms** — built and run on Linux x86-64 only. It cross-compiles for
    Linux arm64 and macOS; the macOS interface setup has never been run. No
    Windows, iOS or Android packet interface exists (an app supplies its own
    through the `tunnel.Device` interface).
13. **IPv6 inside the tunnel** — the code handles both IP versions, but the
    test machine's kernel has no IPv6, so only IPv4 has been run.
14. **DNS on the client** — *built:* the `snakey` client points the system at
    the server's resolvers while it runs (default on, `no_server_dns` turns it
    off), and the server routes those resolvers into the tunnel. Run on Linux
    (resolv.conf method) in `scripts/e2e.sh`, including recovery after a
    killed client. Not run: the systemd-resolved method and macOS
    (`networksetup`); a NetworkManager or DHCP client may rewrite
    /etc/resolv.conf while the tunnel is up.
15. **No independent security review** has been done.
16. **Real sleep and network changes** — recovery after sleep is tested by
    pausing the client process, which stops its keepalives the way a sleeping
    machine does, but a real suspend (the network interface going down, Wi-Fi
    joining again, a new address or gateway) has not been run. The code path
    that re-pins the route to a server whose address changed between sessions
    (a CDN) has not been exercised either.
17. **Kill switch scope** — it is made of routes into the client's own
    interface, so it lasts only while the `snakey` client process runs; a
    crash or a kill removes it. It blocks what the server's routes cover (and
    the IPv6 they leave out when all IPv4 is tunnelled; that part holds with
    `no_kill_switch` too, while the tunnel is up). A first run blocks
    everything until the server has told the device its routes. Traffic to the local network
    and to the server's own address is never blocked. If the system's DNS
    resolver is not on the local network, a blocked device that has never
    resolved its server's name cannot do so; addresses resolved earlier are
    remembered. Not run on macOS.

18. **Mamba** — designed and built here, not reviewed by anyone else. Its
    zero-RTT first packet has weaker guarantees than the rest of the session
    (§4.6). No cookie mechanism under load (WireGuard's mac2). The early packet
    is only used by the `snakey` client, which takes the newest packet waiting
    in its interface; with `no_kill_switch` there is no interface before the
    first connection, so no early packet. IPv6 underneath, macOS and routers
    not tested.

19. **Krait** — not run between real homes, on mobile networks, over IPv6, or
    with its meeting point deployed on Cloudflare; no relay; no security
    review. How often a direct path exists depends on the networks and has not
    been measured here.

---

## 14. Implementation status

Built in this repository (Go 1.26, `quic-go` v0.67.0, `connect-ip-go` v0.8.0,
`coder/websocket` v1.8.17, `golang.zx2c4.com/wireguard/tun`):

| Part | Where | Tested how |
|------|-------|------------|
| Device keys, pins, allow-list, mutual TLS 1.3 | `snakey/auth` | unit tests: allowed, unknown, removed device; wrong server key; no certificate; TLS 1.2 refused |
| Knock | `snakey/auth`, `snakey/transport` | unit tests; a test that the server sends zero packets to a QUIC client without a valid knock and to raw probes |
| Fast path: HTTP/3, CONNECT-IP, datagrams | `snakey/transport` | in-process tests; real TUN interfaces in two network namespaces (ping, full-MTU packet, TCP with iperf3) |
| WebSocket path with inner TLS 1.3 | `snakey/cdn` | same; plus a test that a recorder at the CDN's position never sees tunnelled bytes |
| Start-of-connection padding and chaff | `snakey/shape` | unit tests; chaff never leaves the tunnel endpoints |
| Fallback between transports, session replacement | `snakey/transport`, `snakey/tunnel` | in-process test with a dead UDP port |
| `snakey` program: `keygen`, `knockkey`, `server`, `client` | `cmd/snakey` | `scripts/e2e.sh` |
| Kill switch (interface held from before the first connection, IPv6 blocked on a full tunnel), redial at once after a sleep | `cmd/snakey` | unit tests; `scripts/e2e.sh` stops the server and pauses the client until the server drops it |
| Optional BBR on the fast path (`"congestion": "bbr"`) | `third_party/quic-go/internal/congestion/bbr`, `snakey/transport` | a test that the setting really changes quic-go's controller; the lossy-relay test also runs with BBR; `bench/run.sh` (`quic_bbr`) |
| No outer congestion control on the fast path (patched quic-go) | `third_party/quic-go`, `snakey/transport` | a test over a lossy, delayed relay that fails with stock quic-go (9 s to send) and passes with the patch (0.7 s); `bench/run.sh` |
| Setup wizards (`setup server`, `setup client`), invite, `device add/remove/list/invite` | `cmd/snakey` | scripted-answer tests; `scripts/e2e.sh` runs a tunnel on each transport from wizard-written files only |
| Mamba (Noise IK over UDP, data in the first packet), `snakey mambakey`; batched send/receive (sendmmsg/recvmmsg), encryption on several cores, UDP GSO/GRO (`mamba_no_offload` / `no_offload` to turn off), new handshake after 3 s unanswered | `snakey/mamba`, `snakey/tunnel/batch.go`, `cmd/snakey` | unit tests: both directions, first packet in the handshake, silence to garbage / unknown keys / wrong server key, replayed message 1, stale timestamp, rekey, roaming, spoofed source, counter rebuilding, replay window (also with one session's packets on two server sockets at once), batches keep order with offload on and off, recovery from a server restart, padded batches do not shrink the router's buffers; `scripts/e2e.sh` (ping, full MTU, iperf3, wizard files, random probes get no answer); `bench/run.sh` (`mamba`) |
| Cobra (Noise IK over TCP, parallel lanes, data in message 1), `cobra_listen` / `cobra` block, invite `cobra_addr`, wizards | `snakey/cobra`, `cmd/snakey` | unit tests: both directions on all lanes, flow hash symmetric and spread, first packet in the handshake, frames reject any flipped bit and other lanes' keys, silence to strangers and junk, broken lanes rejoin with a new generation, join tokens single use, server restart noticed, goodbye, a second handshake replaces the session, lane limit; `scripts/e2e.sh`; `bench/run.sh` (`cobra`, `cobra_bbr`, `STREAMS`) |
| Krait (ICE checks, sealed offer and answer, Mamba on the path), `krait` block on both sides, invite `krait_meet`/`krait_room`/`krait_stun`, wizards, `snakey meet` (with `-stun`) | `snakey/krait`, `snakey/krait/meet`, `cmd/snakey` | unit tests: STUN against the RFC 5769 samples and by fuzzing, replayed and foreign offers ignored, server and meeting point restarts, only the owner of a room can wait in it; the meeting point's tests also run against the Workers version in Cloudflare's runtime (`worker/test.sh`); `scripts/krait-e2e.sh`: two NAT routers |
| Passthrough, opt-in (`passthrough`): header-only encryption of TLS-after-handshake and QUIC short-header packets, Mamba and Cobra | `snakey/passthru`, `snakey/mamba`, `snakey/cobra` | unit tests: TLS state per connection (ClientHello never passes, earlier sequence numbers never pass, SYN resets, wrap), QUIC long headers / other ports / fragments / IPv6 extension headers stay whole; header and split authenticated; both protocols end to end with packets counted on the wire |
| Passes: short-lived access issued by an allowed device (`may_issue`, `pass_port`, `snakey pass issue|client`) | `snakey/pass`, `cmd/snakey` | unit tests (address pool, use window, lease, renew, cancel, keys of fixed devices, HTTP service); `scripts/pass-e2e.sh`: three namespaces, refused without `may_issue`, guest connects on each transport with a token, the guest reconnects with the same token inside the grace time, the token is dead once the guest is gone for longer, cancel cuts it off, another key with the same token is refused |
| Pairing by icons: the server shows 5 random icons out of 64, each in one of 5 colours (320^5, 41.6 bits), the person enters them on the device, SPAKE2 (RFC 9382, P-256) proves them over a hash-committed X25519 link and is tied to it, one guess per wait; then the device's keys and the invite cross over ChaCha20-Poly1305; with an older version on one side (told by the top bit of the X25519 keys, and by a first `colours` message each way where both set it) both show 7 icons from the link's key to compare (ZRTP/Matrix style), at the server only once the person chooses it; nearby list by mDNS (`_snakey-pair._tcp`, legacy unicast answers), QR line `snakey-pair:`; a second kind (`pair.Control`, `_snake-control._tcp`) that pairs a device to manage a computer and never meets the first; `snakey device pair`, `setup client` (Enter) | `snakey/pair`, `cmd/snakey/pair.go` | unit tests: the RFC's P-256 vectors, right and wrong icons, one guess per wait, proofs passed on by a relay or made by a false server are refused, old and new versions; same icons both sides, fresh icons each time, a relay in the middle gets different icons, a key that breaks its commitment is refused, a replayed or changed message is refused, the bit layout; mDNS answers (legacy id/question/TTL, QU, other services ignored) and a live announce/browse; CLI tests pair a wizard device end to end and refuse wrong icons or a no |

Not built: the HTTP/2 reach path (§4.3), racing and re-probing (§4.5), stream
mode (§5), 0-RTT on Viper (off by design, §6.6; Mamba has its own zero-RTT
first packet, §4.6).

The package layout differs a little from the proposal in §10: `transport` holds
the fast path and the fallback dialer, `tunnel` holds what both transports
share (session, device, router) rather than the CONNECT-IP wiring, and `tun` is
added for the operating system's interface.

Speed against WireGuard and OpenVPN on emulated links (delay, loss, speed
cap) is in [docs/BENCHMARK.md](docs/BENCHMARK.md), with how to repeat it.

---

## References

- [RFC 9484 — Proxying IP in HTTP (CONNECT-IP)][rfc9484]
- [RFC 9298 — Proxying UDP in HTTP (CONNECT-UDP)][rfc9298]
- [RFC 6455 — The WebSocket Protocol][rfc6455]
- [RFC 8999 — Version-Independent Properties of QUIC][rfc8999] ·
  [RFC 9000 — QUIC][rfc9000] · [RFC 3692 — experimental protocol numbers][rfc3692]
- [Cloudflare: WebSockets (all plans)][cf-ws] ·
  [Cloudflare: HTTP/2 to origin][cf-h2] ·
  [Cloudflare: network ports][cf-ports] ·
  [Cloudflare Tunnel concepts][cf-tunnel]
- [connect-ip-go][connectipgo] · [quic-go][quicgo] · [uTLS][utls] · [uquic][uquic]
- [Go 1.24 release notes — crypto/tls][go124]
- [Palo Alto: block QUIC / unsanctioned apps][pan-block] ·
  [Palo Alto: SSL Forward Proxy][pan-sslfp]
- [FortiGuard: Newly Registered / Newly Observed Domain][forti-nrd]
- [draft-ietf-ccwg-bbr][bbr] · [apernet/quic-go][apernet]
- Censorship research:
  [Wu 2023][wu2023] · [Xue 2024][xue2024] · [Zohaib 2025][zohaib2025]
- [WireGuard known limitations (no obfuscation, no TCP mode)][wg-lim]

[rfc9484]: https://www.rfc-editor.org/rfc/rfc9484.html
[rfc9298]: https://www.rfc-editor.org/rfc/rfc9298.html
[rfc6455]: https://www.rfc-editor.org/rfc/rfc6455.html
[rfc8999]: https://www.rfc-editor.org/rfc/rfc8999.html
[rfc9000]: https://www.rfc-editor.org/rfc/rfc9000.html
[rfc3692]: https://www.rfc-editor.org/rfc/rfc3692.html
[cf-ws]: https://developers.cloudflare.com/network/websockets/
[cf-h2]: https://developers.cloudflare.com/speed/optimization/protocol/http2-to-origin
[cf-ports]: https://developers.cloudflare.com/fundamentals/reference/network-ports/
[cf-tunnel]: https://developers.cloudflare.com/tunnel/concepts/
[connectipgo]: https://github.com/quic-go/connect-ip-go
[quicgo]: https://github.com/quic-go/quic-go
[utls]: https://github.com/refraction-networking/utls
[uquic]: https://github.com/refraction-networking/uquic
[go124]: https://go.dev/doc/go1.24
[pan-block]: https://docs.paloaltonetworks.com/best-practices/internet-gateway-best-practices/best-practice-internet-gateway-security-policy/define-the-initial-internet-gateway-security-policy/step-3-create-the-application-block-rules
[pan-sslfp]: https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-overview/ssl-forward-proxy
[forti-nrd]: https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-Newly-Registered-Domain-and-Newly-Observed/ta-p/250697
[bbr]: https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr
[apernet]: https://github.com/apernet/quic-go
[wu2023]: https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi
[xue2024]: https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting
[zohaib2025]: https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib
[wg-lim]: https://www.wireguard.com/known-limitations/
