# snakey protocol — design specification (draft)

Status: **draft for review**. This document records the agreed design before any
protocol code is written. Nothing here is implemented yet. Every external
technical claim is backed by a primary source, linked inline. Items that are
**not yet verified** are listed in [§13](#13-open-items-and-unverified-claims)
and must not be relied on until checked.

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
- **Fast path** — HTTP/3 / QUIC / UDP transport.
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
[`quic-go`][quicgo] (v0.66.0, requires Go 1.26).

### 4.2 Fast path — HTTP/3

- QUIC on UDP port 443, HTTP/3, Extended CONNECT (RFC 9484 §3).
- IP packets ride in **HTTP Datagrams / QUIC DATAGRAM frames** (unreliable), so
  a lost inner packet is not retransmitted by the tunnel — the inner protocol
  decides. RFC 9484 §10 recommends HTTP/3 precisely so the DATAGRAM frame can be
  used.

### 4.3 Reach path — HTTP/2 / HTTP/1.1 over TLS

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

This mode is **optional** and off by default. It is selected explicitly for a
CDN endpoint; it does not replace the direct fast path, which stays primary for
everyone not behind a CDN.

### 4.5 Path selection

On connect, the client attempts the fast path and the reach path and uses the
first that completes a tunnel (a "happy-eyeballs"-style race; exact timing is an
implementation detail of the library, to be tuned). If UDP 443 is blocked, the
fast path simply fails and the reach path is used. Re-probe for the fast path
periodically so a device that moved to a better network upgrades itself.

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

**Honest limits to resolve in design (see [§13](#13-open-items-and-unverified-claims)):**

- QUIC requires the server to answer the client's Initial packet to run the
  handshake, so a *literally* silent server is not possible at the QUIC layer.
  The realistic goal is that an unauthenticated peer sees only a normal TLS
  rejection (or is handed off to benign behaviour), never a snakey-specific
  signal. The exact mechanism must be verified against `quic-go`/`crypto/tls`
  before it is promised.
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
cannot read. The concrete inner construction (e.g. an inner TLS 1.3 session, or
a Noise handshake) is an open choice in [§13](#13-open-items-and-unverified-claims);
it must be a reviewed construction, not hand-rolled.

### 6.6 Session setup

- **0-RTT is off** at first. Every connect waits one round trip before data
  flows, which removes 0-RTT replay risk; a tunnel lives for hours, so one saved
  RTT matters little. QUIC connection migration keeps a session alive across
  network changes without a new handshake.

---

## 7. Traffic-shape hardening

- **Pad the start of each connection.** Random padding is applied to the first
  packets, where the tell-tale "handshake inside a tunnel" pattern sits
  ([Xue et al.][xue2024] show this region is what fingerprinting keys on). Small
  bandwidth cost, no added latency. Steady-state traffic is not reshaped (the
  same research finds padding alone has limited value, so paying for it
  everywhere is not worth the speed loss for this threat model).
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

- Target: **BBR** on the QUIC path (the client's answer), which generally does
  better than loss-based control on long or lossy links.
- Reality: `quic-go` v0.66.0 ships **only Reno**; its congestion package is
  internal, so BBR needs a fork or a pluggable-CC patch. Candidate bases to
  evaluate before writing our own: [`apernet/quic-go`][apernet] and other
  pluggable-CC forks; the reference algorithm is [draft-ietf-ccwg-bbr][bbr].
  Carrying a fork is a lasting maintenance cost and is taken on deliberately for
  the speed goal.
- **Nested congestion control:** RFC 9484 §10 notes proxied traffic meets at
  least two congestion controllers. The outer connection **MAY disable
  congestion control for packets that carry only QUIC DATAGRAM frames**; snakey
  should use this on the IP/datagram fast path to cut the double-control cost.

---

## 9. MTU

- If the tunnel carries IPv6, the tunnel link MTU must be **at least 1280
  bytes** (RFC 9484 §7.2).
- An IP packet that will not fit in a single QUIC DATAGRAM frame is **not** sent
  in a DATAGRAM capsule; it is dropped and an ICMP "Packet Too Big" is returned
  to the inner sender (RFC 9484 §10.1). `connect-ip-go` already builds these
  ICMP replies.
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

1. **Silent/undetectable server at the QUIC layer** — exact mechanism for
   giving an unauthenticated prober no snakey-specific signal must be verified
   against `quic-go` and `crypto/tls` behaviour (§6.4).
2. **Mutual TLS vs forced TLS inspection** — confirm, per target network, that
   the firewall bypasses rather than drops client-cert sessions; where it drops,
   snakey cannot pass and this must be stated to the user (§6.4).
3. **BBR for quic-go** — confirm a maintained pluggable-CC base exists and its
   licence/quality, before committing to a fork (§8).
4. **Stream mode UDP** — CONNECT-UDP (RFC 9298) support in the chosen libraries
   not yet checked (§5).
5. **0-RTT replay specifics** — RFC 9001 §9.2 wording not yet read in full
   (source page was truncated); not needed while 0-RTT is off, but required
   before it is ever enabled.
6. **Router reachability** — a home server needs inbound UDP+TCP 443; whether
   the router has a public IP (vs CGNAT) and whether 443 is free (router web UI
   / remote-access features may hold it) is unknown pending the user's answers.
7. **CDN mode inner channel** — the concrete inner construction (inner TLS 1.3
   vs a Noise handshake), how per-device auth maps onto it, and the WebSocket
   framing of IP packets are not yet designed (§4.4, §6.5).
8. **CDN terms / performance** — Cloudflare's idle-timeout value (keepalive
   interval) and whether the intended traffic volume fits Cloudflare's terms of
   service for the free proxy are unconfirmed (§4.4).
9. **Router CPU crypto** — whether the user's router CPU has hardware AES
   (affects whether AES-GCM or ChaCha20-Poly1305 is the faster cipher) is
   unknown pending the router model. Go has arm64 AES assembly but no 32-bit ARM
   AES assembly.

---

## References

- [RFC 9484 — Proxying IP in HTTP (CONNECT-IP)][rfc9484]
- [RFC 9298 — Proxying UDP in HTTP (CONNECT-UDP)][rfc9298]
- [RFC 6455 — The WebSocket Protocol][rfc6455]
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
