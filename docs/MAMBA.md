# Mamba

Mamba is snakey's plain-UDP protocol, and the fastest of the five. It has four
goals: authorization in the first packet (no extra round trip), data in that same
packet, a key pair of its own for every device, and the smallest possible header.

Config name `mamba`. Code: `snakey/mamba`. To set it up, see [USAGE.md](USAGE.md).

## How it compares with what exists

- **WireGuard** authenticates in its first packet with public keys
  (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`), but that packet carries no
  data: "the initiator may then send encrypted session packets" only after
  the response ([wireguard.com/protocol](https://www.wireguard.com/protocol/)).
- **Viper** (snakey's HTTP/3 path) has a knock in the first packet, but the
  knock is a shared secret, and data waits for the TLS handshake and the
  CONNECT-IP request.
- **The Noise framework** allows exactly this: in a pattern where
  the initiator already knows the responder's static key (`IK`), the first
  message's payload is encrypted ("zero-RTT encryption"; [noise.md
  §7.7](https://noiseprotocol.org/noise.html), payload security properties:
  source 1, destination 2).

So Mamba is Noise `IK` with the first IP packet inside message 1, which no
deployed protocol that we found does.

## Handshake

`Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `snakey-mamba/1`, implemented by
[github.com/flynn/noise](https://github.com/flynn/noise) v1.1.0.

```
client -> server  msg1 = e (32) | s (32+16) | payload (9 + packet, +16) | mac1 (16)
                  payload = version (1) | timestamp (8, Unix ns) | first IP packet [+ padding]
server -> client  msg2 = e (32) | payload (params JSON, +16) | mac1 (16)
```

- Each device and the server have an X25519 key pair used only for Mamba
  (separate from the TLS keys Viper and Boa use). The server learns which
  device is calling from the static key inside message 1.
- **mac1**, as in WireGuard: keyed BLAKE2s-128 over the message, keyed by
  BLAKE2s-256("snakey-mamba mac1" ‖ receiver's public key). A server checks it
  before any public-key work and drops packets without it.
- **Silent server:** no answer to anything that does not check out: bad
  mac1, unknown device key, replayed timestamp. Tested in
  `TestServerIsSilentToStrangers` and in `scripts/e2e.sh` with random probes.
- **Replay:** message 1 must carry a timestamp newer than the last one from
  that device (WireGuard's rule), so a recorded message 1 is refused while the
  server runs. A server forgets timestamps when it restarts, so the IP packet
  inside message 1 is passed on only if the timestamp is within a minute of
  the server's clock; an older message 1 still starts a session (a device
  with a wrong clock can still connect) but its packet is dropped. Every
  retry of message 1 carries the same packet, so a packet equal to the last
  one passed on, in a message 1 less than 3 s newer than the one before (one
  lost try allowed), is a retry's copy and is dropped too.
- A message 1 that arrives after the device already finished with another
  try changes nothing until the device uses its keys: what the device said
  it understands (passthrough) and which updates it confirmed stay as they
  were.
- **What zero-RTT costs** (Noise's own terms): the first packet has no
  forward secrecy against a later theft of the *server's* Mamba private key,
  and it is open to key-compromise impersonation if the *server's* key is
  stolen. Everything after message 2 has full forward secrecy. WireGuard
  avoids this by sending no data in its first message.
- Message 2 carries the session parameters (addresses, routes, DNS, MTU),
  plus `MambaSession` (a random name for the server session's numbering of
  updates) and `MambaRev` (the newest update those parameters carry). A
  device that already took a newer update in the same numbering keeps it;
  updates up to `MambaRev` count as done. A new name (the server restarted
  or replaced the session) starts the numbering over, and so does a message
  2 with no name after one with a name (an older server build). Devices from before these fields ignore them, and a
  server from before them sends none, so either side may be older.
- The client retries message 1 every second, with a fresh one each time,
  and takes the answer to either of its last two tries. When the round trip
  is longer than that second, the server answers both and cannot know which
  answer the client took until its first packet arrives: until then a new
  session sends each packet under both tries' keys, and the client opens
  the copy it has keys for.
  A message 1 that would not fit a 1500-byte path keeps its packet back and
  sends it right after message 2.

## Data packets

```
counter (4) | ChaCha20-Poly1305( IP packet [+ padding] ) | tag (16)
```

20 bytes per packet. What was left out, and why it is safe:

| WireGuard has | Mamba | How Mamba does without it |
|---|---|---|
| type (1) + reserved (3) | nothing | handshake messages are told apart by their mac1, data by decrypting |
| receiver index (4) | nothing | the server finds the session by source address; a packet from a new address is tried against the keys whose counter it could be (roaming, at most 8 decryptions) |
| 64-bit counter (8) | low 32 bits (4) | the full counter is rebuilt like a QUIC packet number ([RFC 9000 Appendix A.3](https://www.rfc-editor.org/rfc/rfc9000.html#name-sample-packet-number-decodi)) and used as the nonce; works while reordering stays under 2³¹ packets |
| padding to 16 bytes | none (optional shaping at the start) | IP packets carry their own length, so padding is cut off by the receiver |

- Replay window: 1,984 packets.
- Keys are renewed every 120 s (WireGuard's Rekey-After-Time). The server
  keeps sending on the old keys until the client proves it has the new ones,
  so a lost message 2 does not cut the tunnel.
- A client sends an empty packet (20 bytes) after 25 s of silence, over
  Krait after 10 s. A server answers any packet with an empty one when it has sent nothing
  for 1 s, so a device that only uploads still hears from it.
- A client that has sent for 3 s without hearing anything back runs a new
  handshake on the same socket: the server restarted or lost the session (a
  NAT mapping changed). That takes one round trip, so the tunnel is back
  within about 1 to 4 s. The server still never answers what it cannot
  authenticate. A client gives up after 35 s without hearing from the server;
  a server drops a session after 60 s.
- A client that closes sends a goodbye twice: a data packet whose plaintext
  is the single byte 0 (21 bytes). The server ends the session at once.
- The first 32 packets are padded to random lengths when shaping is on
  (padding sits inside the encryption, so it costs no header).

## Speed

How the implementation keeps up with the network (none of this changes the
wire format):

- Packets move in batches: up to 128 per `recvmmsg`/`sendmmsg` system call
  on Linux, and batches from the TUN interface pass straight through.
- Encryption and decryption of a batch run on several CPU cores; counters
  are taken and checked in order first, so packets leave and arrive in
  order.
- On Linux the kernel joins datagrams of one size into one large send (UDP
  GSO) and hands received runs over in one piece (UDP GRO), as wireguard-go
  does. On by default where the kernel supports it; it turns itself off when
  the network card refuses (EIO). `mamba_no_offload` (server) and
  `"no_offload": true` (client `mamba` block) turn it off.
- Socket buffers are 7 MiB, like wireguard-go's.

Measured on one machine (see [BENCHMARK.md](BENCHMARK.md)): about 2,000
Mbit/s each way on a clean link, 26 to 44% above wireguard-go, with lower
delay under load.

## Size comparison

Bytes the protocol adds to one tunnelled IP packet, inside UDP (or TCP). Add
28 bytes for IPv4 + UDP (48 for IPv6 + UDP) to every UDP protocol, and 40+
for IPv4 + TCP to Boa.

| Protocol | Header | Tag | Total | Notes |
|---|---|---|---|---|
| **Mamba** | 4 | 16 | **20** | both directions; measured 20.0 |
| WireGuard | 16 | 16 | 32 | plus 0 to 15 bytes of padding to a multiple of 16 |
| Viper, device to server | 1 flags + 4 conn ID + 2 packet number + 1 frame type + 1 quarter stream ID + 1 context ID = 10 | 16 | 26 | measured about 48 per packet averaged over 200 packets, because ACKs and other frames ride along |
| Viper, server to device | 1 + 20 conn ID (the knock token) + 2 + 1 + 1 + 1 = 26 | 16 | 42 | measured 42.6 |
| Boa, device to server | outer TLS record 5+1 + WebSocket 2+2+4 (mask) + inner TLS 5+1 + snakey frame 3 = 23 | 16 + 16 | 55 | over TCP, so lost packets stall the ones behind |
| Boa, server to device | same without the 4-byte mask = 19 | 16 + 16 | 51 | |

Sources: WireGuard message layout from
[wireguard.com/protocol](https://www.wireguard.com/protocol/); QUIC short
header ([RFC 9000 §17.3](https://www.rfc-editor.org/rfc/rfc9000.html#name-1-rtt-packet)),
DATAGRAM frame type 0x31 ([RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html));
quic-go uses 4-byte server connection IDs (`DefaultConnectionIDLength`), 2-byte
packet numbers until 2¹⁵ packets are unacknowledged
(`PacketNumberLengthForHeader`), and drops the length of the last DATAGRAM in
a packet (`packet_packer.go`); HTTP Datagram = Quarter Stream ID + payload
([RFC 9297 §2.1](https://www.rfc-editor.org/rfc/rfc9297.html)) and CONNECT-IP
puts Context ID 0 in front of the packet ([RFC 9484
§6](https://www.rfc-editor.org/rfc/rfc9484.html)); TLS 1.3 record = 5-byte
header + content type byte + tag ([RFC 8446
§5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2)); WebSocket
frame header ([RFC 6455 §5.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2)).
"Measured" numbers came from counting bytes through a UDP relay in a test.

Getting connected, measured the same way (TLS certificates are Ed25519, so
small):

| Protocol | Round trips before the first data | Bytes, both ways |
|---|---|---|
| **Mamba** | **0** (data is in message 1) | 121 + early packet up, 169 down (with a short route list), + 20 to confirm |
| WireGuard | 1 | 148 up, 92 down |
| Viper | 2 (QUIC + TLS, then CONNECT-IP) | 4,334 up in 7 packets, 2,518 down in 6 (QUIC pads its first packets to 1,200 bytes, RFC 9000 §14.1) |
| Boa | 4+ (TCP, TLS, WebSocket, inner TLS) | not measured |

Viper also sends ACKs: carrying 200 packets of 1,000 bytes to the device cost
100 ACK packets (2,905 bytes) back. Mamba and WireGuard send none.

## What Mamba does not have (yet)

- No cookie reply under load (WireGuard's mac2). A flood of valid-looking
  message 1s needs the server's public key, which is in the invite.
- No traffic disguise: Mamba has no fixed bytes (unlike WireGuard's type
  byte), but its fixed-size message 1 (121 bytes plus the packet) and the
  timing can still be recognised. Viper and Boa are the ones built to blend in.
- No session index, so a packet from an unknown address (roaming) has to
  be matched to its session. The server first checks the packet's counter
  against each key set (within the replay window, or at most 2^20 past
  the newest one seen; no cryptography), then decrypts with at most 8 of
  the closest fits, those just past their newest counter first.
  A random packet fits about one key set in 2000. Checking the counters
  still reads every session's keys, so the cost of such a packet grows
  with the number of sessions (about 8 ns per session on a 2.3 GHz x86
  core; `BenchmarkRoamJunk`), but the decryptions do not.
- IPv6 underneath not tested (the test machine has no IPv6). No security
  review.

## Passthrough (opt-in)

With `"passthrough": true` (server config, device config, or both) Mamba
encrypts only the IP and TCP/UDP headers of packets whose payload is already
encrypted end to end (TLS after its handshake, QUIC short-header packets on
port 443; `snakey/passthru` has the exact rules and what this gives up). The
top bit of the counter field marks such a packet:

```
counter | 0x80000000 (4) | split (1) | ChaCha20-Poly1305(first split bytes) | tag (16) | rest of the IP packet, as it is
```

21 bytes per packet instead of 20. The counter field and split are
authenticated; the rest is not checked by Mamba. Counters are now rebuilt
from 31 bits. A server announces that it understands these packets in its
session parameters (`Passthrough`), and a client that understands them says
so after every handshake with the control message `0x00 'p'`, so neither
side sends one to an older peer.
