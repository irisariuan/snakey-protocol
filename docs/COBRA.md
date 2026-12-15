# Cobra: snakey over plain TCP

Cobra is for networks that block UDP, where Mamba and Viper cannot run. It
keeps what makes Mamba fast (one handshake round trip, data in the first
message, one thin encryption layer) and works around the main weakness of a
tunnel over TCP, head-of-line blocking, with several TCP connections at once.

Config name `cobra`. Code: `snakey/cobra`.

## Compared with Boa, the other TCP protocol

```
Boa:   TCP ▸ TLS ▸ HTTP upgrade ▸ WebSocket (client bytes XOR-masked) ▸ inner TLS 1.3 ▸ packet
Cobra: TCP ▸ Noise transport frames (like Mamba) ▸ packet
```

| | Boa | Cobra |
|---|---|---|
| Encryption layers | 2 (outer TLS, inner TLS) | 1 |
| Per packet, on top of TCP | about 51 to 55 bytes | 18 bytes |
| Round trips before the first packet | TCP, TLS, WebSocket upgrade, inner TLS | TCP, then the first packet rides in message 1 |
| TCP connections per session | 1 | 4 by default (1 to 16) |
| Through an HTTP CDN | yes | no (it is not HTTP) |
| To strangers | an empty web server | silent: reads and ignores, hangs up after 10 to 20 s |
| Keys | the device's TLS key | the Mamba keys |

Boa stays the protocol for hiding the server behind a CDN. Cobra is the
fast way through a network that lets only TCP out.

## Head-of-line blocking, and what Cobra does about it

TCP delivers bytes in order. When one segment is lost, everything behind it
waits until the resend arrives, about one round trip. In a tunnel over a
single TCP connection that stalls every flow inside it, not only the one
whose packet was lost; and the inner TCP connections back off on top
(TCP over TCP).

Cobra spreads a session over several TCP connections, its **lanes**. Every
flow (same addresses, protocol and ports, in either direction) sticks to
one lane, so its packets stay in order, and a loss on one lane stalls only
the flows on that lane. One single big download still sits on one lane.

Two more measures keep queues short, so a stalled lane does not build up
seconds of delay:

- `TCP_NOTSENT_LOWAT` of 128 KiB on each lane (Linux and macOS), so the
  kernel holds little unsent data;
- a queue of 256 packets per lane in Cobra itself, which **drops** new
  packets when full, as a router queue would; the senders inside the tunnel
  see the loss and slow down.

The congestion control of the lanes is the kernel's: Cobra cannot use the
userspace BBR that Viper has, since that lives inside quic-go. Where the
kernel offers BBR, `cobra_congestion` (server) and `congestion` (client)
ask for it. The Asuswrt-Merlin router kernels have only CUBIC: every
`config_base` in Merlin's tree has `CONFIG_DEFAULT_TCP_CONG="cubic"` and no
`CONFIG_TCP_CONG_BBR` (checked at commit 3a50f19).

## Wire format

Handshake on the first connection (lane 0), Noise
`Noise_IK_25519_ChaChaPoly_BLAKE2s` with prologue `snakey-cobra/1`:

```
client -> server  e (32) | len (2, masked) | rest of Noise message 1 | mac1 (16)
server -> client  e (32) | len (2, masked) | rest of Noise message 2 | mac1 (16)
```

- The length mask is BLAKE2s keyed with the receiver's mac1 key over
  `"len" | e`, so there is no readable length field.
- mac1 is BLAKE2s-128 keyed by a hash of the receiver's public key, as in
  WireGuard and Mamba: a server does no Diffie-Hellman for a message without
  a valid one, and answers nothing.
- Message 1's payload: version (1) | timestamp (8) | lanes wanted (1) | the
  first IP packet. Replays are refused like in Mamba (timestamp newer than
  the device's last, first packet only if within a minute of the server's
  clock).
- Message 2's payload: lane secret (32) | lanes granted (1) | session
  parameters (JSON). The lane secret is fresh per session and forward
  secret (it is sent after both Diffie-Hellman steps with the server's
  ephemeral key).

Other lanes start with a 16-byte **join token**:
`BLAKE2s(key = lane secret, "cobra join" | lane | generation | 0)`, first 16
bytes. The server accepts generations from the oldest unused one up to 16
ahead, each once, and answers a join with an empty frame; the client sends
on a lane only after that answer. A broken lane is joined again with a
newer generation, so a recorded join cannot be replayed.

Then each direction of each lane is a stream of frames:

```
len (2, XOR ChaCha20 keystream) | ChaCha20-Poly1305(payload) (len bytes, tag included)
```

The nonce is the frame's number on that lane and direction (TCP keeps the
order, so it is not sent). Each lane, generation and direction has its own
data key and length key, `BLAKE2s(key = lane secret, label | lane | gen |
direction)`, so no nonce repeats under a key. A payload is an IP packet, an
empty keepalive (every 10 s of silence; a lane silent for 25 s is closed),
or a control message starting with byte 0 (only goodbye, the single byte 0).

A client with no lane up for 6 s gives the session up and runs a new
handshake: a server that restarted no longer knows its join tokens.

## Passthrough (opt-in)

With `passthrough` on, a side encrypts only the IP and TCP/UDP headers of
packets whose payload is already encrypted end to end, and sends the payload
as it is. Off by default; see `snakey/passthru` for exactly which packets
qualify (TLS after its handshake, QUIC short-header packets on port 443)
and what it gives up (the payload bytes look the same inside and after the
tunnel, and only the application checks them). A passthrough frame has the
top bit of its length set:

```
len | 0x8000 (2, masked) | split (1) | ChaCha20-Poly1305(first split bytes) | rest, as it is
```

Every Cobra peer understands these frames, so no negotiation is needed.
Mamba has the same option (the top bit of its counter field, see
[MAMBA.md](MAMBA.md) and `snakey/mamba/wire.go`); there the server announces
it in the session parameters and the client confirms after each handshake.

Measured cost of the AEAD alone (Go `chacha20poly1305`, one 1400-byte
packet, x86): full 772 ns; 52 header bytes sealed with the rest as
additional data 601 ns; 52 header bytes only (what passthrough does)
186 ns.

## Not done

- Passes (`snakey pass`) do not carry Cobra yet.
- Not run on a router, macOS, Windows, iOS or Android.
- No end-to-end measurement of passthrough (iperf3's payload is not TLS).
- No security review.
