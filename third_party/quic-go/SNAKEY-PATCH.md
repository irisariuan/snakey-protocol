# quic-go v0.67.0 with snakey's patches

This is quic-go v0.67.0 (https://github.com/quic-go/quic-go, tag v0.67.0,
commit a5535ff8c5dc8ebbd030f62134720f7cbab85353, MIT licence, see LICENSE)
with its tests and examples removed and these changes, marked `SNAKEY PATCH`
in the code:

- `Config.SnakeyCongestionControl` picks the controller for one connection:
  `""` (what `Config.CongestionControl`, quic-go's own setting since v0.67.0,
  says), `"none"` (no congestion control,
  `internal/congestion/unlimited.go`) or `"bbr"`. Unknown values are refused.
  Files: `interface.go`, `config.go`, `connection.go`,
  `internal/ackhandler/sent_packet_handler.go`.
- `internal/congestion/bbr`: BBR version 1 from Hysteria
  (https://github.com/apernet/hysteria, `core/internal/congestion/bbr` and
  `common/pacer.go`, MIT licence, see `LICENSE-hysteria` there), with imports
  changed to quic-go's internal types (`ccapi/`), `golang.org/x/exp` replaced
  by the standard library, the debug variable renamed `SNAKEY_BBR_DEBUG`, and
  an adapter (`sender.go`) to quic-go v0.67.0's controller interface. If quic-go
  lowers the datagram size (the 1200-byte fallback after a failed first
  write), the adapter starts BBR again at the smaller size, because that BBR
  refuses a decrease.
- `internal/congestion.SendAlgorithmEx`: a controller can get the bytes in
  flight when a packet is sent and every ACK or loss as one batch, which BBR
  needs. Taken from apernet/quic-go (commit 08fa30b2, "custom congestion
  control interface") and fitted to v0.67.0.
- `http3/conn.go`: the error for a datagram whose quarter stream ID is too
  large names that ID. Upstream wraps `err` there with `%w`, but `err` is
  always nil at that point, so the debug log read
  `invalid quarter stream id: %!w(<nil>)`. Still so on upstream master
  (checked 2026-12-17, commit 9e5983c).

- A received datagram waits for its reader in a queue of 512 per HTTP/3
  stream instead of 32 (`http3/state_tracking_stream.go`,
  `streamDatagramQueueLen`), and the queue lets go of a datagram once it has
  handed it out. A datagram that finds the queue full is dropped. With 32,
  a burst of more than 32 packets that reached the stream faster than the
  tunnel wrote them to its device lost packets: the TCP connections inside
  saw loss on a clean link and slowed down (346 Mbit/s where WireGuard
  carried 1366 on the same machine; about 660 with the longer queue), and a
  busy machine lost packets that the link had delivered.

  512 is a budget, not a measured optimum: at the default tunnel MTU of 1280
  it is about 0.66 MB of packets per stream, or the packets of 8 ms at
  650 Mbit/s and of 52 ms at 100 Mbit/s when the reader stands still.
  Memory: quic-go gives every request stream a peer opens such a queue, from
  before its request is read. snakey therefore allows 4 request streams per
  connection (`MaxIncomingStreams` in `snakey/transport/fast.go`; quic-go's
  default is 100) and sets a timeout for reading the request, which bounds
  the datagrams one connection can make the other side hold at about 3.8 MB
  (4 stream queues and the connection's queue, 512 each, of up to 1.5 KB
  per datagram). A program that uses this quic-go for HTTP datagrams with
  other settings has to do the same sum.
- The connection's own queue in front of those (`datagram_queue.go`,
  `maxDatagramRcvQueueLen`) holds 512 datagrams instead of 128, and lets go
  of a datagram once it has handed it out. http3 empties it into the stream
  queues from one goroutine; on a machine short of CPU that goroutine falls
  behind, and with 128 the burst was then dropped here instead. Measured
  with snake-core's `TestImportAndCarry/quic` (a 1 MB TCP echo through
  Viper) on 4 cores with 6 busy loops and `GOMAXPROCS=2`, 30 runs: with the
  stream queue at 512 and this one at 128, about 1000 datagrams were
  dropped here and the slowest run took 19 s (a 1 MB echo takes 0.05 s);
  with both at 512, none were dropped. That stall is what failed the test
  on macOS CI (30 s).

- Packets of one size leave in one system call (`connection.go`,
  `sendPacketsWithGSO`; Linux only, where quic-go uses UDP segmentation
  offload). Stock quic-go joins only full-size packets. A packet that
  carries one DATAGRAM frame is as large as the IP packet inside plus a
  fixed overhead, which is a little under full size, so every tunnelled
  packet cost one `sendmsg`. Now a send holds packets of whatever size the
  first one has; a smaller packet may end it (the kernel allows a short last
  packet), and a larger one starts the next send. Three limits keep this
  safe:
  - at most 64 packets per send (`maxGSOSegments`): Linux refuses more with
    EINVAL, which would end the connection (`UDP_MAX_SEGMENTS` in
    `include/linux/udp.h` is 64 up to Linux 6.8 and 128 from 6.9;
    `udp_send_skb` in `net/ipv4/udp.c` makes the check). Stock quic-go never
    came near it, because 20 KiB of full-size packets are 16 or 17;
  - a send that is cut short by a larger packet needs two places in the send
    queue (the packets before it, and the buffer it starts), and `Send` on a
    full queue panics. Packets below full size are therefore only joined
    while the queue has two free places (`sendQueue.CanTakeTwo`,
    `send_queue.go`); with one free place they go out one per send as before;
  - the send says how large its packets are (`segSize`), where stock quic-go
    always said "full size". The fallback for a network card without
    segmentation offload (`sconn.Write`, `send_conn.go`) cuts the buffer at
    that size, so it stays right.

  `snakey_gso_test.go` tests this function alone with a fake packer and send
  queue (run it with `go test .` in this directory; `go test ./...` at the
  top of the repository does not reach into this module).
- `Stream.ReceiveDatagramNow` and `RequestStream.ReceiveDatagramNow`
  (`http3/stream.go`, `http3/state_tracking_stream.go`) return a datagram
  that already waits, without blocking. `third_party/connect-ip-go` uses it
  to hand a whole burst to its reader in one call.

Why (congestion control): snakey carries IP packets in QUIC DATAGRAM frames.
The TCP connections inside the tunnel already run their own congestion
control. Stock quic-go puts every DATAGRAM frame under its own Reno controller
as well, and on a link with random loss Reno cuts its window to 70% on every
lost packet, so the tunnel ran at a fraction of the link (2.8 Mbit/s on a 50
Mbit/s link with 60 ms RTT and 1% loss, against 39 Mbit/s for WireGuard). RFC
9484 Section 10 allows the outer connection to skip congestion control for
packets that carry only DATAGRAM frames. With this patch the same link gives
40 Mbit/s. See `docs/BENCHMARK.md` in the snakey repository.

snakey's go.mod points `github.com/quic-go/quic-go` here with a `replace`
line. Go applies `replace` only in the main module, so a program that imports
the snakey library needs the same line in its own go.mod, or it fails to
build with "unknown field SnakeyCongestionControl".
