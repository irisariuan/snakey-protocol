# quic-go v0.66.0 with snakey's patches

This is quic-go v0.66.0 (https://github.com/quic-go/quic-go, tag v0.66.0,
commit d08d86670a1b480bb81a216fb59f6a2b23e8d444, MIT licence, see LICENSE)
with its tests and examples removed and these changes, marked `SNAKEY PATCH`
in the code:

- `Config.CongestionControl` picks the controller for one connection: `""` or
  `"reno"` (quic-go's default), `"none"` (no congestion control,
  `internal/congestion/unlimited.go`) or `"bbr"`. Unknown values are refused.
  Files: `interface.go`, `config.go`, `connection.go`,
  `internal/ackhandler/sent_packet_handler.go`.
- `internal/congestion/bbr`: BBR version 1 from Hysteria
  (https://github.com/apernet/hysteria, `core/internal/congestion/bbr` and
  `common/pacer.go`, MIT licence, see `LICENSE-hysteria` there), with imports
  changed to quic-go's internal types (`ccapi/`), `golang.org/x/exp` replaced
  by the standard library, the debug variable renamed `SNAKEY_BBR_DEBUG`, and
  an adapter (`sender.go`) to quic-go v0.66.0's controller interface. If quic-go
  lowers the datagram size (the 1200-byte fallback after a failed first
  write), the adapter starts BBR again at the smaller size, because that BBR
  refuses a decrease.
- `internal/congestion.SendAlgorithmEx`: a controller can get the bytes in
  flight when a packet is sent and every ACK or loss as one batch, which BBR
  needs. Taken from apernet/quic-go (commit 08fa30b2, "custom congestion
  control interface") and fitted to v0.66.0.

- Received datagrams wait in longer queues: 512 instead of 128 per
  connection (`datagram_queue.go`, `maxDatagramRcvQueueLen`) and 512 instead
  of 32 per HTTP/3 stream (`http3/state_tracking_stream.go`,
  `streamDatagramQueueLen`). A datagram that finds its queue full is dropped.
  With 32, every burst that reached the stream faster than the tunnel wrote
  packets to its device lost packets: the TCP connections inside saw loss on
  a clean link and slowed down (346 Mbit/s where WireGuard carried 1366 on
  the same machine; 660 with the longer queues), and a busy machine lost
  packets that the link had delivered (`TestFastPathKeepsRateUnderLoss`
  failed now and then). 512 is the length of snakey's own per-session queue
  (`tunnel.QueueLen`).

Why (congestion control): snakey carries IP packets in QUIC DATAGRAM frames. The TCP connections
inside the tunnel already run their own congestion control. Stock quic-go
puts every DATAGRAM frame under its own Reno controller as well, and on a
link with random loss Reno cuts its window to 70% on every lost packet, so the
tunnel ran at a fraction of the link (2.8 Mbit/s on a 50 Mbit/s link with
60 ms RTT and 1% loss, against 39 Mbit/s for WireGuard). RFC 9484 Section 10
allows the outer connection to skip congestion control for packets that carry
only DATAGRAM frames. With this patch the same link gives 40 Mbit/s. See
`docs/BENCHMARK.md` in the snakey repository.

snakey's go.mod points `github.com/quic-go/quic-go` here with a `replace`
line. Go applies `replace` only in the main module, so a program that imports
the snakey library needs the same line in its own go.mod, or it fails to
build with "unknown field CongestionControl".
