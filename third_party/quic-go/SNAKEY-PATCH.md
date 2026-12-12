# quic-go v0.66.0 with one snakey patch

This is quic-go v0.66.0 (https://github.com/quic-go/quic-go, tag v0.66.0,
commit d08d86670a1b480bb81a216fb59f6a2b23e8d444, MIT licence, see LICENSE)
with its tests and examples removed and one change, marked `SNAKEY PATCH` in
the code:

- `Config.DisableCongestionControl` turns congestion control off for one
  connection (`internal/congestion/unlimited.go`, `interface.go`,
  `config.go`, `connection.go`, `internal/ackhandler/sent_packet_handler.go`).

Why: snakey carries IP packets in QUIC DATAGRAM frames. The TCP connections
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
build with "unknown field DisableCongestionControl".
