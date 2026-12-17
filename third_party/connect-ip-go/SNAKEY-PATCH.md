# connect-ip-go v0.8.0 with snakey's patch

This is connect-ip-go v0.8.0 (https://github.com/quic-go/connect-ip-go, tag
v0.8.0, commit 792d1202c4f6d662e9d704fe1eff8c5bf4b0bfc8, MIT licence, see
LICENSE) without its tests and README, with its imports of its own `qlog`
package pointed at this copy, and with these changes, marked `SNAKEY PATCH`
in the code:

- `Conn.ReadPackets(bufs, sizes)` reads one packet as `ReadPacket` does and
  then takes every packet that has already arrived, up to `len(bufs)`,
  without waiting (`conn.go`). It needs `ReceiveDatagramNow` of the patched
  quic-go next to this directory. Every packet gets the checks that
  `ReadPacket` makes (source, destination, protocol, IP header), and the
  outcome is the same: a packet that fails them is dropped, a datagram
  without a context ID ends the reading with an error, and a closed tunnel
  hands out nothing more. `ReadPacket`'s body moved into `readPacket` so
  that both hold the qlog writer for the whole call.
- A `Conn` writes at most one log line every 10 seconds about dropped
  packets in each direction, with the number of packets that went without
  a line (`dropLog` in `conn.go`). Stock connect-ip-go writes a line for
  every packet it drops. The peer decides how many packets are dropped on
  the way in (a wrong source address is enough), and any host that can
  send packets towards the tunnel decides it on the way out (a hop limit
  of 1 is enough: every traceroute does it), so either could fill the log
  of the other side, which on a router is kept in memory or on flash. The
  two directions are counted apart, so that one cannot hide the other,
  and a packet without a line costs one look at the clock and one counter.

Why: a reader that takes one packet per call wakes up and writes to the
tunnel device once per packet. With batches the device gets a burst in one
write, as it does from Mamba, Cobra and Boa.

The copy is part of the snakey module (it has no go.mod of its own), so a
program that imports snakey needs no extra line for it. `snakey_test.go`
holds the tests of the patch.

To move to a newer connect-ip-go: copy the non-test `.go` files and `qlog/`
over this directory, point the `qlog` imports here again, and apply the
`SNAKEY PATCH` parts of `conn.go` (the `ReceiveDatagramNow` line of the
`http3Stream` interface, `readPacket`, `ReadPackets`, and `dropLog` with
its three uses of `take` and `logDrop`).
