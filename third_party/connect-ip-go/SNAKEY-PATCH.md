# connect-ip-go v0.8.0 with snakey's patch

This is connect-ip-go v0.8.0 (https://github.com/quic-go/connect-ip-go, tag
v0.8.0, commit 792d1202c4f6d662e9d704fe1eff8c5bf4b0bfc8, MIT licence, see
LICENSE) without its tests and README, with its imports of its own `qlog`
package pointed at this copy, and with one addition, marked `SNAKEY PATCH`
in the code:

- `Conn.ReadPackets(bufs, sizes)` reads one packet as `ReadPacket` does and
  then takes every packet that has already arrived, up to `len(bufs)`,
  without waiting (`conn.go`). It needs `ReceiveDatagramNow` of the patched
  quic-go next to this directory. Every packet gets the checks that
  `ReadPacket` makes (source, destination, protocol, IP header), and the
  outcome is the same: a packet that fails them is dropped, a datagram
  without a context ID ends the reading with an error, and a closed tunnel
  hands out nothing more. `ReadPacket`'s body moved into `readPacket` so
  that both hold the qlog writer for the whole call. One thing differs: a
  packet dropped after the first of a batch is not written to the log
  (`ReadPacket` writes a line for every dropped packet).

Why: a reader that takes one packet per call wakes up and writes to the
tunnel device once per packet. With batches the device gets a burst in one
write, as it does from Mamba, Cobra and Boa.

The copy is part of the snakey module (it has no go.mod of its own), so a
program that imports snakey needs no extra line for it. `snakey_test.go`
holds the tests of the patch.

To move to a newer connect-ip-go: copy the non-test `.go` files and `qlog/`
over this directory, point the `qlog` imports here again, and apply the
`SNAKEY PATCH` parts of `conn.go` (the `ReceiveDatagramNow` line of the
`http3Stream` interface, `readPacket` and `ReadPackets`).
