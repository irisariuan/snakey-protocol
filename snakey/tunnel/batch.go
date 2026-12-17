package tunnel

import (
	"context"
	"fmt"
)

// BatchSize is the most packets moved in one batch.
const BatchSize = 128

// BatchSession is a Session that can move many packets per call. A
// transport that sends and receives packets in batches (Mamba, Cobra,
// Boa) implements it; Pump and Router use it when both ends support
// batches, because one system call per batch costs far less than one per
// packet.
type BatchSession interface {
	Session
	// ReadPackets reads at least one packet, and as many more as are
	// already waiting, into bufs, which must not be empty. sizes[i] is
	// set to the length of packet i. It returns how many packets were
	// read.
	ReadPackets(bufs [][]byte, sizes []int) (int, error)
	// WritePackets sends the packets in order. It may modify them.
	WritePackets(pkts [][]byte) error
}

// Answerer is a BatchSession that can answer a packet instead of
// carrying it, as Session.WritePacket does with the packet it returns.
// Viper is one: a packet too large for a QUIC datagram gets an ICMP
// "packet too large" back, without which the sender would never learn
// to send smaller ones.
type Answerer interface {
	// Answers returns the answers to the packets of the WritePackets
	// calls since it was last called. They belong on the device that
	// the packets came from. Call it from the goroutine that calls
	// WritePackets.
	Answers() [][]byte
}

// writeAnswers gives a session's answers to the last batch to the
// device.
func writeAnswers(dev Device, s BatchSession) {
	a, ok := s.(Answerer)
	if !ok {
		return
	}
	for _, p := range a.Answers() {
		dev.Write(p)
	}
}

// BatchDevice is a Device that can move many packets per call.
type BatchDevice interface {
	Device
	// ReadBatch reads at least one packet, and as many more as are
	// already waiting, into bufs, setting sizes like
	// BatchSession.ReadPackets.
	ReadBatch(bufs [][]byte, sizes []int) (int, error)
	// WriteBatch writes the packets in order.
	WriteBatch(pkts [][]byte) error
}

func newBufs(n, size int) ([][]byte, []int) {
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, size)
	}
	return bufs, make([]int, n)
}

// pumpBatches is Pump for a device and a session that both move batches.
func pumpBatches(ctx context.Context, cancel context.CancelCauseFunc, dev BatchDevice, s BatchSession, mtu int) {
	go func() {
		bufs, sizes := newBufs(BatchSize, MaxMTU+64)
		out := make([][]byte, 0, BatchSize)
		for {
			n, err := dev.ReadBatch(bufs, sizes)
			if err != nil {
				cancel(fmt.Errorf("device read: %w", err))
				return
			}
			out = out[:0]
			for i := range n {
				if sizes[i] > 0 && sizes[i] <= mtu {
					out = append(out, bufs[i][:sizes[i]])
				}
			}
			if len(out) == 0 {
				continue
			}
			if err := s.WritePackets(out); err != nil {
				cancel(fmt.Errorf("tunnel write: %w", err))
				return
			}
			writeAnswers(dev, s)
		}
	}()
	go func() {
		bufs, sizes := newBufs(BatchSize, MaxMTU+64)
		out := make([][]byte, 0, BatchSize)
		for {
			n, err := s.ReadPackets(bufs, sizes)
			if err != nil {
				cancel(fmt.Errorf("tunnel read: %w", err))
				return
			}
			out = out[:0]
			for i := range n {
				if sizes[i] > 0 {
					out = append(out, bufs[i][:sizes[i]])
				}
			}
			if len(out) == 0 {
				continue
			}
			if err := dev.WriteBatch(out); err != nil {
				cancel(fmt.Errorf("device write: %w", err))
				return
			}
		}
	}()
}
