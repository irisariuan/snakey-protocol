package main

import (
	"context"
	"io"
	"sync"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// heldDevice lets one interface outlive the sessions that use it. A single
// reader takes packets off the interface for as long as it exists. A
// session gets a view of it; while no view is reading, packets are thrown
// away, which is what makes a held interface a kill switch.
type heldDevice struct {
	dev  tunnel.Device
	pkts chan []byte
	pool sync.Pool
}

func hold(dev tunnel.Device) *heldDevice {
	h := &heldDevice{dev: dev, pkts: make(chan []byte, 256)}
	h.pool.New = func() any { return make([]byte, tunnel.MaxMTU+64) }
	go func() {
		defer close(h.pkts)
		for {
			buf := h.pool.Get().([]byte)
			n, err := dev.Read(buf[:cap(buf)])
			if err != nil {
				return
			}
			select {
			case h.pkts <- buf[:n]:
			default:
				// Nobody is taking packets: no session, or a
				// session slower than the sender. Drop.
				h.pool.Put(buf)
			}
		}
	}()
	return h
}

// view returns the device as one session sees it. Packets that queued up
// before the session existed are discarded first: they belong to a tunnel
// that is gone.
func (h *heldDevice) view(ctx context.Context) tunnel.Device {
	for {
		select {
		case p, ok := <-h.pkts:
			if ok {
				h.pool.Put(p)
				continue
			}
		default:
		}
		return &deviceView{h: h, ctx: ctx}
	}
}

type deviceView struct {
	h   *heldDevice
	ctx context.Context
}

func (v *deviceView) Read(b []byte) (int, error) {
	select {
	case p, ok := <-v.h.pkts:
		if !ok {
			return 0, io.EOF
		}
		n := copy(b, p)
		v.h.pool.Put(p)
		return n, nil
	case <-v.ctx.Done():
		return 0, v.ctx.Err()
	}
}

func (v *deviceView) Write(b []byte) (int, error) { return v.h.dev.Write(b) }

// Close does nothing: the interface belongs to the runner.
func (v *deviceView) Close() error { return nil }
