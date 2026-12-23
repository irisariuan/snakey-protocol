package tunnel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
)

// QueueLen is how many packets may wait for one session. Each session
// sends from its own queue, so a session whose transport stalls (a
// WebSocket behind a slow CDN link blocks for up to a minute) only loses
// its own packets when its queue is full; the other sessions go on.
const QueueLen = 512

// Router is the server's data path. It owns the server's device, keeps one
// session per client address, sends packets read from the device to the
// session that owns the destination address, and writes packets received
// from sessions to the device.
//
// A packet from a session is accepted only if its source address belongs to
// that session, so one device cannot send as another.
type Router struct {
	// Onward, if set, is given each batch of packets from a session
	// before they go to the device. It keeps those it sends elsewhere
	// (package hop: to a next server) and returns the others; it may
	// reuse the slice. Set it before the first Serve.
	Onward func(pkts [][]byte) [][]byte

	dev Device
	log *slog.Logger

	mu       sync.RWMutex
	sessions map[netip.Addr]*queued

	bufs    sync.Pool
	dropped atomic.Uint64
}

// queued is a session with its send queue.
type queued struct {
	s    Session
	mtu  int // never changes during a session
	q    chan []byte
	done chan struct{}
}

// NewRouter returns a router for dev.
func NewRouter(dev Device, log *slog.Logger) *Router {
	if log == nil {
		log = slog.Default()
	}
	r := &Router{dev: dev, log: log, sessions: make(map[netip.Addr]*queued)}
	r.bufs.New = func() any { return make([]byte, MaxMTU+64) }
	return r
}

// Serve attaches a session and blocks, forwarding its packets, until the
// session ends. If the device connects twice, the new session replaces the
// old one, which is closed: that is what a device moving between networks
// or transports looks like.
func (r *Router) Serve(s Session) error {
	addrs := s.Params().Addresses
	if len(addrs) == 0 {
		return errors.New("tunnel: session has no addresses")
	}
	qs := &queued{s: s, mtu: mtuOf(s), q: make(chan []byte, QueueLen), done: make(chan struct{})}
	var old []Session
	r.mu.Lock()
	for _, p := range addrs {
		a := p.Addr().Unmap()
		if prev, ok := r.sessions[a]; ok && prev.s != s {
			old = append(old, prev.s)
		}
		r.sessions[a] = qs
	}
	r.mu.Unlock()
	for _, o := range old {
		o.Close()
	}
	go r.send(qs)
	defer func() {
		r.mu.Lock()
		for _, p := range addrs {
			a := p.Addr().Unmap()
			if r.sessions[a] == qs {
				delete(r.sessions, a)
			}
		}
		r.mu.Unlock()
		// The queue is not closed: Run may still hold qs and send to it.
		// send stops on done, and leftover buffers are dropped.
		close(qs.done)
		s.Close()
	}()

	if bs, ok := s.(BatchSession); ok {
		if bd, ok := r.dev.(BatchDevice); ok {
			return r.serveBatches(bs, bd, addrs)
		}
	}
	buf := make([]byte, MaxMTU+64)
	one := make([][]byte, 1)
	for {
		n, err := s.ReadPacket(buf)
		if err != nil {
			return err
		}
		src, _, ok := Addrs(buf[:n])
		if !ok || !owns(addrs, src) {
			continue
		}
		if r.Onward != nil {
			one[0] = buf[:n]
			if len(r.Onward(one)) == 0 {
				continue
			}
		}
		if _, err := r.dev.Write(buf[:n]); err != nil {
			return fmt.Errorf("tunnel: device write: %w", err)
		}
	}
}

// serveBatches is the receiving half of Serve for a session and a device
// that both move batches.
func (r *Router) serveBatches(s BatchSession, dev BatchDevice, addrs []netip.Prefix) error {
	bufs, sizes := newBufs(BatchSize, MaxMTU+64)
	out := make([][]byte, 0, BatchSize)
	for {
		n, err := s.ReadPackets(bufs, sizes)
		if err != nil {
			return err
		}
		out = out[:0]
		for i := range n {
			p := bufs[i][:sizes[i]]
			if src, _, ok := Addrs(p); ok && owns(addrs, src) {
				out = append(out, p)
			}
		}
		if r.Onward != nil && len(out) > 0 {
			out = r.Onward(out)
		}
		if len(out) == 0 {
			continue
		}
		if err := dev.WriteBatch(out); err != nil {
			return fmt.Errorf("tunnel: device write: %w", err)
		}
	}
}

func owns(addrs []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range addrs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Run reads packets from the device and queues each for the session
// that owns its destination. It never waits for a session: when a
// session's queue is full the packet is dropped, as a congested link
// would. It returns when the device fails or is closed.
func (r *Router) Run() error {
	for {
		buf := r.bufs.Get().([]byte)
		n, err := r.dev.Read(buf)
		if err != nil {
			r.bufs.Put(buf)
			return fmt.Errorf("tunnel: device read: %w", err)
		}
		r.queue(buf, n)
	}
}

// Deliver queues a copy of a packet for the session that owns its
// destination, as Run does with packets from the device.
func (r *Router) Deliver(pkt []byte) {
	buf := r.bufs.Get().([]byte)
	if len(pkt) > len(buf) {
		r.bufs.Put(buf)
		return
	}
	r.queue(buf, copy(buf, pkt))
}

// MTU is the largest packet the session that owns address a takes, or 0 if
// there is none.
func (r *Router) MTU(a netip.Addr) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if qs := r.sessions[a.Unmap()]; qs != nil {
		return qs.mtu
	}
	return 0
}

// queue gives the packet in the first n bytes of buf, a buffer of the
// pool, to the session that owns its destination, or drops it.
func (r *Router) queue(buf []byte, n int) {
	_, dst, ok := Addrs(buf[:n])
	if !ok {
		r.bufs.Put(buf)
		return
	}
	r.mu.RLock()
	qs := r.sessions[dst.Unmap()]
	r.mu.RUnlock()
	if qs == nil || n > qs.mtu {
		r.bufs.Put(buf)
		return
	}
	select {
	case qs.q <- buf[:n]:
	default:
		r.dropped.Add(1)
		r.bufs.Put(buf)
	}
}

// send writes one session's queued packets until the session ends.
func (r *Router) send(qs *queued) {
	if bs, ok := qs.s.(BatchSession); ok {
		r.sendBatches(qs, bs)
		return
	}
	for {
		select {
		case <-qs.done:
			return
		case pkt := <-qs.q:
			icmp, err := qs.s.WritePacket(pkt)
			if err == nil && len(icmp) > 0 {
				r.dev.Write(icmp)
			}
			// On an error the session's own read loop notices the
			// failure and detaches it.
			r.bufs.Put(pkt[:cap(pkt)])
		}
	}
}

// sendBatches is send for a session that takes batches: whatever has
// queued up goes out in one call.
func (r *Router) sendBatches(qs *queued, s BatchSession) {
	batch := make([][]byte, 0, BatchSize)
	// WritePackets may replace entries of the slice it gets (padding
	// makes a new, longer packet), so it gets a copy, and the buffers
	// that go back to the pool are always the pool's own.
	work := make([][]byte, 0, BatchSize)
	for {
		select {
		case <-qs.done:
			return
		case pkt := <-qs.q:
			batch = append(batch[:0], pkt)
		}
	more:
		for len(batch) < BatchSize {
			select {
			case pkt := <-qs.q:
				batch = append(batch, pkt)
			default:
				break more
			}
		}
		work = append(work[:0], batch...)
		// On an error the session's own read loop notices the
		// failure and detaches it.
		if s.WritePackets(work) == nil {
			writeAnswers(r.dev, s)
		}
		for _, p := range batch {
			r.bufs.Put(p[:cap(p)])
		}
	}
}

// Dropped counts the packets dropped because a session's queue was full.
func (r *Router) Dropped() uint64 { return r.dropped.Load() }

func mtuOf(s Session) int {
	if m := s.Params().MTU; m > 0 {
		return m
	}
	return DefaultMTU
}

// Kick closes the session that owns any of addrs, if there is one. A
// server uses it when a device loses its right to connect, so the device
// does not keep a session it could no longer start.
func (r *Router) Kick(addrs []netip.Prefix) {
	var cut []Session
	r.mu.RLock()
	for _, p := range addrs {
		if qs, ok := r.sessions[p.Addr().Unmap()]; ok {
			cut = append(cut, qs.s)
		}
	}
	r.mu.RUnlock()
	for _, s := range cut {
		s.Close()
	}
}

// Sessions returns how many client addresses are attached.
func (r *Router) Sessions() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}
