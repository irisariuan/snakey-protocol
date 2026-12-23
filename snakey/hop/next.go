package hop

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// QueueLen is how many packets may wait for the next server.
const QueueLen = 2048

// Next passes packets on to the next server of a chain. Give Take to
// tunnel.Router.Onward and run each session with the next server in
// Serve. While there is no session, the packets that would go on are
// dropped: they never leave from this server instead.
type Next struct {
	// MTU, if set, returns the largest packet the device with this
	// address can get, or 0 if it is not connected (tunnel.Router.MTU).
	// Larger ones from the next server are cut or refused, as an
	// interface would do. Set it before the first Serve.
	MTU func(netip.Addr) int

	// deliver sends a packet to the device that owns its destination.
	deliver func(pkt []byte)
	gateway []netip.Addr
	rule    atomic.Pointer[Rule]
	nat     *nat
	link    atomic.Pointer[link]
	pool    sync.Pool
	dropped atomic.Uint64
	carries atomic.Pointer[func(netip.Addr) bool]
	inner   atomic.Pointer[inner]
}

// link is one session with the next server.
type link struct {
	// routes are what the next server carries. Params would copy them
	// for every packet.
	routes atomic.Pointer[[]netip.Prefix]
	// v4 and v6 tell whether this server has such an address there.
	v4, v6 bool
	mtu    int
	q      chan []byte
	ctx    context.Context
}

// NewNext returns a Next with no session yet. deliver gets each packet
// that comes back, addressed to the device (tunnel.Router.Deliver);
// gateways are this server's own tunnel addresses, from which it tells a
// device why a packet cannot be passed on.
func NewNext(rule Rule, gateways []netip.Addr, deliver func(pkt []byte)) *Next {
	n := &Next{deliver: deliver, gateway: gateways, nat: newNAT()}
	n.pool.New = func() any { return make([]byte, tunnel.MaxMTU+64) }
	n.SetRule(rule)
	return n
}

// SetRule changes which destinations go on.
func (n *Next) SetRule(r Rule) { n.rule.Store(&r) }

// Rule returns which destinations go on.
func (n *Next) Rule() Rule { return *n.rule.Load() }

// Dropped counts the packets dropped because too many were waiting for
// the next server.
func (n *Next) Dropped() uint64 { return n.dropped.Load() }

// Take passes on those of a device's packets that go to the next server
// and returns the others, which stay with this one. It may change the
// packets it takes, and reuses the slice.
func (n *Next) Take(pkts [][]byte) [][]byte {
	rule, l := n.rule.Load(), n.link.Load()
	rest := pkts[:0]
	for _, b := range pkts {
		_, dst, ok := tunnel.Addrs(b)
		if !ok || !rule.Onward(dst) {
			rest = append(rest, b)
			continue
		}
		if l != nil {
			n.pass(l, b)
		}
	}
	return rest
}

// pass queues one packet for the next server.
func (n *Next) pass(l *link, b []byte) {
	p, ok := parse(b, false)
	if !ok {
		return
	}
	switch {
	case !l.reaches(p.dst):
		n.refuse(&p, noRoute, 0)
		return
	case len(p.b) > l.mtu && !p.mayCut():
		n.refuse(&p, tooBig, l.mtu)
		return
	case !p.hopLimit():
		n.refuse(&p, expired, 0)
		return
	}
	n.forward(l, &p)
}

// forward gives a packet its address there and queues it.
func (n *Next) forward(l *link, p *packet) {
	if !n.nat.leave(p) {
		return
	}
	n.send(l, p.b)
	for _, b := range p.late {
		n.send(l, b)
	}
}

// send queues a packet that has its address there, in parts if it is too
// large.
func (n *Next) send(l *link, b []byte) {
	if len(b) <= l.mtu {
		n.queue(l, b)
		return
	}
	// pass has looked at the size, but a part can have waited in the NAT
	// for a session with a smaller MTU, and arrive makes errors.
	p, ok := parse(b, false)
	if !ok || !p.mayCut() {
		return
	}
	if !p.frag {
		p.setID(uint16(n.nat.id.Add(1)))
	}
	for _, part := range cut(p.b, l.mtu) {
		n.queue(l, part)
	}
}

func (n *Next) queue(l *link, b []byte) {
	buf := n.pool.Get().([]byte)
	select {
	case l.q <- buf[:copy(buf, b)]:
	default:
		n.dropped.Add(1)
		n.pool.Put(buf)
	}
}

// follow takes what the server changes during the session. Viper brings
// its DNS servers this way too, and sessions that cannot say when
// something changed are looked at from time to time.
func (l *link) follow(s tunnel.Session, seen tunnel.Params, told func(tunnel.Params)) {
	w, _ := s.(tunnel.Watchable)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		var changed <-chan struct{}
		if w != nil {
			changed = w.Changed()
		}
		if p := s.Params(); !tunnel.Equal(p, seen) {
			l.routes.Store(&p.Routes)
			if seen = p; told != nil {
				told(p)
			}
		}
		select {
		case <-l.ctx.Done():
			return
		case <-changed:
		case <-t.C:
		}
	}
}

// reaches reports whether the next server carries packets to dst.
func (l *link) reaches(dst netip.Addr) bool {
	if v6 := dst.Unmap().Is6(); v6 && !l.v6 || !v6 && !l.v4 {
		return false
	}
	return longest(*l.routes.Load(), dst.Unmap()) >= 0
}

func (n *Next) refuse(p *packet, why reason, mtu int) {
	for _, g := range n.gateway {
		if g = g.Unmap(); g.Is4() != p.v6 {
			if m := p.refuse(g, why, mtu); m != nil {
				n.deliver(m)
			}
			return
		}
	}
}

// Serve carries packets over one session with the next server until it
// ends or ctx does. Open connections of the devices go on over the next
// session if it brings the same tunnel addresses. told, if set, is called
// with the session's parameters at its start and whenever the server
// changes them. It must not wait for the devices: nothing goes on until it
// returns.
func (n *Next) Serve(ctx context.Context, s tunnel.Session, told func(tunnel.Params)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := s.Params()
	var v4, v6 netip.Addr
	for _, a := range p.Addresses {
		if a := a.Addr().Unmap(); a.Is4() && !v4.IsValid() {
			v4 = a
		} else if a.Is6() && !v6.IsValid() {
			v6 = a
		}
	}
	n.nat.setOuter(v4, v6)
	l := &link{v4: v4.IsValid(), v6: v6.IsValid(), mtu: p.MTU, q: make(chan []byte, QueueLen), ctx: ctx}
	l.routes.Store(&p.Routes)
	if l.mtu <= 0 {
		l.mtu = tunnel.DefaultMTU
	}
	n.link.Store(l)
	defer n.link.CompareAndSwap(l, nil)
	if told != nil {
		told(p)
	}
	var following sync.WaitGroup
	following.Go(func() { l.follow(s, p, told) })
	defer following.Wait()
	defer cancel()
	return tunnel.Pump(ctx, &linkDevice{n: n, l: l}, s)
}

// linkDevice is what a session with the next server sees in place of a
// network interface.
type linkDevice struct {
	n *Next
	l *link
}

var _ tunnel.BatchDevice = (*linkDevice)(nil)

func (d *linkDevice) Read(b []byte) (int, error) {
	select {
	case p := <-d.l.q:
		n := copy(b, p)
		d.n.pool.Put(p[:cap(p)])
		return n, nil
	case <-d.l.ctx.Done():
		return 0, io.EOF
	}
}

func (d *linkDevice) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	n, err := d.Read(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	k := 1
	for k < len(bufs) {
		select {
		case p := <-d.l.q:
			sizes[k] = copy(bufs[k], p)
			d.n.pool.Put(p[:cap(p)])
			k++
		default:
			return k, nil
		}
	}
	return k, nil
}

// Write takes a packet from the next server.
func (d *linkDevice) Write(b []byte) (int, error) {
	if p, ok := parse(b, false); ok && d.n.nat.enter(&p) {
		d.n.arrive(d.l, p)
		for _, b := range p.late {
			if p, ok := parse(b, false); ok {
				d.n.arrive(d.l, p)
			}
		}
	}
	return len(b), nil
}

// arrive takes a packet from the next server that has the device's address
// again.
func (n *Next) arrive(l *link, p packet) {
	if in := n.inner.Load(); in != nil && (p.dst == in.v4 || p.dst == in.v6) {
		in.recv(p.b)
		return
	}
	if !p.hopLimit() {
		return
	}
	mtu := 0
	if n.MTU != nil {
		mtu = n.MTU(p.dst)
	}
	switch {
	case mtu <= 0 || len(p.b) <= mtu:
		n.deliver(p.b)
	case p.mayCut():
		for _, part := range cut(p.b, mtu) {
			n.deliver(part)
		}
	default:
		// In the device's name, so that it leaves like an error from
		// the device, with this server's address there.
		if m := p.refuse(p.dst, tooBig, mtu); m != nil {
			if e, ok := parse(m, false); ok && n.nat.leave(&e) {
				n.send(l, e.b)
			}
		}
	}
}

func (d *linkDevice) WriteBatch(pkts [][]byte) error {
	for _, b := range pkts {
		d.Write(b)
	}
	return nil
}

func (d *linkDevice) Close() error { return nil }
