package hop

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// How long the NAT remembers a flow that carries nothing.
const (
	// RFC 5382 REQ-5: at least 2 hours 4 minutes for an established TCP
	// connection, 4 minutes for one that opens or closes.
	tcpOpen  = 2*time.Hour + 4*time.Minute
	tcpEdge  = 4 * time.Minute
	udpIdle  = 2 * time.Minute // RFC 4787 REQ-5
	icmpIdle = time.Minute     // RFC 5508 REQ-1
	// The parts of one packet travel together.
	fragIdle = 5 * time.Second

	sweepEvery = 30 * time.Second
)

// Limits, so that one device cannot use up the memory or the ports of the
// others.
const (
	maxFlows    = 131072
	maxPerInner = 8192
	// Packets in parts that one device can have on the way at once, and
	// parts that wait for the first one: of one sender, and in all.
	fragsPerInner = 512
	heldPerSender = 32
	maxHeld       = 256
	// lowPort is the first port used outside.
	lowPort = 1024
)

// flowKey names a flow by its ends: the inner side (a device) or, in back,
// the port it has outside, and the peer.
type flowKey struct {
	proto    uint8
	port     uint16
	peerPort uint16
	addr     netip.Addr // invalid in back
	peer     netip.Addr
}

// socketKey is a device's own end of its flows. All flows of one keep one
// port outside, whoever the peer is (RFC 4787 REQ-1), which calls and
// games between two such devices need.
type socketKey struct {
	proto uint8
	port  uint16
	addr  netip.Addr
}

type portKey struct {
	proto uint8
	v6    bool
	port  uint16
}

type usedKey struct {
	proto uint8
	v6    bool
}

type socket struct {
	key   socketKey
	port  uint16 // outside
	flows int
}

type flow struct {
	key  flowKey
	sock *socket
	last time.Time
	// TCP: what was seen of the connection's opening and end.
	answered, finIn, finOut, reset bool
}

func (f *flow) idle() time.Duration {
	switch f.key.proto {
	case protoTCP:
		if f.answered && !f.reset && !(f.finIn && f.finOut) {
			return tcpOpen
		}
		return tcpEdge
	case protoUDP:
		return udpIdle
	}
	return icmpIdle
}

// fragKey names a packet that comes in parts: only the first part has the
// ports, the others follow what was found for it.
type fragKey struct {
	src, dst netip.Addr
	proto    uint8 // IPv4
	id       uint32
}

func (p *packet) fragKey() fragKey {
	k := fragKey{src: p.src, dst: p.dst, id: p.id}
	if !p.v6 {
		k.proto = p.proto
	}
	return k
}

type fragTo struct {
	addr netip.Addr
	id   uint16 // the packet's new identification (IPv4, leaving)
	last time.Time
	n    uint64 // which entry of its device this is
}

// fragLog lists a device's fragKeys in the order they came, so that a new
// one can take the place of the oldest.
type fragLog struct {
	keys []fragKey // key n is at n % fragsPerInner
	n    uint64
}

// heldPart is a later part that came before the first one: the lanes of a
// Cobra session, for example, can overtake each other.
type heldPart struct {
	key  fragKey
	b    []byte
	last time.Time
}

// nat gives the packets of many inner addresses one outer address per IP
// version, and takes the answers back to the inner address that asked.
// Nothing gets in that does not belong to a flow from inside.
type nat struct {
	now func() time.Time

	mu      sync.Mutex
	v4, v6  netip.Addr
	out     map[flowKey]*flow
	back    map[flowKey]*flow
	sockets map[socketKey]*socket
	ports   map[portKey]*socket
	inner   map[netip.Addr]int // flows of each inner address
	used    map[usedKey]int    // ports taken
	frags   map[fragKey]fragTo
	fragsOf map[netip.Addr]*fragLog
	held    []heldPart // oldest first
	swept   time.Time
	// stay are flows that go another way (takes).
	stay      map[flowKey]time.Time
	staySwept time.Time

	// id numbers the IPv4 packets that leave in parts: two devices can
	// use the same number at once, and outside they have one address.
	id atomic.Uint32
}

func newNAT() *nat {
	n := &nat{now: time.Now}
	n.id.Store(rand.Uint32())
	n.clear()
	return n
}

func (n *nat) clear() {
	n.out, n.back = map[flowKey]*flow{}, map[flowKey]*flow{}
	n.sockets, n.ports = map[socketKey]*socket{}, map[portKey]*socket{}
	n.inner, n.used = map[netip.Addr]int{}, map[usedKey]int{}
	n.frags, n.fragsOf, n.held = map[fragKey]fragTo{}, map[netip.Addr]*fragLog{}, nil
}

// setOuter sets the outer addresses. Flows go on when they stay the same,
// so connections outlive a session that ends and comes back.
func (n *nat) setOuter(v4, v6 netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v4 != n.v4 || v6 != n.v6 {
		n.clear()
	}
	n.v4, n.v6 = v4, v6
}

func (n *nat) outer(v6 bool) netip.Addr {
	if v6 {
		return n.v6
	}
	return n.v4
}

// leave turns a packet from inside into one from the outer address. It
// returns false for a packet that cannot be passed on, or not yet: parts
// that waited for this one are in p.late afterwards, ready to go too.
func (n *nat) leave(p *packet) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	outer := n.outer(p.v6)
	if !outer.IsValid() {
		return false
	}
	if p.icmpError() {
		return n.leaveError(p, outer)
	}
	var fk fragKey
	if p.frag {
		fk = p.fragKey()
		if !p.first {
			if f, ok := n.frags[fk]; !ok || now.Sub(f.last) > fragIdle {
				n.hold(fk, p.b, now)
				return false
			} else if !p.v6 {
				p.setID(f.id)
			}
			p.setAddr(true, outer)
			return true
		}
	}
	src, dst, ok := p.ports()
	if !ok || p.sumAt() < 0 {
		return false
	}
	k := flowKey{proto: p.proto, port: src, peerPort: dst, addr: p.src, peer: p.dst}
	f := n.out[k]
	if f == nil {
		if p.echo() == echoReply {
			return false // nobody outside can have asked
		}
		if f = n.open(k, now); f == nil {
			return false
		}
	}
	f.last = now
	f.note(p, false)
	if p.frag {
		id := uint16(n.id.Add(1))
		if f, ok := n.frags[fk]; ok && now.Sub(f.last) <= fragIdle {
			id = f.id // the first part came twice
		}
		n.keepFrag(fk, p.src, fragTo{addr: outer, id: id}, now)
		p.late = n.release(fk, true, now)
		if !p.v6 {
			p.setID(id)
		}
	}
	p.setAddr(true, outer)
	if p.echo() != 0 {
		p.setPort(4, f.sock.port)
	} else {
		p.setPort(0, f.sock.port)
	}
	return true
}

// enter turns a packet from outside into one to the inner address it
// belongs to. It returns false for a packet of no known flow.
func (n *nat) enter(p *packet) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if !p.dst.IsValid() || p.dst != n.outer(p.v6) {
		return false
	}
	if p.icmpError() {
		return n.enterError(p)
	}
	var fk fragKey
	if p.frag {
		fk = p.fragKey()
		if !p.first {
			to, ok := n.frags[fk]
			if !ok || now.Sub(to.last) > fragIdle {
				n.hold(fk, p.b, now)
				return false
			}
			p.setAddr(false, to.addr)
			return true
		}
	}
	src, dst, ok := p.ports()
	if !ok || p.sumAt() < 0 || p.echo() == echoRequest {
		return false
	}
	f := n.back[flowKey{proto: p.proto, port: dst, peerPort: src, peer: p.src}]
	if f == nil {
		return false
	}
	f.last = now
	f.note(p, true)
	if p.frag {
		n.keepFrag(fk, f.key.addr, fragTo{addr: f.key.addr}, now)
		p.late = n.release(fk, false, now)
	}
	p.setAddr(false, f.key.addr)
	if p.echo() != 0 {
		p.setPort(4, f.key.port)
	} else {
		p.setPort(2, f.key.port)
	}
	return true
}

// keepFrag remembers what the first part of a packet of the device inner
// was turned into. n.mu is held, as in the functions below.
func (n *nat) keepFrag(k fragKey, inner netip.Addr, to fragTo, now time.Time) {
	l := n.fragsOf[inner]
	if l == nil {
		l = &fragLog{}
		n.fragsOf[inner] = l
	}
	if at := l.n % fragsPerInner; at < uint64(len(l.keys)) {
		// The key can have been used again since, by a newer entry.
		old := l.keys[at]
		if f, ok := n.frags[old]; ok && f.n == l.n-fragsPerInner {
			delete(n.frags, old)
		}
		l.keys[at] = k
	} else {
		l.keys = append(l.keys, k)
	}
	to.last, to.n = now, l.n
	n.frags[k] = to
	l.n++
}

// hold keeps a copy of a part whose first one has not come yet.
func (n *nat) hold(k fragKey, b []byte, now time.Time) {
	same, oldest := 0, -1
	for i := range n.held {
		if n.held[i].key.src == k.src {
			if same++; oldest < 0 {
				oldest = i
			}
		}
	}
	switch {
	case same >= heldPerSender:
		n.held = slices.Delete(n.held, oldest, oldest+1)
	case len(n.held) >= maxHeld:
		n.held = slices.Delete(n.held, 0, 1)
	}
	n.held = append(n.held, heldPart{k, slices.Clone(b), now})
}

// release returns the parts that waited for the first one, turned into
// what keepFrag remembers.
func (n *nat) release(k fragKey, leaving bool, now time.Time) (late [][]byte) {
	to := n.frags[k]
	n.dropHeld(func(h *heldPart) bool {
		if h.key != k {
			return false
		}
		if p, ok := parse(h.b, false); ok && now.Sub(h.last) <= fragIdle {
			if leaving && !p.v6 {
				p.setID(to.id)
			}
			p.setAddr(leaving, to.addr)
			late = append(late, p.b)
		}
		return true
	})
	return late
}

func (n *nat) dropHeld(drop func(*heldPart) bool) {
	if len(n.held) == 0 {
		return
	}
	n.held = slices.DeleteFunc(n.held, func(h heldPart) bool { return drop(&h) })
}

// enterError passes an ICMP error on to the device whose packet it is
// about: the packet it quotes gets the device's address and port back.
func (n *nat) enterError(p *packet) bool {
	q, ok := n.quoted(p)
	if !ok || q.src != p.dst {
		return false
	}
	src, dst, ok := q.ports()
	if !ok {
		return false
	}
	f := n.back[flowKey{proto: q.proto, port: src, peerPort: dst, peer: q.dst}]
	if f == nil || q.echo() == echoReply {
		return false
	}
	q.setAddr(true, f.key.addr)
	if q.echo() != 0 {
		q.setPort(4, f.key.port)
	} else {
		q.setPort(0, f.key.port)
	}
	p.setAddr(false, f.key.addr)
	p.resetICMP()
	return true
}

// leaveError is enterError for an error a device sends about a packet it
// got.
func (n *nat) leaveError(p *packet, outer netip.Addr) bool {
	q, ok := n.quoted(p)
	if !ok || q.dst != p.src {
		return false
	}
	src, dst, ok := q.ports()
	if !ok {
		return false
	}
	f := n.out[flowKey{proto: q.proto, port: dst, peerPort: src, addr: q.dst, peer: q.src}]
	if f == nil || q.echo() == echoRequest {
		return false
	}
	q.setAddr(false, outer)
	if q.echo() != 0 {
		q.setPort(4, f.sock.port)
	} else {
		q.setPort(2, f.sock.port)
	}
	p.setAddr(true, outer)
	p.resetICMP()
	return true
}

// quoted returns the packet an intact ICMP error is about.
func (n *nat) quoted(p *packet) (packet, bool) {
	if p.icmpSum() != 0 {
		return packet{}, false
	}
	q, ok := parse(p.b[p.l4+8:], true)
	return q, ok && q.first && q.v6 == p.v6
}

// note keeps track of a TCP connection's state.
func (f *flow) note(p *packet, in bool) {
	if p.proto != protoTCP {
		return
	}
	const fin, syn, rst = 1, 2, 4
	flags := p.b[p.l4+13]
	if flags&syn != 0 && !in {
		// The same ports used again for a new connection.
		f.answered, f.finIn, f.finOut, f.reset = false, false, false, false
	}
	f.answered = f.answered || in
	f.reset = f.reset || flags&rst != 0
	if flags&fin != 0 {
		if in {
			f.finIn = true
		} else {
			f.finOut = true
		}
	}
}

// open begins a flow. n.mu is held.
func (n *nat) open(k flowKey, now time.Time) *flow {
	if now.Sub(n.swept) > sweepEvery {
		n.sweep(now)
	}
	if len(n.out) >= maxFlows || n.inner[k.addr] >= maxPerInner {
		return nil
	}
	sk := socketKey{k.proto, k.port, k.addr}
	s := n.sockets[sk]
	if s == nil {
		used := usedKey{k.proto, k.addr.Is6()}
		port, ok := n.freePort(used, k.port)
		if !ok {
			return nil
		}
		s = &socket{key: sk, port: port}
		n.sockets[sk] = s
		n.ports[portKey{k.proto, k.addr.Is6(), port}] = s
		n.used[used]++
	}
	s.flows++
	f := &flow{key: k, sock: s, last: now}
	n.out[k] = f
	n.back[f.outside()] = f
	n.inner[k.addr]++
	return f
}

// outside is the flow's key in back.
func (f *flow) outside() flowKey {
	return flowKey{proto: f.key.proto, port: f.sock.port, peerPort: f.key.peerPort, peer: f.key.peer}
}

// freePort picks a port outside: the one the device uses if it is free.
// It tries only so often, because every device waits meanwhile; with nearly
// all ports taken it may find none.
func (n *nat) freePort(u usedKey, want uint16) (uint16, bool) {
	if want >= lowPort && n.ports[portKey{u.proto, u.v6, want}] == nil {
		return want, true
	}
	if n.used[u] >= 65536-lowPort {
		return 0, false
	}
	for range 128 {
		p := uint16(lowPort + rand.IntN(65536-lowPort))
		if n.ports[portKey{u.proto, u.v6, p}] == nil {
			return p, true
		}
	}
	return 0, false
}

// sweep forgets the flows that carried nothing for too long. n.mu is held.
func (n *nat) sweep(now time.Time) {
	n.swept = now
	for k, f := range n.out {
		if now.Sub(f.last) <= f.idle() {
			continue
		}
		delete(n.out, k)
		delete(n.back, f.outside())
		if n.inner[k.addr]--; n.inner[k.addr] <= 0 {
			delete(n.inner, k.addr)
		}
		if f.sock.flows--; f.sock.flows <= 0 {
			delete(n.sockets, f.sock.key)
			delete(n.ports, portKey{k.proto, k.addr.Is6(), f.sock.port})
			n.used[usedKey{k.proto, k.addr.Is6()}]--
		}
	}
	for k, f := range n.frags {
		if now.Sub(f.last) > fragIdle {
			delete(n.frags, k)
		}
	}
	for a, l := range n.fragsOf {
		// Its newest entry is gone, so all are.
		if f, ok := n.frags[l.keys[(l.n-1)%fragsPerInner]]; !ok || f.n != l.n-1 {
			delete(n.fragsOf, a)
		}
	}
	n.dropHeld(func(h *heldPart) bool { return now.Sub(h.last) > fragIdle })
}
