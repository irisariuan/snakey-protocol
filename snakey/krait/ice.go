package krait

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
)

// The checks of ICE (RFC 8445), WebRTC's way of finding a path between two
// machines behind NATs: both sides learn their own possible addresses
// (candidates), swap them, and send each other small signed requests until
// one gets an answer. Sending opens each side's own NAT for the other.
//
// It is a subset for this one use. Always both peers check, there is one
// component and no freezing; and instead of nominating a pair, the client
// starts Mamba's handshake on the one it picks, which the server follows
// as it follows any client.

const (
	// maxCandidates is how many of the other side's addresses are tried.
	maxCandidates = 16
	// checkPace is the least time between two checks (Ta, at least 5 ms:
	// RFC 8445 §14.2).
	checkPace = 5 * time.Millisecond
	// checkFirst and checkMost bound how long an address is left alone
	// after a check: doubling from the first to the second.
	checkFirst = 100 * time.Millisecond
	checkMost  = 800 * time.Millisecond
	// checkAgain is the least time between two checks of one address. A
	// check that arrives brings the next one forward, and each side's
	// checks do that to the other: without a limit they speed each other
	// up.
	checkAgain = 50 * time.Millisecond
	// maxSent is how many checks of an address may be answered: more than
	// an attempt sends, so an answer counts however long the way is.
	maxSent = 256
	// settle is how long a client waits, after the first address
	// answered, for a better one.
	settle = 80 * time.Millisecond
)

// creds are one side's short-term credentials for the checks.
type creds struct {
	Ufrag string `json:"u"`
	Pwd   string `json:"p"`
}

// newCreds returns random credentials: 48 and 144 bits, more than the 24
// and 128 that RFC 8445 §5.3 asks for.
func newCreds() creds {
	var b [24]byte
	rand.Read(b[:])
	return creds{base64.RawStdEncoding.EncodeToString(b[:6]), base64.RawStdEncoding.EncodeToString(b[6:])}
}

func (c creds) ok() bool {
	// Shorter than ICE allows: the other side's name goes into every
	// check, and must not be a way to send text of its choice anywhere.
	return len(c.Ufrag) >= 4 && len(c.Ufrag) <= 32 && len(c.Pwd) >= 22 && len(c.Pwd) <= 64
}

// checker runs the checks of one attempt on one side.
type checker struct {
	me, peer creds
	client   bool // the client is ICE's controlling side
	tie      [8]byte
	send     func(pkt []byte, to netip.AddrPort)
	// may filters addresses learned from the other side's checks.
	may func(netip.AddrPort) bool

	mu    sync.Mutex
	pairs []*pair
	wake  chan struct{} // a pair was added, or answered
}

// pair is one address of the other side.
type pair struct {
	to    netip.AddrPort
	rank  int
	last  time.Time // of the latest check
	next  time.Time
	wait  time.Duration
	sent  []txID // the latest checks
	valid bool   // it answered a check
}

func newChecker(me, peer creds, client bool, send func([]byte, netip.AddrPort), may func(netip.AddrPort) bool) *checker {
	c := &checker{me: me, peer: peer, client: client, send: send, may: may, wake: make(chan struct{}, 1)}
	rand.Read(c.tie[:])
	return c
}

func (c *checker) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// add starts checking an address, at once if now is set.
func (c *checker) add(to netip.AddrPort, now bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pairs {
		if p.to == to {
			if now && !p.valid {
				// The other side got through: ask again now, not
				// when the timer says (a triggered check).
				if t := p.last.Add(checkAgain); t.Before(p.next) {
					p.next = t
				}
				c.nudge()
			}
			return
		}
	}
	if len(c.pairs) >= maxCandidates || !c.may(to) {
		return
	}
	c.pairs = append(c.pairs, &pair{to: to, rank: rank(to.Addr()), wait: checkFirst})
	c.nudge()
}

// rank orders addresses by how good a path over them is: the same local
// network first, then IPv6 (no NAT in between), then the rest.
func rank(a netip.Addr) int {
	switch {
	case !public(a):
		return 2
	case a.Is6():
		return 1
	}
	return 0
}

// owns reports whether a message can belong to this attempt, at little
// cost. handle decides.
func (c *checker) owns(m stunMsg, from netip.AddrPort) bool {
	if m.typ == bindingRequest {
		return m.username == c.me.Ufrag+":"+c.peer.Ufrag
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.pairs, func(p *pair) bool {
		return p.to == from && slices.Contains(p.sent, m.id)
	})
}

// handle takes a STUN message from the network and reports whether it
// belongs to this attempt.
func (c *checker) handle(m stunMsg, from netip.AddrPort, reply func([]byte)) bool {
	switch m.typ {
	case bindingRequest:
		if m.username != c.me.Ufrag+":"+c.peer.Ufrag || !m.fingerprint || !m.signedWith(c.me.Pwd) {
			return false
		}
		b := newSTUN(bindingSuccess, m.id)
		b.addAddr(from)
		reply(b.finish(c.me.Pwd))
		c.add(from, true)
		return true
	case bindingSuccess:
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, p := range c.pairs {
			// The answer must come from the address that was asked
			// (RFC 8445 §7.2.5.2.1).
			if p.to != from || !slices.Contains(p.sent, m.id) {
				continue
			}
			if m.signedWith(c.peer.Pwd) && !p.valid {
				p.valid = true
				c.nudge()
			}
			return true
		}
	}
	return false
}

// check builds the next request for p. Call with mu held.
func (c *checker) check(p *pair) []byte {
	id := newTxID()
	if len(p.sent) >= maxSent {
		p.sent = slices.Delete(p.sent, 0, maxSent/2)
	}
	p.sent = append(p.sent, id)
	m := newSTUN(bindingRequest, id)
	m.add(attrUsername, []byte(c.peer.Ufrag+":"+c.me.Ufrag))
	// The priority a peer-reflexive candidate found by this check would
	// have: type preference 110, one component (RFC 8445 §5.1.2).
	m.add(attrPriority, binary.BigEndian.AppendUint32(nil, 110<<24|65535<<8|255))
	role := uint16(attrICEControlled)
	if c.client {
		role = attrICEControlling
	}
	m.add(role, c.tie[:])
	return m.finish(c.peer.Pwd)
}

// run sends checks until ctx ends or, on a client, a path is picked. It
// returns the picked address.
func (c *checker) run(ctx context.Context) (netip.AddrPort, bool) {
	t := time.NewTimer(0)
	defer t.Stop()
	var until time.Time // when a client stops waiting for a better path
	for {
		now := time.Now()
		wait := time.Hour
		c.mu.Lock()
		var best, due *pair
		better := false // an address ranked above best may still answer
		for _, p := range c.pairs {
			if p.valid && (best == nil || p.rank > best.rank) {
				best = p
			}
		}
		for _, p := range c.pairs {
			if p.valid {
				continue
			}
			better = better || best != nil && p.rank > best.rank
			if due == nil || p.next.Before(due.next) {
				due = p
			}
		}
		if best != nil && c.client {
			if until.IsZero() {
				until = now.Add(settle)
			}
			if !better || !now.Before(until) {
				c.mu.Unlock()
				return best.to, true
			}
			wait = until.Sub(now)
		}
		var pkt []byte
		var to netip.AddrPort
		if due != nil {
			if d := due.next.Sub(now); d > 0 {
				wait = min(wait, d)
			} else {
				pkt, to = c.check(due), due.to
				due.last, due.next = now, now.Add(due.wait)
				due.wait = min(2*due.wait, checkMost)
				wait = checkPace
			}
		}
		c.mu.Unlock()
		if pkt != nil {
			c.send(pkt, to)
			// Pace the next one, whatever arrives meanwhile.
			select {
			case <-ctx.Done():
				return netip.AddrPort{}, false
			case <-time.After(checkPace):
			}
			continue
		}
		t.Reset(wait)
		select {
		case <-ctx.Done():
			return netip.AddrPort{}, false
		case <-c.wake:
		case <-t.C:
		}
	}
}

// asker asks STUN servers for this machine's address as they see it.
type asker struct {
	mu   sync.Mutex
	open map[txID]question
}

type question struct {
	to  netip.AddrPort
	got chan<- netip.AddrPort
}

// handle takes a STUN message and reports whether it answers a question.
func (a *asker) handle(m stunMsg, from netip.AddrPort) bool {
	if m.typ != bindingSuccess {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	q, ok := a.open[m.id]
	if !ok || q.to != from {
		return false
	}
	delete(a.open, m.id)
	if m.mapped.IsValid() {
		select {
		case q.got <- m.mapped:
		default:
		}
	}
	return true
}

const (
	// askFor is how long STUN servers have to answer.
	askFor = 1500 * time.Millisecond
	// askMore is how long the others have once the first one answered.
	askMore = 150 * time.Millisecond
)

// ask returns the addresses the servers see, one or none per server. The
// questions go out from the socket whose way out is wanted (send).
func (a *asker) ask(ctx context.Context, servers []netip.AddrPort, send func([]byte, netip.AddrPort)) []netip.AddrPort {
	if len(servers) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, askFor)
	defer cancel()
	got := make(chan netip.AddrPort, len(servers))
	pkts := make([][]byte, len(servers))
	a.mu.Lock()
	if a.open == nil {
		a.open = map[txID]question{}
	}
	for i, to := range servers {
		id := newTxID()
		pkts[i] = newSTUN(bindingRequest, id).finish("")
		a.open[id] = question{to, got}
		defer func() {
			a.mu.Lock()
			delete(a.open, id)
			a.mu.Unlock()
		}()
	}
	a.mu.Unlock()
	var out []netip.AddrPort
	again := time.NewTicker(300 * time.Millisecond)
	defer again.Stop()
	for i, p := range pkts {
		send(p, servers[i])
	}
	var enough <-chan time.Time
	for len(out) < len(servers) {
		select {
		case ap := <-got:
			out = append(out, ap)
			if enough == nil {
				enough = time.After(askMore)
			}
		case <-enough:
			return out
		case <-ctx.Done():
			return out
		case <-again.C:
			for i, p := range pkts {
				send(p, servers[i])
			}
		}
	}
	return out
}

// allowLoopback lets tests use loopback addresses as candidates.
var allowLoopback = false

var (
	shared = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598, carrier NAT
	// bench is set aside for measurements (RFC 2544) and in practice used
	// by programs that make a network interface of their own. It leads to
	// such a program on this machine, never to another one.
	bench = netip.MustParsePrefix("198.18.0.0/15")
)

// public reports whether a is an address of the public internet.
func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

// localNets returns this machine's addresses with their networks, without
// loopback and link-local ones and without those in skip (the tunnel's
// own: a path inside the tunnel would carry the tunnel through itself).
// control is for the sockets it may open, as net.ListenConfig.Control.
func localNets(skip []netip.Addr, control func(string, string, syscall.RawConn) error) []netip.Prefix {
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		a := p.Addr()
		if (a.IsGlobalUnicast() || allowLoopback && a.IsLoopback()) && !bench.Contains(a) && !slices.Contains(skip, a) {
			out = append(out, p)
		}
	}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok {
				if a, ok := netip.AddrFromSlice(n.IP); ok {
					bits, _ := n.Mask.Size()
					add(netip.PrefixFrom(a.Unmap(), bits))
				}
			}
		}
		return out
	}
	// Android refuses apps the list of interfaces. The address the
	// system would send from is the one that matters most; connecting a
	// UDP socket shows it without sending anything. Through control, which
	// keeps the socket out of the app's own VPN: inside it, the answer
	// would be the tunnel's address.
	nd := net.Dialer{Control: control}
	for _, probe := range []struct {
		to   string
		bits int
	}{{"192.0.2.1:9", 24}, {"[2001:db8::1]:9", 64}} {
		c, err := nd.Dial("udp", probe.to)
		if err != nil {
			continue
		}
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(la.IP); ok {
				add(netip.PrefixFrom(a.Unmap(), probe.bits))
			}
		}
		c.Close()
	}
	return out
}

// usable says which of the other side's addresses may be tried: public
// ones, and private ones on a network this machine is on. A private
// address anywhere else names some other machine or none; and on a client
// trying it would open a way around the tunnel to it for a moment.
func usable(nets []netip.Prefix, skip []netip.Addr) func(netip.AddrPort) bool {
	return func(ap netip.AddrPort) bool {
		a := ap.Addr()
		if ap.Port() == 0 || !a.IsValid() || a.Zone() != "" || bench.Contains(a) || slices.Contains(skip, a) {
			return false
		}
		if slices.ContainsFunc(nets, func(n netip.Prefix) bool { return a == broadcast(n) }) {
			return false
		}
		if public(a) {
			return true
		}
		if !a.IsGlobalUnicast() && !(allowLoopback && a.IsLoopback()) {
			return false
		}
		return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) })
	}
}

// broadcast is the address of n that means every machine on it. IPv6 has
// none.
func broadcast(n netip.Prefix) netip.Addr {
	if !n.Addr().Is4() || n.Bits() > 30 {
		return netip.Addr{}
	}
	b := n.Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|(1<<(32-n.Bits())-1))
	return netip.AddrFrom4(b)
}

// candidates lists where the sockets at ports can be reached: the local
// addresses, and what STUN servers saw. Without duplicates, public ones
// first, at most maxCandidates.
func candidates(nets []netip.Prefix, port4, port6 uint16, seen []netip.AddrPort) []netip.AddrPort {
	out := slices.Clone(seen)
	for _, n := range nets {
		port := port4
		if n.Addr().Is6() {
			port = port6
		}
		if port != 0 {
			out = append(out, netip.AddrPortFrom(n.Addr(), port))
		}
	}
	slices.SortStableFunc(out, func(a, b netip.AddrPort) int {
		return cmp.Compare(b2i(!public(a.Addr())), b2i(!public(b.Addr())))
	})
	var uniq []netip.AddrPort
	for _, ap := range out {
		if !slices.Contains(uniq, ap) && len(uniq) < maxCandidates {
			uniq = append(uniq, ap)
		}
	}
	return uniq
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
