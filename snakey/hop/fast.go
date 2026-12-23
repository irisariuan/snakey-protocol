package hop

import (
	"net/netip"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A device that has a session with its server and, beside it, a direct one
// with a server further on (package pass) uses Next too, for the direct
// one: the packets get the address it has there. Both sessions lead to the
// same places, and what must not happen is that a connection changes from
// one to the other: the far end would see it come from another address.
// So only new flows take the direct session. TakeNew sorts them out.

// maxStay limits the flows that are remembered as not direct.
const maxStay = 65536

// Direct sets which destinations the direct session is a way for, instead
// of SetRule. Use it with TakeNew.
func (n *Next) Direct(carries func(dst netip.Addr) bool) { n.carries.Store(&carries) }

// Forget ends every flow, when the session they belong to is gone for
// good. What a device sends on them afterwards goes the other way.
func (n *Next) Forget() { n.nat.setOuter(netip.Addr{}, netip.Addr{}) }

// TakeNew passes on the packets of flows that began while there was a
// direct session, and returns the others. While that session is down, the
// packets of its flows are dropped until Forget: it may come back.
func (n *Next) TakeNew(pkts [][]byte) [][]byte {
	l := n.link.Load()
	rest := pkts[:0]
	for _, b := range pkts {
		if p, ok := parse(b, false); ok {
			fresh := func() bool {
				c := n.carries.Load()
				return l != nil && c != nil && p.dst.IsGlobalUnicast() && l.reaches(p.dst) && (*c)(p.dst)
			}
			if n.nat.takes(&p, fresh) {
				if l != nil {
					n.pass(l, b)
				}
				continue
			}
		}
		rest = append(rest, b)
	}
	return rest
}

// takes reports whether a packet belongs to a flow of this NAT, or begins
// one, which it may only if fresh says so.
func (n *nat) takes(p *packet, fresh func() bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if p.icmpError() {
		q, ok := parse(p.b[p.l4+8:], true)
		if !ok || !q.first {
			return false
		}
		src, dst, ok := q.ports()
		return ok && n.out[flowKey{proto: q.proto, port: dst, peerPort: src, addr: q.dst, peer: q.src}] != nil
	}
	if !p.first {
		f, ok := n.frags[p.fragKey()]
		return ok && now.Sub(f.last) <= fragIdle
	}
	src, dst, ok := p.ports()
	if !ok || p.sumAt() < 0 {
		return false
	}
	k := flowKey{proto: p.proto, port: src, peerPort: dst, addr: p.src, peer: p.dst}
	if n.out[k] != nil {
		return true
	}
	if p.proto == protoTCP {
		const syn, ack = 2, 0x10
		return p.b[p.l4+13]&(syn|ack) == syn && fresh()
	}
	if p.echo() == echoReply {
		return false
	}
	// UDP and ping say nothing about their beginning: a flow is new if
	// it was not seen on the other way.
	if last, ok := n.stay[k]; ok && now.Sub(last) <= udpIdle {
		n.stay[k] = now
		return false
	}
	if fresh() {
		delete(n.stay, k)
		return true
	}
	if n.stay == nil {
		n.stay = map[flowKey]time.Time{}
	}
	if len(n.stay) >= maxStay {
		if now.Sub(n.staySwept) < sweepEvery {
			return false
		}
		n.staySwept = now
		for k, last := range n.stay {
			if now.Sub(last) > udpIdle {
				delete(n.stay, k)
			}
		}
		if len(n.stay) >= maxStay {
			// Rather a flow that changes its way than none that does.
			clear(n.stay)
		}
	}
	n.stay[k] = now
	return false
}

// inner is this program's own place behind the NAT.
type inner struct {
	v4, v6 netip.Addr
	recv   func(pkt []byte)
}

// Inside gives this program a place among the devices: packets from v4 and
// v6 go to the next server with send, and recv gets the answers. Packets
// are dropped while there is no session.
func (n *Next) Inside(v4, v6 netip.Addr, recv func(pkt []byte)) (send func(pkt []byte)) {
	n.inner.Store(&inner{v4, v6, recv})
	return func(b []byte) {
		if l := n.link.Load(); l != nil {
			if p, ok := parse(b, false); ok && (p.src == v4 || p.src == v6) {
				n.forward(l, &p)
			}
		}
	}
}

var _ tunnel.BatchDevice = (*TakingDevice)(nil)

// TakingDevice is a network interface whose packets Next sees first
// (TakeNew): the session that reads from it gets the rest.
type TakingDevice struct {
	tunnel.BatchDevice
	Next *Next
}

func (d *TakingDevice) Read(b []byte) (int, error) {
	one := make([][]byte, 1)
	for {
		n, err := d.BatchDevice.Read(b)
		if err != nil || n == 0 {
			return n, err
		}
		if one[0] = b[:n]; len(d.Next.TakeNew(one)) > 0 {
			return n, nil
		}
	}
}

func (d *TakingDevice) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	pkts := make([][]byte, 0, len(bufs))
	for {
		n, err := d.BatchDevice.ReadBatch(bufs, sizes)
		if err != nil || n == 0 {
			return n, err
		}
		pkts = pkts[:0]
		for i := range n {
			pkts = append(pkts, bufs[i][:sizes[i]])
		}
		rest := d.Next.TakeNew(pkts)
		for i, p := range rest {
			// rest keeps the order, so nothing is overwritten that is
			// still to come.
			sizes[i] = copy(bufs[i], p)
		}
		if len(rest) > 0 {
			return len(rest), nil
		}
	}
}
