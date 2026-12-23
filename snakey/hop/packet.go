package hop

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// IP protocol numbers.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// packet is where the parts of an IP packet are.
type packet struct {
	b        []byte // the packet, without anything after its own length
	v6       bool
	proto    uint8
	l4       int // where the transport header starts
	src, dst netip.Addr
	frag     bool   // one part of a packet sent in parts
	first    bool   // the part with the transport header (true if !frag)
	id       uint32 // identification, if frag
	// late are the parts of the same packet that came before this one
	// (nat.leave, nat.enter).
	late [][]byte
}

// parse reads an IP packet. With part, b may end before the packet does,
// as the packet quoted in an ICMP error does.
func parse(b []byte, part bool) (p packet, ok bool) {
	if len(b) < 20 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		ihl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || total < ihl || ihl > len(b) || total > len(b) && !part {
			return p, false
		}
		p.b = b[:min(total, len(b))]
		p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		p.proto, p.l4 = b[9], ihl
		ff := binary.BigEndian.Uint16(b[6:])
		p.frag, p.first = ff&0x3fff != 0, ff&0x1fff == 0
		p.id = uint32(binary.BigEndian.Uint16(b[4:]))
		return p, true
	case 6:
		if len(b) < 40 {
			return p, false
		}
		total := 40 + int(binary.BigEndian.Uint16(b[4:]))
		if total > len(b) && !part {
			return p, false
		}
		p.b = b[:min(total, len(b))]
		p.v6, p.first = true, true
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		next, at := b[6], 40
		for {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if at+8 > len(p.b) {
					return p, false
				}
				next, at = p.b[at], at+8+int(p.b[at+1])*8
			case 44: // fragment
				if at+8 > len(p.b) || p.frag {
					return p, false
				}
				off := binary.BigEndian.Uint16(p.b[at+2:])
				p.frag, p.first = off&0xfff9 != 0, off&0xfff8 == 0
				p.id = binary.BigEndian.Uint32(p.b[at+4:])
				next, at = p.b[at], at+8
				if !p.first {
					// What follows is not a header.
					p.proto, p.l4 = next, at
					return p, at <= len(p.b)
				}
			default:
				p.proto, p.l4 = next, at
				return p, at <= len(p.b)
			}
		}
	}
	return p, false
}

// ports returns the packet's source and destination port. An ICMP echo has
// its identifier in place of the port of the side that asks, and 0 as the
// other one.
func (p *packet) ports() (src, dst uint16, ok bool) {
	h := p.b[p.l4:]
	if len(h) < 8 {
		return 0, 0, false
	}
	switch p.proto {
	case protoTCP, protoUDP:
		return binary.BigEndian.Uint16(h), binary.BigEndian.Uint16(h[2:]), true
	}
	switch p.echo() {
	case echoRequest:
		return binary.BigEndian.Uint16(h[4:]), 0, true
	case echoReply:
		return 0, binary.BigEndian.Uint16(h[4:]), true
	}
	return 0, 0, false
}

const (
	echoRequest = 1
	echoReply   = 2
)

// echo tells an ICMP echo request from a reply; 0 is neither.
func (p *packet) echo() int {
	if p.l4 >= len(p.b) {
		return 0
	}
	switch t := p.b[p.l4]; {
	case p.proto == protoICMP && !p.v6 && t == 8, p.proto == protoICMPv6 && p.v6 && t == 128:
		return echoRequest
	case p.proto == protoICMP && !p.v6 && t == 0, p.proto == protoICMPv6 && p.v6 && t == 129:
		return echoReply
	}
	return 0
}

// icmpError reports whether the packet is an ICMP message about another
// packet, which it quotes from its ninth byte on.
func (p *packet) icmpError() bool {
	if p.frag || p.l4+8 > len(p.b) {
		return false
	}
	t := p.b[p.l4]
	if p.v6 {
		return p.proto == protoICMPv6 && t >= 1 && t <= 4
	}
	return p.proto == protoICMP && (t == 3 || t == 4 || t == 11 || t == 12)
}

// sumAt is where the transport checksum is, or -1.
func (p *packet) sumAt() int {
	at := -1
	switch p.proto {
	case protoTCP:
		at = p.l4 + 16
	case protoUDP:
		at = p.l4 + 6
	case protoICMP, protoICMPv6:
		at = p.l4 + 2
	}
	if at+2 > len(p.b) {
		return -1
	}
	return at
}

// setAddr replaces the source (or destination) address and sets the
// checksums right, the transport one if the packet holds it.
func (p *packet) setAddr(source bool, a netip.Addr) {
	at, n := 16, 4
	if source {
		at = 12
	}
	if p.v6 {
		at, n = 24, 16
		if source {
			at = 8
		}
	}
	var old [16]byte
	copy(old[:], p.b[at:at+n])
	if p.v6 {
		b := a.As16()
		copy(p.b[at:], b[:])
	} else {
		b := a.As4()
		copy(p.b[at:], b[:])
	}
	if !p.v6 {
		adjust(p.b[10:12], old[:n], p.b[at:at+n])
	}
	// ICMP (not ICMPv6) leaves the addresses out of its checksum.
	if p.first && p.proto != protoICMP {
		p.adjustL4(old[:n], p.b[at:at+n])
	}
	if source {
		p.src = a
	} else {
		p.dst = a
	}
}

// setPort replaces a 2 byte field of the transport header and sets its
// checksum right.
func (p *packet) setPort(at int, port uint16) {
	f := p.b[p.l4+at : p.l4+at+2]
	old := [2]byte(f)
	binary.BigEndian.PutUint16(f, port)
	p.adjustL4(old[:], f)
}

// setID replaces an IPv4 packet's identification.
func (p *packet) setID(id uint16) {
	old := [2]byte(p.b[4:6])
	binary.BigEndian.PutUint16(p.b[4:], id)
	adjust(p.b[10:12], old[:], p.b[4:6])
}

func (p *packet) adjustL4(old, now []byte) {
	at := p.sumAt()
	if at < 0 {
		return
	}
	sum := p.b[at : at+2]
	if p.proto == protoUDP && sum[0]|sum[1] == 0 {
		return // sent without a checksum
	}
	adjust(sum, old, now)
	if p.proto == protoUDP && sum[0]|sum[1] == 0 {
		sum[0], sum[1] = 0xff, 0xff // 0 would mean none
	}
}

// adjust corrects a checksum for data that changed from old to now, both
// of the same even length (RFC 1624, equation 3).
func adjust(sum, old, now []byte) {
	s := uint32(^binary.BigEndian.Uint16(sum))
	for i := 0; i < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:])) + uint32(binary.BigEndian.Uint16(now[i:]))
	}
	binary.BigEndian.PutUint16(sum, ^fold(s))
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// add sums b as 16 bit words onto s.
func add(s uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// icmpSum computes the checksum over an ICMP message (its checksum field
// included: 0 then means the message is intact).
func (p *packet) icmpSum() uint16 {
	var s uint32
	if p.v6 {
		s = add(s, p.b[8:40])
		s += uint32(len(p.b)-p.l4) + protoICMPv6
	}
	return ^fold(add(s, p.b[p.l4:]))
}

// resetICMP computes the checksum of an ICMP message anew.
func (p *packet) resetICMP() {
	f := p.b[p.l4+2 : p.l4+4]
	f[0], f[1] = 0, 0
	binary.BigEndian.PutUint16(f, p.icmpSum())
}

// hopLimit takes one off the packet's TTL or hop limit. It returns false,
// and changes nothing, when the packet may not go any further.
func (p *packet) hopLimit() bool {
	if p.v6 {
		if p.b[7] <= 1 {
			return false
		}
		p.b[7]--
		return true
	}
	if p.b[8] <= 1 {
		return false
	}
	old := [2]byte(p.b[8:10])
	p.b[8]--
	adjust(p.b[10:12], old[:], p.b[8:10])
	return true
}

// mayCut reports whether a packet that is too large may be sent on in
// parts: IPv4 without the "don't fragment" bit.
func (p *packet) mayCut() bool { return !p.v6 && p.b[6]&0x40 == 0 }

// cut splits an IPv4 packet into parts of at most mtu bytes (RFC 791,
// section 3.2). The packet may be a part itself.
func cut(b []byte, mtu int) (parts [][]byte) {
	ihl := int(b[0]&15) * 4
	step := (mtu - ihl) &^ 7
	if step <= 0 {
		return nil
	}
	ff := binary.BigEndian.Uint16(b[6:])
	head := slices.Clone(b[:ihl])
	for at := ihl; at < len(b); at += step {
		end := min(at+step, len(b))
		p := append(slices.Clone(head), b[at:end]...)
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		f := ff + uint16((at-ihl)/8)
		if end < len(b) {
			f |= 0x2000 // more parts follow
		}
		binary.BigEndian.PutUint16(p[6:], f)
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^fold(add(0, p[:ihl])))
		parts = append(parts, p)
		if at == ihl {
			firstOnly(head[20:])
		}
	}
	return parts
}

// firstOnly turns the options that only the first part carries into
// padding (1, no operation).
func firstOnly(opts []byte) {
	for len(opts) > 0 {
		n := 1
		if opts[0] > 1 {
			if len(opts) < 2 || opts[1] < 2 || int(opts[1]) > len(opts) {
				return
			}
			n = int(opts[1])
		} else if opts[0] == 0 {
			return
		}
		if opts[0]&0x80 == 0 {
			for i := range n {
				opts[i] = 1
			}
		}
		opts = opts[n:]
	}
}

// reason is why a packet is not passed on.
type reason int

const (
	noRoute reason = iota
	tooBig
	expired
)

// refuse makes the ICMP message that tells a packet's sender why it was
// not passed on, from the address from. It returns nil where none may be
// sent (RFC 1122 section 3.2.2, RFC 4443 section 2.4).
func (p *packet) refuse(from netip.Addr, why reason, mtu int) []byte {
	if from.Is4() == p.v6 || !p.first || p.icmpError() || !p.dst.IsGlobalUnicast() || !p.src.IsGlobalUnicast() {
		return nil
	}
	if p.v6 {
		quote := p.b[:min(len(p.b), 1280-48)]
		m := make([]byte, 48+len(quote))
		m[0], m[6], m[7] = 0x60, protoICMPv6, 64
		binary.BigEndian.PutUint16(m[4:], uint16(8+len(quote)))
		copy(m[8:], from.AsSlice())
		copy(m[24:], p.src.AsSlice())
		copy(m[48:], quote)
		switch why {
		case noRoute:
			m[40] = 1 // no route to destination
		case tooBig:
			m[40] = 2
			binary.BigEndian.PutUint32(m[44:], uint32(mtu))
		case expired:
			m[40] = 3
		}
		q := packet{b: m, v6: true, l4: 40}
		q.resetICMP()
		return m
	}
	quote := p.b[:min(len(p.b), 576-28)]
	m := make([]byte, 28+len(quote))
	m[0], m[8], m[9] = 0x45, 64, protoICMP
	binary.BigEndian.PutUint16(m[2:], uint16(len(m)))
	copy(m[12:], from.AsSlice())
	copy(m[16:], p.src.AsSlice())
	copy(m[28:], quote)
	switch why {
	case noRoute:
		m[20] = 3 // network unreachable
	case tooBig:
		m[20], m[21] = 3, 4
		binary.BigEndian.PutUint16(m[26:], uint16(mtu))
	case expired:
		m[20] = 11
	}
	binary.BigEndian.PutUint16(m[10:], ^fold(add(0, m[:20])))
	q := packet{b: m, l4: 20}
	q.resetICMP()
	return m
}
