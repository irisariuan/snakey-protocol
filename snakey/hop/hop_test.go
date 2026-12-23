package hop

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func nets(s ...string) (out []netip.Prefix) {
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestRule(t *testing.T) {
	all := Rule{Own: nets("10.99.0.0/24", "0.0.0.0/0", "192.168.0.0/16")}
	some := Rule{Own: nets("10.99.0.0/24", "0.0.0.0/0", "192.168.0.0/16"), Routes: nets("192.168.7.0/24", "172.16.0.0/12", "10.99.0.0/24")}
	halves := Rule{Own: nets("0.0.0.0/1", "128.0.0.0/1")}
	for _, c := range []struct {
		r    Rule
		dst  string
		want bool
	}{
		{all, "1.1.1.1", true}, {all, "2001:db8::1", true}, {all, "10.99.0.1", false}, {all, "192.168.7.1", false},
		{all, "224.0.0.1", false}, {all, "255.255.255.255", false}, {all, "fe80::1", false}, {all, "ff02::1", false},
		{some, "1.1.1.1", false}, {some, "192.168.7.1", true}, {some, "192.168.8.1", false}, {some, "172.17.0.1", true},
		{some, "10.99.0.1", false}, {some, "2001:db8::1", false},
		{halves, "1.1.1.1", true}, {halves, "200.1.1.1", true},
	} {
		if got := c.r.Onward(ip(c.dst)); got != c.want {
			t.Errorf("%v to %s: onward %v, want %v", c.r, c.dst, got, c.want)
		}
	}
	if !all.Covered(nets("192.168.7.0/24")[0]) || all.Covered(nets("0.0.0.0/0")[0]) || all.Covered(nets("192.0.0.0/8")[0]) {
		t.Error("Covered")
	}
}

// build makes an IP packet with right checksums. ext puts a destination
// options header into an IPv6 packet.
func build(proto uint8, src, dst string, l4 []byte, ext bool) []byte {
	s, d := ip(src), ip(dst)
	var b []byte
	at := 20
	if s.Is4() {
		b = make([]byte, 20, 20+len(l4))
		b[0], b[8], b[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(b[2:], uint16(20+len(l4)))
		copy(b[12:], s.AsSlice())
		copy(b[16:], d.AsSlice())
		binary.BigEndian.PutUint16(b[10:], ^fold(add(0, b)))
	} else {
		b = make([]byte, 40)
		b[0], b[6], b[7] = 0x60, proto, 64
		copy(b[8:], s.AsSlice())
		copy(b[24:], d.AsSlice())
		if ext {
			b[6] = 60
			b = append(b, proto, 0, 1, 4, 0, 0, 0, 0)
		}
		at = len(b)
		binary.BigEndian.PutUint16(b[4:], uint16(at-40+len(l4)))
	}
	b = append(b, l4...)
	p, ok := parse(b, false)
	if !ok {
		panic("bad packet")
	}
	if sum := p.sumAt(); sum >= 0 {
		b[sum], b[sum+1] = 0, 0
		binary.BigEndian.PutUint16(b[sum:], l4Sum(&p))
	}
	return b
}

// l4Sum computes the transport checksum the long way.
func l4Sum(p *packet) uint16 {
	var s uint32
	if p.proto != protoICMP {
		s = add(add(0, p.src.AsSlice()), p.dst.AsSlice())
		s += uint32(p.proto) + uint32(len(p.b)-p.l4)
	}
	return ^fold(add(s, p.b[p.l4:]))
}

func check(t *testing.T, b []byte) packet {
	t.Helper()
	p, ok := parse(b, false)
	if !ok {
		t.Fatalf("not a packet: %x", b)
	}
	if !p.v6 && fold(add(0, b[:p.l4])) != 0xffff {
		t.Errorf("wrong IP checksum: %x", b)
	}
	if !p.frag && p.sumAt() >= 0 && l4Sum(&p) != 0 {
		t.Errorf("wrong transport checksum: %x", b)
	}
	return p
}

func tcp(sport, dport uint16, flags byte) []byte {
	b := make([]byte, 24)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	b[12], b[13] = 0x50, flags
	copy(b[20:], "data")
	return b
}

func udp(sport, dport uint16, data string) []byte {
	b := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], data)
	return b
}

func echo(kind byte, id uint16) []byte {
	b := make([]byte, 13)
	b[0] = kind
	binary.BigEndian.PutUint16(b[4:], id)
	copy(b[8:], "hello")
	return b
}

const (
	out4, out6 = "10.98.0.7", "fd98::7"
	in4, in4b  = "10.99.0.2", "10.99.0.3"
	in6        = "fd99::2"
	peer4      = "1.2.3.4"
	peer6      = "2001:db8::4"
)

func testNAT() *nat {
	n := newNAT()
	n.setOuter(ip(out4), ip(out6))
	return n
}

func mustLeave(t *testing.T, n *nat, b []byte) packet {
	t.Helper()
	p, ok := parse(b, false)
	if !ok || !n.leave(&p) {
		t.Fatalf("not passed on: %x", b)
	}
	return check(t, b)
}

func mustEnter(t *testing.T, n *nat, b []byte) packet {
	t.Helper()
	p, ok := parse(b, false)
	if !ok || !n.enter(&p) {
		t.Fatalf("answer not taken: %x", b)
	}
	return check(t, b)
}

func enters(n *nat, b []byte) bool { p, ok := parse(b, false); return ok && n.enter(&p) }
func leaves(n *nat, b []byte) bool { p, ok := parse(b, false); return ok && n.leave(&p) }

func TestNATBothWays(t *testing.T) {
	for _, c := range []struct {
		name          string
		in, out, peer string
		proto         uint8
		ask           []byte
		answer        func(port uint16) []byte
		ext           bool
	}{
		{"tcp4", in4, out4, peer4, protoTCP, tcp(5000, 443, 2), func(p uint16) []byte { return tcp(443, p, 0x12) }, false},
		{"udp4", in4, out4, peer4, protoUDP, udp(5000, 53, "odd"), func(p uint16) []byte { return udp(53, p, "answer") }, false},
		{"ping4", in4, out4, peer4, protoICMP, echo(8, 5000), func(p uint16) []byte { return echo(0, p) }, false},
		{"tcp6", in6, out6, peer6, protoTCP, tcp(5000, 443, 2), func(p uint16) []byte { return tcp(443, p, 0x12) }, true},
		{"udp6", in6, out6, peer6, protoUDP, udp(5000, 53, "odd"), func(p uint16) []byte { return udp(53, p, "answer") }, true},
		{"ping6", in6, out6, peer6, protoICMPv6, echo(128, 5000), func(p uint16) []byte { return echo(129, p) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := testNAT()
			p := mustLeave(t, n, build(c.proto, c.in, c.peer, slices.Clone(c.ask), c.ext))
			port, _, _ := p.ports()
			if p.src != ip(c.out) || p.dst != ip(c.peer) || port != 5000 {
				t.Fatalf("left as %v:%d to %v", p.src, port, p.dst)
			}
			a := mustEnter(t, n, build(c.proto, c.peer, c.out, c.answer(port), c.ext))
			if _, dport, _ := a.ports(); a.src != ip(c.peer) || a.dst != ip(c.in) || dport != 5000 {
				t.Fatalf("came back to %v:%d", a.dst, dport)
			}
			// Someone else, or another port, gets nothing in.
			other := "9.9.9.9"
			if p.v6 {
				other = "2001:db8::9"
			}
			if enters(n, build(c.proto, other, c.out, c.answer(port), c.ext)) || enters(n, build(c.proto, c.peer, c.out, c.answer(port+1), c.ext)) {
				t.Error("a packet of no flow got in")
			}
		})
	}
}

func TestNATPorts(t *testing.T) {
	n := testNAT()
	a := mustLeave(t, n, build(protoUDP, in4, peer4, udp(5000, 1, "x"), false))
	b := mustLeave(t, n, build(protoUDP, in4b, peer4, udp(5000, 1, "x"), false))
	pa, _, _ := a.ports()
	pb, _, _ := b.ports()
	if pa == pb {
		t.Fatal("two devices got the same port")
	}
	// One socket of a device looks the same to every peer.
	c := mustLeave(t, n, build(protoUDP, in4b, "8.8.8.8", udp(5000, 1, "x"), false))
	if pc, _, _ := c.ports(); pc != pb {
		t.Errorf("port %d to one peer, %d to another", pb, pc)
	}
	if got := mustEnter(t, n, build(protoUDP, peer4, out4, udp(1, pb, "y"), false)); got.dst != ip(in4b) {
		t.Errorf("answer went to %v", got.dst)
	}
	// No checksum stays no checksum.
	raw := build(protoUDP, in4, peer4, udp(5000, 1, "x"), false)
	raw[26], raw[27] = 0, 0
	p, _ := parse(raw, false)
	if !n.leave(&p) || raw[26]|raw[27] != 0 {
		t.Error("made up a UDP checksum")
	}
	// Protocols without ports are not passed on.
	if leaves(n, build(47, in4, peer4, make([]byte, 20), false)) {
		t.Error("GRE went out")
	}
}

func TestNATForgets(t *testing.T) {
	n := testNAT()
	now := time.Now()
	n.now = func() time.Time { return now }
	mustLeave(t, n, build(protoUDP, in4, peer4, udp(1, 1, "x"), false))
	open := mustLeave(t, n, build(protoTCP, in4, peer4, tcp(2000, 443, 2), false))
	port, _, _ := open.ports()
	mustEnter(t, n, build(protoTCP, peer4, out4, tcp(443, port, 0x12), false))
	mustLeave(t, n, build(protoTCP, in4, peer4, tcp(3000, 443, 2), false)) // never answered
	now = now.Add(5 * time.Minute)
	mustLeave(t, n, build(protoICMP, in4, peer4, echo(8, 7), false))
	if len(n.out) != 2 || len(n.back) != 2 || len(n.sockets) != 2 || len(n.ports) != 2 || n.inner[ip(in4)] != 2 {
		t.Errorf("kept %d flows, %d back, %d sockets, %d ports, %v", len(n.out), len(n.back), len(n.sockets), len(n.ports), n.inner)
	}
	mustEnter(t, n, build(protoTCP, peer4, out4, tcp(443, port, 0x11), false))
	mustLeave(t, n, build(protoTCP, in4, peer4, tcp(2000, 443, 0x11), false))
	now = now.Add(5 * time.Minute)
	mustLeave(t, n, build(protoICMP, in4, peer4, echo(8, 8), false))
	if len(n.out) != 1 {
		t.Errorf("a closed connection stays: %d flows", len(n.out))
	}
	// Another outer address: nothing from before may match.
	n.setOuter(ip("10.98.0.8"), netip.Addr{})
	if len(n.out)+len(n.back)+len(n.ports) != 0 {
		t.Error("flows outlived their address")
	}
	if leaves(n, build(protoUDP, in6, peer6, udp(1, 1, "x"), false)) {
		t.Error("IPv6 left without an address")
	}
}

func TestNATLimit(t *testing.T) {
	n := testNAT()
	for i := range maxPerInner {
		n.open(flowKey{proto: protoUDP, port: uint16(i), peerPort: 1, addr: ip(in4), peer: ip(peer4)}, time.Now())
	}
	if leaves(n, build(protoUDP, in4, peer4, udp(60000, 1, "x"), false)) {
		t.Error("one device went past its limit")
	}
	mustLeave(t, n, build(protoUDP, in4b, peer4, udp(60000, 1, "x"), false))

	// All ports taken: refused at once.
	n.used[usedKey{protoUDP, false}] = 65536 - lowPort
	if _, ok := n.freePort(usedKey{protoUDP, false}, 0); ok {
		t.Error("a port although none is free")
	}
}

// split cuts an IPv4 packet into two parts.
func split(b []byte, at int) (one, two []byte) {
	part := func(data []byte, off int, more bool) []byte {
		p := append(slices.Clone(b[:20]), data...)
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		binary.BigEndian.PutUint16(p[4:], 77)
		ff := uint16(off / 8)
		if more {
			ff |= 0x2000
		}
		binary.BigEndian.PutUint16(p[6:], ff)
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^fold(add(0, p[:20])))
		return p
	}
	return part(b[20:20+at], 0, true), part(b[20+at:], at, false)
}

func join(one, two []byte) []byte {
	b := append(slices.Clone(one), two[20:]...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[6], b[7], b[10], b[11] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(b[10:], ^fold(add(0, b[:20])))
	return b
}

func TestNATFragments(t *testing.T) {
	n := testNAT()
	one, two := split(build(protoUDP, in4, peer4, udp(5000, 53, "a longer message in two parts"), false), 16)
	// The later part comes first and waits.
	if leaves(n, slices.Clone(two)) {
		t.Error("a later part went out before the first one")
	}
	late := func(first []byte, pass func(*packet) bool) []byte {
		t.Helper()
		p, ok := parse(first, false)
		if !ok || !pass(&p) || len(p.late) != 1 {
			t.Fatalf("the part that waited did not follow: %d", len(p.late))
		}
		return p.late[0]
	}
	two = late(one, n.leave)
	check(t, one)
	check(t, two)
	p := check(t, join(one, two))
	port, _, _ := p.ports()
	one, two = split(build(protoUDP, peer4, out4, udp(53, port, "an answer that comes in two parts"), false), 16)
	again := [][]byte{slices.Clone(one), slices.Clone(two)}
	mustEnter(t, n, one)
	mustEnter(t, n, two)
	if p := check(t, join(one, two)); p.dst != ip(in4) {
		t.Errorf("came back to %v", p.dst)
	}
	n.clear()
	mustLeave(t, n, build(protoUDP, in4, peer4, udp(port, 53, "x"), false))
	if enters(n, again[1]) {
		t.Error("a later part came in before the first one")
	}
	two = late(again[0], n.enter)
	if p := check(t, join(again[0], two)); p.dst != ip(in4) {
		t.Errorf("came back to %v", p.dst)
	}
}

// TestNATManyFragments: a device that sends many packets in parts does not
// run into a limit, and does not take the place of another one's.
func TestNATManyFragments(t *testing.T) {
	n := testNAT()
	parts := func(src string, id uint16) (one, two []byte) {
		one, two = split(build(protoUDP, src, peer4, udp(5000, 53, "a longer message in two parts"), false), 16)
		for _, b := range [][]byte{one, two} {
			binary.BigEndian.PutUint16(b[4:], id)
			b[10], b[11] = 0, 0
			binary.BigEndian.PutUint16(b[10:], ^fold(add(0, b[:20])))
		}
		return one, two
	}
	b1, b2 := parts(in4b, 9)
	mustLeave(t, n, b1)
	for i := range 3 * fragsPerInner {
		one, two := parts(in4, uint16(i))
		mustLeave(t, n, one)
		mustLeave(t, n, two)
		// Later parts alone pile up.
		_, lone := parts(in4, uint16(i+10000))
		leaves(n, lone)
	}
	mustLeave(t, n, b2)
	if len(n.frags) != fragsPerInner+1 || len(n.held) != heldPerSender {
		t.Errorf("%d packets in parts remembered, %d parts wait", len(n.frags), len(n.held))
	}
	now := time.Now().Add(time.Minute)
	n.sweep(now)
	if len(n.frags)+len(n.fragsOf)+len(n.held) != 0 {
		t.Errorf("not forgotten: %d %d %d", len(n.frags), len(n.fragsOf), len(n.held))
	}
}

// TestNATFragmentIDs: packets in parts of two devices to one peer with the
// same number do not mix outside.
func TestNATFragmentIDs(t *testing.T) {
	n := testNAT()
	seen := map[uint16]bool{}
	for _, src := range []string{in4, in4b} {
		one, two := split(build(protoUDP, src, peer4, udp(5000, 53, "a longer message in two parts"), false), 16)
		again := slices.Clone(one)
		mustLeave(t, n, one)
		mustLeave(t, n, again) // twice
		mustLeave(t, n, two)
		check(t, join(one, two))
		id := binary.BigEndian.Uint16(one[4:])
		if id != binary.BigEndian.Uint16(two[4:]) || seen[id] {
			t.Errorf("number %d used twice or not by both parts", id)
		}
		seen[id] = true
	}
}

// split6 cuts an IPv6 packet without extension headers into two parts;
// next is the header the fragment header names.
func split6(b []byte, next byte, at int) (one, two []byte) {
	part := func(data []byte, off uint16) []byte {
		p := append(slices.Clone(b[:40]), next, 0, byte(off>>8), byte(off), 0, 0, 0, 7)
		p = append(p, data...)
		p[6] = 44
		binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		return p
	}
	return part(b[40:40+at], 1), part(b[40+at:], uint16(at))
}

// TestNextMTUChanges: what waited in the NAT for a session that took larger
// packets does no harm in one that takes only smaller ones.
func TestNextMTUChanges(t *testing.T) {
	n := NewNext(Rule{}, []netip.Addr{ip("fd99::1")}, func([]byte) {})
	n.MTU = func(netip.Addr) int { return 1180 }
	n.nat.setOuter(ip(out4), ip(out6))
	all := nets("::/0")
	at := func(mtu int) *link {
		l := &link{v4: true, v6: true, mtu: mtu, q: make(chan []byte, 16), ctx: t.Context()}
		l.routes.Store(&all)
		return l
	}
	// The first part has destination options after the fragment header.
	raw := build(protoUDP, in6, peer6, udp(5000, 53, string(make([]byte, 2560))), true)
	one, two := split6(raw, 60, 1280)
	big, small := at(1372), at(1300)
	n.pass(big, two)
	if len(n.nat.held) != 1 || len(big.q) != 0 {
		t.Fatalf("%d held, %d sent", len(n.nat.held), len(big.q))
	}
	one, _ = split6(raw, 60, 1200)
	n.pass(small, one)
	if len(n.nat.held) != 0 || len(small.q) != 1 {
		t.Errorf("%d held, %d sent", len(n.nat.held), len(small.q))
	}
	// An error to the next server that is larger than it takes.
	tiny := at(1200)
	mustLeave(t, n.nat, build(protoUDP, in6, peer6, udp(5001, 53, "x"), false))
	(&linkDevice{n: n, l: tiny}).Write(build(protoUDP, peer6, out6, udp(53, 5001, string(make([]byte, 1142))), false))
}

func FuzzNext(f *testing.F) {
	f.Add(build(protoUDP, in4, peer4, udp(5000, 53, string(make([]byte, 200))), false), build(protoUDP, peer4, out4, udp(53, 5000, string(make([]byte, 300))), false), uint16(100), uint16(150))
	f.Add(build(protoUDP, in6, peer6, udp(5000, 53, string(make([]byte, 200))), true), build(protoUDP, peer6, out6, udp(53, 5000, string(make([]byte, 300))), false), uint16(100), uint16(150))
	one, two := split6(build(protoUDP, in6, peer6, udp(5000, 53, string(make([]byte, 200))), true), 60, 80)
	f.Add(two, one, uint16(300), uint16(90))
	all := nets("0.0.0.0/0", "::/0")
	f.Fuzz(func(t *testing.T, a, b []byte, m1, m2 uint16) {
		n := NewNext(Rule{}, []netip.Addr{ip("10.99.0.1"), ip("fd99::1")}, func([]byte) {})
		n.MTU = func(netip.Addr) int { return int(m2) }
		n.nat.setOuter(ip(out4), ip(out6))
		for _, m := range []uint16{m1, m2} {
			l := &link{v4: true, v6: true, mtu: int(m), q: make(chan []byte, 64), ctx: t.Context()}
			l.routes.Store(&all)
			for _, p := range [][]byte{a, b} {
				n.Take([][]byte{slices.Clone(p)})
				n.pass(l, slices.Clone(p))
				(&linkDevice{n: n, l: l}).Write(slices.Clone(p))
			}
			for len(l.q) > 0 {
				if p := <-l.q; len(p) > int(m) {
					t.Fatalf("%d bytes for an MTU of %d", len(p), m)
				}
			}
		}
	})
}

func TestCut(t *testing.T) {
	whole := build(protoUDP, in4, peer4, udp(5000, 53, string(make([]byte, 3000))), false)
	// Options: a record route (first part only), then a security option
	// (every part).
	opts := []byte{7, 7, 4, 0, 0, 0, 0, 130, 4, 1, 2, 0}
	whole = append(append(slices.Clone(whole[:20]), opts...), whole[20:]...)
	whole[0] = 0x48
	binary.BigEndian.PutUint16(whole[2:], uint16(len(whole)))
	whole[10], whole[11] = 0, 0
	binary.BigEndian.PutUint16(whole[10:], ^fold(add(0, whole[:32])))
	for _, mtu := range []int{576, 1280, 1281} {
		var data []byte
		var again [][]byte
		for _, p := range cut(whole, mtu) {
			again = append(again, cut(p, 300)...) // a part cut again
		}
		for _, parts := range [][][]byte{cut(whole, mtu), again} {
			data = data[:0]
			for i, b := range parts {
				ff := binary.BigEndian.Uint16(b[6:])
				if len(b) > mtu || fold(add(0, b[:32])) != 0xffff || int(ff&0x1fff)*8 != len(data) || (ff&0x2000 != 0) != (i < len(parts)-1) {
					t.Fatalf("part %d of %d for %d: %x", i, len(parts), mtu, b[:32])
				}
				if want := append(slices.Repeat([]byte{1}, 7), opts[7:]...); i > 0 && !bytes.Equal(b[20:32], want) {
					t.Fatalf("options of a later part: %x", b[20:32])
				}
				data = append(data, b[32:]...)
			}
			if !bytes.Equal(data, whole[32:]) {
				t.Errorf("mtu %d: the data changed", mtu)
			}
		}
	}
}

func TestNATErrors(t *testing.T) {
	for _, c := range []struct{ in, inB, out, peer, router string }{
		{in4, in4b, out4, peer4, "5.5.5.5"}, {in6, "fd99::3", out6, peer6, "2001:db8::5"},
	} {
		n := testNAT()
		mustLeave(t, n, build(protoUDP, c.inB, c.peer, udp(5000, 9, "x"), false)) // takes the port
		orig := build(protoUDP, c.in, c.peer, udp(5000, 9, "too big"), false)
		sent := slices.Clone(orig)
		mustLeave(t, n, sent)
		s, _ := parse(sent, false)
		e := s.refuse(ip(c.router), tooBig, 1200)
		if e == nil {
			t.Fatal("no error made")
		}
		check(t, e)
		p := mustEnter(t, n, e)
		if p.dst != ip(c.in) || p.src != ip(c.router) {
			t.Fatalf("error went %v to %v", p.src, p.dst)
		}
		if got := p.b[p.l4+8:]; !bytes.Equal(got, orig) {
			t.Errorf("quoted\n%x, sent\n%x", got, orig)
		}
		// A damaged error must not come out intact.
		e = s.refuse(ip(c.router), tooBig, 1200)
		e[len(e)-1] ^= 1
		if enters(n, e) {
			t.Error("a damaged error was passed on")
		}
		// The device refuses an answer.
		port, _, _ := s.ports()
		ans := build(protoUDP, c.peer, c.out, udp(9, port, "answer"), false)
		want := slices.Clone(ans)
		a := mustEnter(t, n, ans)
		e = a.refuse(ip(c.router), noRoute, 0)
		// It is the device itself that says so.
		ep, _ := parse(e, false)
		ep.setAddr(true, ip(c.in))
		ep.resetICMP()
		ep.src, ep.dst = ip(c.in), ip(c.peer)
		back := mustLeave(t, n, e)
		if got := back.b[back.l4+8:]; back.src != ip(c.out) || !bytes.Equal(got, want) {
			t.Errorf("from %v, quoted\n%x, sent\n%x", back.src, got, want)
		}
	}
}

func FuzzNAT(f *testing.F) {
	f.Add(build(protoTCP, in4, peer4, tcp(1, 2, 2), false))
	f.Add(build(protoUDP, in6, peer6, udp(1, 2, "x"), true))
	f.Add(build(protoICMP, in4, peer4, echo(8, 1), false))
	p, _ := parse(build(protoUDP, peer4, out4, udp(1, 2, "x"), false), false)
	f.Add(p.refuse(ip("5.5.5.5"), tooBig, 1200))
	f.Fuzz(func(t *testing.T, b []byte) {
		n := testNAT()
		p, ok := parse(b, false)
		if !ok {
			return
		}
		p.refuse(ip("5.5.5.5"), expired, 0)
		p.refuse(ip("2001:db8::5"), expired, 0)
		n.leave(&p)
		p, _ = parse(b, false)
		n.enter(&p)
	})
}

// peerSession is a session whose other side is the test.
type peerSession struct {
	live   tunnel.Live
	sent   chan []byte // to the next server
	recv   chan []byte // from it
	closed chan struct{}
	once   sync.Once
}

func newPeer(p tunnel.Params) *peerSession {
	s := &peerSession{sent: make(chan []byte, 16), recv: make(chan []byte, 16), closed: make(chan struct{})}
	s.live.Store(p)
	return s
}

func (s *peerSession) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-s.recv:
		return copy(b, p), nil
	case <-s.closed:
		return 0, io.EOF
	}
}
func (s *peerSession) WritePacket(b []byte) ([]byte, error) {
	s.sent <- slices.Clone(b)
	return nil, nil
}
func (s *peerSession) Params() tunnel.Params    { return s.live.Load() }
func (s *peerSession) Changed() <-chan struct{} { return s.live.Changed() }
func (s *peerSession) Transport() string        { return "test" }
func (s *peerSession) Peer() string             { return "test" }
func (s *peerSession) Underlay() netip.Addr     { return netip.Addr{} }
func (s *peerSession) Close() error             { s.once.Do(func() { close(s.closed) }); return nil }

func get(t *testing.T, c chan []byte) []byte {
	t.Helper()
	select {
	case p := <-c:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no packet")
		return nil
	}
}

func TestNext(t *testing.T) {
	back := make(chan []byte, 16)
	n := NewNext(Rule{Own: nets("10.99.0.0/24", "0.0.0.0/0")}, []netip.Addr{ip("10.99.0.1")}, func(p []byte) { back <- slices.Clone(p) })
	pkt := func(dst string) []byte { return build(protoUDP, in4, dst, udp(5000, 53, "ask"), false) }

	// No session yet: what would go on is dropped, never handed back.
	if rest := n.Take([][]byte{pkt(peer4), pkt("10.99.0.3")}); len(rest) != 1 || !bytes.Equal(rest[0], pkt("10.99.0.3")) {
		t.Fatalf("without a session, %d packets stay", len(rest))
	}

	n.MTU = func(a netip.Addr) int { return 1000 }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	params := tunnel.Params{Addresses: nets(out4 + "/32"), Routes: nets("1.0.0.0/8", "10.50.0.0/24"), MTU: 1280}
	s := newPeer(params)
	told := make(chan tunnel.Params, 4)
	done := make(chan error, 1)
	go func() { done <- n.Serve(ctx, s, func(p tunnel.Params) { told <- p }) }()
	<-told

	if rest := n.Take([][]byte{pkt(peer4)}); len(rest) != 0 {
		t.Fatal("a packet for the next server stayed")
	}
	p := check(t, get(t, s.sent))
	port, _, _ := p.ports()
	if p.src != ip(out4) || p.b[8] != 63 {
		t.Errorf("from %v with TTL %d", p.src, p.b[8])
	}
	s.recv <- build(protoUDP, peer4, out4, udp(53, port, "answer"), false)
	if p := check(t, get(t, back)); p.dst != ip(in4) || p.b[8] != 63 {
		t.Errorf("answer to %v with TTL %d", p.dst, p.b[8])
	}

	refused := func(b []byte, kind, code byte) packet {
		t.Helper()
		if rest := n.Take([][]byte{b}); len(rest) != 0 {
			t.Fatal("stayed")
		}
		p := check(t, get(t, back))
		if p.dst != ip(in4) || p.src != ip("10.99.0.1") || p.b[20] != kind || p.b[21] != code {
			t.Errorf("answer %x", p.b)
		}
		return p
	}
	refused(pkt("9.9.9.9"), 3, 0)
	old := pkt(peer4)
	q, _ := parse(old, false)
	for q.hopLimit() {
	}
	refused(old, 11, 0)
	// The next server's own services are not for devices, its DNS is.
	n.SetServers([]netip.Addr{ip("1.0.0.7")}, nil, 7444)
	refused(build(protoTCP, in4, "1.0.0.7", tcp(5000, 7444, 2), false), 3, 0)
	refused(build(protoUDP, in4, "1.0.0.7", udp(5000, 7444, "x"), false), 3, 0)
	n.Take([][]byte{pkt("1.0.0.7"), build(protoICMP, in4, "1.0.0.7", echo(8, 1), false)})
	get(t, s.sent)
	get(t, s.sent)

	// One that does not say its address: the port is closed at every private one.
	n.SetServers(nil, []netip.Addr{ip("1.0.0.8")}, 7444)
	refused(build(protoTCP, in4, "10.50.0.1", tcp(5000, 7444, 2), false), 3, 0)
	refused(build(protoTCP, in4, "1.0.0.8", tcp(5000, 7444, 2), false), 3, 0)
	for _, b := range [][]byte{build(protoTCP, in4, "10.50.0.1", tcp(5000, 443, 2), false), build(protoTCP, in4, "1.0.0.7", tcp(5001, 7444, 2), false)} {
		n.Take([][]byte{b})
		get(t, s.sent)
	}

	// Too large: cut without the "don't fragment" bit, refused with it.
	large := func(src, dst string, l4 []byte, df bool) []byte {
		b := build(protoUDP, src, dst, l4, false)
		if df {
			b[6], b[10], b[11] = 0x40, 0, 0
			binary.BigEndian.PutUint16(b[10:], ^fold(add(0, b[:20])))
		}
		return b
	}
	n.Take([][]byte{large(in4, peer4, udp(5000, 53, string(make([]byte, 1300))), false)})
	one, two := get(t, s.sent), get(t, s.sent)
	check(t, join(one, two))
	big := refused(large(in4, peer4, udp(5000, 53, string(make([]byte, 1300))), true), 3, 4)
	if mtu := binary.BigEndian.Uint16(big.b[26:]); mtu != 1280 {
		t.Errorf("said MTU %d", mtu)
	}

	// The same on the way back, where the device takes only 1000 bytes.
	s.recv <- large(peer4, out4, udp(53, port, string(make([]byte, 1100))), false)
	one, two = get(t, back), get(t, back)
	if p := check(t, join(one, two)); p.dst != ip(in4) {
		t.Errorf("parts to %v", p.dst)
	}
	s.recv <- large(peer4, out4, udp(53, port, string(make([]byte, 1100))), true)
	if p := check(t, get(t, s.sent)); p.src != ip(out4) || p.dst != ip(peer4) || p.b[20] != 3 || p.b[21] != 4 || binary.BigEndian.Uint16(p.b[26:]) != 1000 {
		t.Errorf("the peer was told %x", p.b)
	}

	// The next server changes its routes.
	params.Routes = nets("0.0.0.0/0")
	s.live.Store(params)
	if p := <-told; !slices.Equal(p.Routes, params.Routes) {
		t.Errorf("told %v", p.Routes)
	}
	n.Take([][]byte{pkt("9.9.9.9")})
	get(t, s.sent)

	// The session ends: dropped again, and the flow goes on in the next.
	s.Close()
	<-done
	if rest := n.Take([][]byte{pkt(peer4)}); len(rest) != 0 {
		t.Error("a packet left here after the session ended")
	}
	s = newPeer(params)
	go func() { done <- n.Serve(ctx, s, func(p tunnel.Params) { told <- p }) }()
	<-told
	s.recv <- build(protoUDP, peer4, out4, udp(53, port, "late"), false)
	if p := check(t, get(t, back)); p.dst != ip(in4) {
		t.Errorf("late answer to %v", p.dst)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func BenchmarkNAT(b *testing.B) {
	n := testNAT()
	pkt := build(protoTCP, in4, peer4, append(tcp(5000, 443, 0x10), make([]byte, 1200)...), false)
	orig := slices.Clone(pkt)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for b.Loop() {
		copy(pkt[:44], orig)
		p, _ := parse(pkt, false)
		p.hopLimit()
		n.leave(&p)
	}
}
