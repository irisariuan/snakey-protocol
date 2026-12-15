package passthru

import (
	"encoding/binary"
	"testing"
)

var (
	dev = [4]byte{10, 99, 0, 2}
	web = [4]byte{93, 184, 216, 34}
)

func ipv4(src, dst [4]byte, proto byte, l4 []byte) []byte {
	p := make([]byte, 20+len(l4))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, proto
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	copy(p[20:], l4)
	return p
}

func tcp(sport, dport uint16, seq uint32, flags byte, payload []byte) []byte {
	h := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint32(h[4:8], seq)
	h[12] = 5 << 4
	h[13] = flags
	return append(h, payload...)
}

func udp(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	return append(h, payload...)
}

func record(typ byte, n int) []byte {
	b := make([]byte, 5+n)
	b[0], b[1], b[2] = typ, 3, 3
	binary.BigEndian.PutUint16(b[3:5], uint16(n))
	return b
}

const ack, syn, psh = 0x10, 0x02, 0x08

func TestTLSConnection(t *testing.T) {
	c := New()
	up := func(seq uint32, pay []byte) int {
		return c.Split(ipv4(dev, web, 6, tcp(50000, 443, seq, ack|psh, pay)))
	}
	down := func(seq uint32, pay []byte) int {
		return c.Split(ipv4(web, dev, 6, tcp(443, 50000, seq, ack|psh, pay)))
	}

	if n := c.Split(ipv4(dev, web, 6, tcp(50000, 443, 99, syn, nil))); n != 0 {
		t.Fatal("SYN passed through")
	}
	hello := record(0x16, 300)
	hello[2] = 1 // ClientHello records say version 3.1
	if up(100, hello) != 0 {
		t.Fatal("the ClientHello passed through")
	}
	// Before any application data, a segment that only looks like a
	// record in the middle of nowhere does not count.
	if down(5000, make([]byte, 1000)) != 0 {
		t.Fatal("random bytes passed through")
	}
	if n := down(6000, record(0x17, 1000)); n != 40 {
		t.Fatalf("server's first application data: split %d, want 40", n)
	}
	// Later segments in that direction pass, aligned to records or not.
	if n := down(7005, make([]byte, 1400)); n != 40 {
		t.Fatalf("mid-record segment: split %d", n)
	}
	// A retransmission from before the handshake ended does not.
	if n := down(5000, make([]byte, 1000)); n != 0 {
		t.Fatalf("old bytes passed through: %d", n)
	}
	// The other direction waits for its own application data, and the
	// ClientHello, resent, never passes.
	if up(100+305, make([]byte, 64)) != 0 {
		t.Fatal("client direction passed early")
	}
	if up(500, record(0x17, 50)) != 40 {
		t.Fatal("client application data did not pass")
	}
	if up(100, hello) != 0 {
		t.Fatal("a resent ClientHello passed through")
	}
	// A download longer than 2 GiB keeps passing, across the wrap.
	for seq := uint32(6000); seq < 6000+0xc0000000; seq += 0x10000000 {
		if n := down(seq, make([]byte, 100)); n != 40 {
			t.Fatalf("after a long download (seq %#x): split %d", seq, n)
		}
	}
	if n := down(6000+0xd0000000, make([]byte, 100)); n != 40 {
		t.Fatalf("past the wrap: split %d", n)
	}
	// A new connection on the same ports starts from nothing.
	c.Split(ipv4(dev, web, 6, tcp(50000, 443, 1, syn, nil)))
	if down(7000, make([]byte, 100)) != 0 {
		t.Fatal("state survived a SYN")
	}
}

func TestTCPWithoutHandshakeStaysWhole(t *testing.T) {
	c := New()
	// Plain HTTP that happens to start with 17 03 03.
	p := ipv4(dev, web, 6, tcp(50001, 80, 1, ack|psh, record(0x17, 100)))
	if c.Split(p) != 0 {
		t.Fatal("application data with no handshake passed through")
	}
}

func TestQUIC(t *testing.T) {
	c := New()
	short := make([]byte, 100)
	short[0] = 0x40 | 0x01
	if n := c.Split(ipv4(dev, web, 17, udp(50000, 443, short))); n != 28 {
		t.Fatalf("short header: split %d", n)
	}
	if n := c.Split(ipv4(web, dev, 17, udp(443, 50000, short))); n != 28 {
		t.Fatalf("short header down: split %d", n)
	}
	long := make([]byte, 1200)
	long[0] = 0xc0 // an Initial
	if c.Split(ipv4(dev, web, 17, udp(50000, 443, long))) != 0 {
		t.Fatal("a long header passed through")
	}
	if c.Split(ipv4(dev, web, 17, udp(50000, 53, short))) != 0 {
		t.Fatal("UDP off port 443 passed through")
	}
	if c.Split(ipv4(dev, web, 17, udp(50000, 443, short[:10]))) != 0 {
		t.Fatal("a runt passed through")
	}
	frag := ipv4(dev, web, 17, udp(50000, 443, short))
	frag[6] = 0x20 // more fragments
	if c.Split(frag) != 0 {
		t.Fatal("a fragment passed through")
	}
}

func TestIPv6(t *testing.T) {
	c := New()
	short := make([]byte, 100)
	short[0] = 0x41
	l4 := udp(50000, 443, short)
	p := make([]byte, 40+len(l4))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(l4)))
	p[6] = 17
	copy(p[40:], l4)
	if n := c.Split(p); n != 48 {
		t.Fatalf("IPv6 QUIC: split %d", n)
	}
	p[6] = 0 // hop-by-hop options first
	if c.Split(p) != 0 {
		t.Fatal("extension header passed through")
	}
}

func TestTableStaysBounded(t *testing.T) {
	c := New()
	for i := range maxFlows + 100 {
		hello := record(0x16, 10)
		c.Split(ipv4(dev, web, 6, tcp(uint16(i), 443, 1, ack, hello)))
	}
	if len(c.flows) > maxFlows {
		t.Fatalf("%d flows", len(c.flows))
	}
}
