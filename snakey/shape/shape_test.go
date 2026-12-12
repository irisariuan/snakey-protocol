package shape

import (
	"net/netip"
	"testing"
)

func TestChaff(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		hdr      int
	}{
		{"10.99.0.2", "10.99.0.1", 20},
		{"fd00::2", "fd00::1", 40},
	} {
		src, dst := netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst)
		for range 200 {
			size := ChaffSize(src.Is6(), 1280)
			if size < tc.hdr+20 || size > 1280 {
				t.Fatalf("chaff size %d out of range", size)
			}
			p := MakeChaff(src, dst, size)
			if len(p) != size || !IsChaff(p) {
				t.Fatalf("chaff of size %d is malformed", size)
			}
		}
		p := MakeChaff(src, dst, 100)
		if src.Is4() {
			if netip.AddrFrom4([4]byte(p[12:16])) != src || netip.AddrFrom4([4]byte(p[16:20])) != dst {
				t.Fatal("IPv4 chaff has the wrong addresses")
			}
			// A correct IPv4 header sums to 0xffff.
			var sum uint32
			for i := 0; i < 20; i += 2 {
				sum += uint32(p[i])<<8 | uint32(p[i+1])
			}
			for sum>>16 != 0 {
				sum = sum&0xffff + sum>>16
			}
			if sum != 0xffff {
				t.Fatalf("IPv4 chaff has a bad header checksum (%#x)", sum)
			}
		} else if netip.AddrFrom16([16]byte(p[8:24])) != src || netip.AddrFrom16([16]byte(p[24:40])) != dst {
			t.Fatal("IPv6 chaff has the wrong addresses")
		}
	}
	if MakeChaff(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1"), 100) != nil {
		t.Fatal("chaff with mixed IP versions was built")
	}
	udp := make([]byte, 40)
	udp[0], udp[9] = 0x45, 17
	if IsChaff(udp) || IsChaff(nil) {
		t.Fatal("a normal packet was taken for chaff")
	}
}

func TestPolicy(t *testing.T) {
	if Off.Active(0) || Off.ChaffCount() != 0 || Off.PadLen(10, 2000) != 0 {
		t.Fatal("the Off policy shapes traffic")
	}
	p := Default
	if !p.Active(0) || !p.Active(uint64(p.Packets-1)) || p.Active(uint64(p.Packets)) {
		t.Fatal("wrong shaped range")
	}
	for range 1000 {
		if n := p.PadLen(1200, 1280); n < 0 || n > 80 {
			t.Fatalf("padding %d does not fit the limit", n)
		}
		if n := p.PadLen(100, 5000); n < 0 || n > p.MaxPad {
			t.Fatalf("padding %d exceeds MaxPad", n)
		}
		if n := p.ChaffCount(); n < 0 || n > p.MaxChaff {
			t.Fatalf("chaff count %d out of range", n)
		}
	}
	if p.PadLen(1280, 1280) != 0 {
		t.Fatal("padding added to a full frame")
	}
}
