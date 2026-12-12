// Package shape hides the size pattern of the first packets of a tunnel
// (SPEC §7). That is where a handshake carried inside the tunnel shows up,
// and it is the region traffic fingerprinting keys on. After the first
// packets the tunnel is left alone, so steady-state speed is not touched.
//
// Two tools, one per transport:
//
//   - On the WebSocket path every early frame is padded to a random length.
//   - On the fast path packets are QUIC datagrams and cannot be padded
//     without changing the standard CONNECT-IP format, so random-sized
//     dummy packets ("chaff") are sent between the early real packets.
package shape

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
)

// ChaffProtocol is the IP protocol number of a chaff packet: 253, reserved
// by RFC 3692 for experimentation. A snakey endpoint drops every packet
// with this protocol number that arrives from the tunnel.
const ChaffProtocol = 253

// Policy says how much shaping to apply. The zero value applies none.
type Policy struct {
	// Packets is how many packets at the start of a session are shaped,
	// counted per direction.
	Packets int
	// MaxChaff is the largest number of chaff packets sent next to one
	// early real packet on the fast path.
	MaxChaff int
	// MaxPad is the largest padding added to one early frame on the
	// WebSocket path, in bytes.
	MaxPad int
}

// Default is the policy used when none is configured.
var Default = Policy{Packets: 32, MaxChaff: 2, MaxPad: 512}

// Off applies no shaping.
var Off = Policy{}

// Active reports whether the packet with this sequence number (from 0) is
// still in the shaped start of the session.
func (p Policy) Active(seq uint64) bool { return seq < uint64(max(p.Packets, 0)) }

// PadLen returns how many padding bytes to add to an early frame that
// carries n bytes, so that the result is at most limit bytes.
func (p Policy) PadLen(n, limit int) int {
	room := min(p.MaxPad, limit-n)
	if room <= 0 {
		return 0
	}
	return rand.IntN(room + 1)
}

// ChaffCount returns how many chaff packets to send next to one early
// packet.
func (p Policy) ChaffCount() int {
	if p.MaxChaff <= 0 {
		return 0
	}
	return rand.IntN(p.MaxChaff + 1)
}

// ChaffSize returns a random size for a chaff packet between the smallest
// packet of that IP version and mtu.
func ChaffSize(v6 bool, mtu int) int {
	lo := 20 + 20
	if v6 {
		lo = 40 + 20
	}
	if mtu <= lo {
		return lo
	}
	return lo + rand.IntN(mtu-lo+1)
}

// MakeChaff builds a well-formed IP packet of the given total size from src
// to dst, with protocol ChaffProtocol and a random body. Both addresses must
// be of the same IP version.
func MakeChaff(src, dst netip.Addr, size int) []byte {
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return nil
	}
	hdr := 20
	if src.Is6() {
		hdr = 40
	}
	if size < hdr {
		size = hdr
	}
	b := make([]byte, size)
	fill(b[hdr:])
	if src.Is4() {
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(size))
		b[8] = 64
		b[9] = ChaffProtocol
		s, d := src.As4(), dst.As4()
		copy(b[12:16], s[:])
		copy(b[16:20], d[:])
		binary.BigEndian.PutUint16(b[10:12], ipv4Checksum(b[:20]))
		return b
	}
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(size-40))
	b[6] = ChaffProtocol
	b[7] = 64
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	return b
}

// IsChaff reports whether an IP packet is chaff.
func IsChaff(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		return pkt[9] == ChaffProtocol
	case 6:
		return len(pkt) >= 40 && pkt[6] == ChaffProtocol
	}
	return false
}

// fill writes random bytes. Padding only has to be unpredictable in length;
// its content travels encrypted, so the fast generator is enough.
func fill(b []byte) {
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, rand.Uint64())
		b = b[8:]
	}
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
}

// Fill writes random padding bytes into b.
func Fill(b []byte) { fill(b) }

func ipv4Checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
