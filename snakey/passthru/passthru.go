// Package passthru picks out tunnelled packets whose payload is already
// encrypted end to end, so a transport can encrypt only their headers
// ("passthrough"). It is opt-in, off by default, and used by Mamba and
// Cobra.
//
// What passthrough gives up, plainly: the payload bytes of such a packet
// cross the tunnel exactly as they leave the tunnel's far end, so anyone
// who watches both the device's network and the server's can match the
// two byte for byte. The tunnel no longer checks those bytes either; the
// application's own TLS or QUIC does, and a changed byte breaks its
// connection. The IP and TCP/UDP headers stay encrypted and authenticated.
//
// A packet counts as already encrypted only when all of this holds:
//
//   - UDP to or from port 443 whose payload is a QUIC short-header packet
//     (first byte 01xxxxxx: header form 0, fixed bit 1; RFC 9000 §17.3).
//     Those carry 1-RTT data under keys only the two QUIC endpoints have.
//     Long-header packets are never passed through: Initial packets are
//     protected by keys anyone can derive from the packet (RFC 9001 §5.2),
//     so they hold the server name and other details readable to all.
//
//   - TCP whose connection showed a TLS handshake record (type 22,
//     version 3.x) and then, in this direction, a segment starting with a
//     TLS application_data record header (17 03 03; RFC 8446 §5.2: every
//     TLS 1.3 record after the handshake has this outer type and
//     version). From that segment's sequence number on, the direction's
//     bytes are TLS records: encrypted payload with 5-byte record headers
//     that show only lengths. Earlier bytes (the ClientHello with its
//     server name, retransmitted or not) never count.
//
// Everything else, fragments and IPv6 extension headers included, is
// encrypted whole. When in doubt the answer is "encrypt everything".
package passthru

import (
	"encoding/binary"
	"sync"
	"time"
)

// MaxHeader is the most header bytes a passthrough packet may have; a
// packet with longer headers is encrypted whole.
const MaxHeader = 255

const (
	maxFlows = 8192
	flowIdle = 2 * time.Minute
)

type flowKey struct {
	src, dst     [16]byte
	sport, dport uint16
}

func (k flowKey) reverse() flowKey {
	return flowKey{src: k.dst, dst: k.src, sport: k.dport, dport: k.sport}
}

type flowState struct {
	tls       bool   // a TLS handshake record was seen, either direction
	encrypted bool   // this direction is past the handshake
	from      uint32 // first sequence number of the encrypted bytes
	seen      int64
}

// Classifier remembers TCP connections that carry TLS. One serves one
// direction of one session; it is safe for concurrent use.
type Classifier struct {
	mu    sync.Mutex
	flows map[flowKey]*flowState
	now   func() time.Time
}

// New returns an empty Classifier.
func New() *Classifier {
	return &Classifier{flows: map[flowKey]*flowState{}, now: time.Now}
}

// Split returns how many leading bytes of the IP packet pkt must be
// encrypted: its IP and transport headers when the payload is already
// encrypted, or 0 when the whole packet must be.
func (c *Classifier) Split(pkt []byte) int {
	var key flowKey
	var proto byte
	var ihl int
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		ihl = int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 { // MF or an offset: a fragment
			return 0
		}
		proto = pkt[9]
		copy(key.src[12:], pkt[12:16])
		copy(key.dst[12:], pkt[16:20])
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		ihl = 40
		proto = pkt[6] // extension headers are not followed: such packets stay whole
		copy(key.src[:], pkt[8:24])
		copy(key.dst[:], pkt[24:40])
	default:
		return 0
	}
	l4 := pkt[ihl:]
	switch proto {
	case 17: // UDP
		if len(l4) < 8 {
			return 0
		}
		sport, dport := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		pay := l4[8:]
		// A short header with at least a packet number byte and the
		// AEAD tag (RFC 9001 §5.3: 16 bytes for every cipher suite).
		if (sport == 443 || dport == 443) && len(pay) >= 1+1+16 && pay[0]&0xc0 == 0x40 {
			return fit(ihl + 8)
		}
		return 0
	case 6: // TCP
		if len(l4) < 20 {
			return 0
		}
		off := int(l4[12]>>4) * 4
		if off < 20 || len(l4) < off {
			return 0
		}
		key.sport, key.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		return c.tcp(key, l4, off, ihl)
	}
	return 0
}

func fit(n int) int {
	if n > MaxHeader {
		return 0
	}
	return n
}

func (c *Classifier) tcp(key flowKey, l4 []byte, off, ihl int) int {
	flags := l4[13]
	seq := binary.BigEndian.Uint32(l4[4:8])
	pay := l4[off:]
	const syn, rst = 0x02, 0x04
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UnixNano()
	if flags&(syn|rst) != 0 {
		// A new or reset connection: forget what the tuple carried.
		delete(c.flows, key)
		delete(c.flows, key.reverse())
		return 0
	}
	if len(pay) == 0 {
		return 0
	}
	st := c.flows[key]
	if st != nil && st.encrypted {
		st.seen = now
		if int32(seq-st.from) >= 0 {
			// Slide the start along on long transfers, so the
			// comparison never wraps (it spans 2 GiB).
			if seq-st.from > 1<<30 {
				st.from = seq - 1<<29
			}
			return fit(ihl + off)
		}
		return 0 // bytes from before the handshake ended
	}
	switch {
	case isHandshakeRecord(pay):
		c.state(key, now).tls = true
		if r := c.flows[key.reverse()]; r != nil {
			r.tls = true
		}
	case isAppDataRecord(pay):
		if st == nil || !st.tls {
			if r := c.flows[key.reverse()]; r == nil || !r.tls {
				return 0 // no TLS handshake seen on this connection
			}
			st = c.state(key, now)
		}
		st.encrypted, st.from, st.seen = true, seq, now
		return fit(ihl + off)
	}
	return 0
}

// state returns the flow's state, creating it. The caller holds c.mu.
func (c *Classifier) state(key flowKey, now int64) *flowState {
	if st := c.flows[key]; st != nil {
		st.seen = now
		return st
	}
	if len(c.flows) >= maxFlows {
		for k, st := range c.flows {
			if now-st.seen > int64(flowIdle) {
				delete(c.flows, k)
			}
		}
		if len(c.flows) >= maxFlows {
			clear(c.flows) // forgetting only costs passthrough, never safety
		}
	}
	st := &flowState{seen: now}
	c.flows[key] = st
	return st
}

// isHandshakeRecord reports whether b starts with a TLS handshake record
// header: type 22, version 3.1 to 3.4.
func isHandshakeRecord(b []byte) bool {
	return len(b) >= 5 && b[0] == 0x16 && b[1] == 3 && b[2] >= 1 && b[2] <= 4
}

// isAppDataRecord reports whether b starts with a TLS application_data
// record header (17 03 03) with a length TLS allows (RFC 8446 §5.2: at
// most 2^14 + 256 bytes).
func isAppDataRecord(b []byte) bool {
	if len(b) < 5 || b[0] != 0x17 || b[1] != 3 || b[2] != 3 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[3:5]))
	return n > 0 && n <= 1<<14+256
}
