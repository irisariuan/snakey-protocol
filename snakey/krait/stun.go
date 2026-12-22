package krait

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"hash/crc32"
	"net/netip"
)

// STUN (RFC 8489), as much of it as Krait needs: Binding requests and
// their success responses, with short-term credentials for the checks
// between the two peers and without any for asking a STUN server.
//
// This is written out here because pion/stun, the usual Go library, pulls
// in github.com/wlynxg/anet, which does not link on Android with a normal
// Go build ("invalid reference to net.zoneCache").

const (
	stunHeader = 20
	stunCookie = 0x2112A442

	bindingRequest = 0x0001
	bindingSuccess = 0x0101

	attrUsername       = 0x0006
	attrIntegrity      = 0x0008
	attrXORMappedAddr  = 0x0020
	attrPriority       = 0x0024
	attrFingerprint    = 0x8028
	attrICEControlled  = 0x8029
	attrICEControlling = 0x802a

	fingerprintXOR = 0x5354554e
	integritySize  = sha1.Size
)

type txID [12]byte

func newTxID() (id txID) {
	rand.Read(id[:])
	return id
}

// isSTUN reports whether b is a well-formed STUN message by its fixed
// parts: the two zero bits, the magic cookie, and a length that fits.
func isSTUN(b []byte) bool {
	return len(b) >= stunHeader && b[0]&0xc0 == 0 &&
		binary.BigEndian.Uint32(b[4:]) == stunCookie &&
		int(binary.BigEndian.Uint16(b[2:])) == len(b)-stunHeader && len(b)%4 == 0
}

// stunBuilder appends attributes to a message.
type stunBuilder struct{ b []byte }

func newSTUN(typ uint16, id txID) *stunBuilder {
	b := make([]byte, stunHeader, 160)
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:], id[:])
	return &stunBuilder{b}
}

func (m *stunBuilder) add(typ uint16, v []byte) {
	m.b = binary.BigEndian.AppendUint16(m.b, typ)
	m.b = binary.BigEndian.AppendUint16(m.b, uint16(len(v)))
	m.b = append(m.b, v...)
	for len(m.b)%4 != 0 {
		m.b = append(m.b, 0)
	}
}

// setLen writes the header's length as if extra more bytes followed.
func (m *stunBuilder) setLen(extra int) {
	binary.BigEndian.PutUint16(m.b[2:], uint16(len(m.b)-stunHeader+extra))
}

// finish adds MESSAGE-INTEGRITY, if there is a password, and FINGERPRINT.
// Each covers the message before it with a length that includes itself.
func (m *stunBuilder) finish(password string) []byte {
	if password != "" {
		m.setLen(4 + integritySize)
		h := hmac.New(sha1.New, []byte(password))
		h.Write(m.b)
		m.add(attrIntegrity, h.Sum(nil))
	}
	m.setLen(8)
	m.add(attrFingerprint, binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(m.b)^fingerprintXOR))
	return m.b
}

// addAddr adds an XOR-MAPPED-ADDRESS.
func (m *stunBuilder) addAddr(ap netip.AddrPort) {
	a := ap.Addr().Unmap()
	v := []byte{0, 1}
	if a.Is6() {
		v[1] = 2
	}
	v = binary.BigEndian.AppendUint16(v, ap.Port()^uint16(stunCookie>>16))
	raw := a.AsSlice()
	for i := range raw {
		raw[i] ^= m.b[4+i] // the cookie, then the transaction ID
	}
	m.add(attrXORMappedAddr, append(v, raw...))
}

// stunMsg is a parsed message. Attributes after MESSAGE-INTEGRITY are
// ignored, but for FINGERPRINT (RFC 8489 §14.5).
type stunMsg struct {
	typ         uint16
	id          txID
	raw         []byte
	username    string
	mapped      netip.AddrPort
	integrityAt int // offset of MESSAGE-INTEGRITY, 0 if there is none
	fingerprint bool
}

func parseSTUN(b []byte) (m stunMsg, ok bool) {
	if !isSTUN(b) {
		return m, false
	}
	m.typ, m.raw = binary.BigEndian.Uint16(b), b
	copy(m.id[:], b[8:])
	for at := stunHeader; at < len(b); {
		if len(b)-at < 4 {
			return m, false
		}
		typ, n := binary.BigEndian.Uint16(b[at:]), int(binary.BigEndian.Uint16(b[at+2:]))
		next := at + 4 + (n+3)&^3
		if next > len(b) {
			return m, false
		}
		v := b[at+4 : at+4+n]
		switch {
		case typ == attrFingerprint:
			// Must be the last attribute, and right if it is there.
			if n != 4 || next != len(b) || binary.BigEndian.Uint32(v) != crc32.ChecksumIEEE(b[:at])^fingerprintXOR {
				return m, false
			}
			m.fingerprint = true
		case m.integrityAt != 0:
		case typ == attrIntegrity:
			if n != integritySize {
				return m, false
			}
			m.integrityAt = at
		case typ == attrUsername:
			m.username = string(v)
		case typ == attrXORMappedAddr:
			if m.mapped, ok = m.parseAddr(v); !ok {
				return m, false
			}
		}
		at = next
	}
	return m, true
}

func (m *stunMsg) parseAddr(v []byte) (netip.AddrPort, bool) {
	if !(len(v) == 8 && v[1] == 1) && !(len(v) == 20 && v[1] == 2) {
		return netip.AddrPort{}, false
	}
	var raw [16]byte
	n := copy(raw[:], v[4:])
	for i := range n {
		raw[i] ^= m.raw[4+i]
	}
	a, _ := netip.AddrFromSlice(raw[:n])
	return netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(v[2:])^uint16(stunCookie>>16)), true
}

// signedWith reports whether the message has a MESSAGE-INTEGRITY made with
// password.
func (m *stunMsg) signedWith(password string) bool {
	if m.integrityAt == 0 {
		return false
	}
	var head [stunHeader]byte
	copy(head[:], m.raw)
	binary.BigEndian.PutUint16(head[2:], uint16(m.integrityAt-stunHeader+4+integritySize))
	h := hmac.New(sha1.New, []byte(password))
	h.Write(head[:])
	h.Write(m.raw[stunHeader:m.integrityAt])
	return subtle.ConstantTimeCompare(h.Sum(nil), m.raw[m.integrityAt+4:m.integrityAt+4+integritySize]) == 1
}
