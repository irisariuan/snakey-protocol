// Package cdn is snakey's WebSocket transport: the tunnel carried in a
// WebSocket over TLS, so that it can pass through an HTTP CDN such as
// Cloudflare, which hides the server's address (SPEC §4.4).
//
// A CDN ends the outer TLS and could read what is inside, so this transport
// runs a second TLS 1.3 session inside the WebSocket, end to end between
// client and server (SPEC §6.5). That inner session is the same mutual TLS,
// with the same device keys and the same pinned server key, as on the fast
// path. The CDN relays bytes it cannot read.
//
// Layering, outermost first:
//
//	TCP → outer TLS (to the CDN) → WebSocket binary messages
//	    → inner TLS 1.3 (client ↔ server) → frames → IP packets
package cdn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ALPN is the protocol name negotiated by the inner TLS session.
const ALPN = "snakey-ws/1"

// Frame types. Inside the inner TLS stream every frame is
//
//	type (1 byte) | length (2 bytes, big endian) | body (length bytes)
const (
	// framePacket carries one IP packet.
	framePacket = 0
	// framePadded carries one IP packet followed by padding:
	// packet length (2 bytes) | packet | padding.
	framePadded = 1
	// frameParams carries the session parameters as JSON, server to
	// client, once, as the first frame.
	frameParams = 2
	// frameKeepalive has a body the receiver ignores. It keeps the
	// WebSocket from being closed as idle, and doubles as padding.
	frameKeepalive = 3
	// frameUpdate carries changed session parameters as JSON (like
	// frameParams), server to client, during the session. A server
	// sends it only to a client that sent frameUpdates; older clients
	// would ignore it.
	frameUpdate = 4
	// frameUpdates has an empty body: a client sends it once, after the
	// parameters, to a server that announced updates, to say it takes
	// them. Older servers ignore it.
	frameUpdates = 5
)

const (
	frameHeader  = 3
	maxFrameBody = 0xffff
)

var errFrame = errors.New("cdn: malformed frame")

// appendFrame appends a frame of type typ to dst. pad bytes of padding are
// added after the packet when typ is framePadded.
func appendFrame(dst []byte, typ byte, body []byte, pad int) ([]byte, error) {
	n := len(body)
	if typ == framePadded {
		n += 2 + pad
	}
	if n > maxFrameBody {
		return dst, fmt.Errorf("cdn: frame body of %d bytes is too large", n)
	}
	dst = append(dst, typ, byte(n>>8), byte(n))
	if typ == framePadded {
		dst = append(dst, byte(len(body)>>8), byte(len(body)))
	}
	dst = append(dst, body...)
	if typ == framePadded && pad > 0 {
		start := len(dst)
		dst = append(dst, make([]byte, pad)...)
		fillPad(dst[start:])
	}
	return dst, nil
}

// readFrame reads one frame into buf and returns its type and body. The
// body is a slice of buf. For framePadded the body is the packet alone.
func readFrame(r io.Reader, buf []byte) (typ byte, body []byte, err error) {
	var hdr [frameHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if n > len(buf) {
		return 0, nil, fmt.Errorf("cdn: frame of %d bytes exceeds the limit of %d", n, len(buf))
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, nil, err
	}
	body, err = frameBody(hdr[0], buf[:n])
	return hdr[0], body, err
}

// frameBody returns what a frame of type typ carries: for framePadded
// the packet without its length and padding, else the body as it is.
func frameBody(typ byte, body []byte) ([]byte, error) {
	if typ != framePadded {
		return body, nil
	}
	if len(body) < 2 {
		return nil, errFrame
	}
	plen := int(binary.BigEndian.Uint16(body))
	if plen > len(body)-2 {
		return nil, errFrame
	}
	return body[2 : 2+plen], nil
}
