package cdn

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// KeepaliveInterval is how often each side sends a keepalive frame when it
// has sent nothing else. CDNs close WebSockets that stay idle.
const KeepaliveInterval = 20 * time.Second

// idleTimeout is how long a side waits for any frame before it gives the
// session up as dead. Keepalives arrive well within it.
const idleTimeout = 3 * KeepaliveInterval

const handshakeTimeout = 10 * time.Second

const (
	// readBuffer holds what one read of the inner TLS stream returns: at
	// most one TLS record (16 KiB of frames).
	readBuffer = 32 << 10
	// batchBytes bounds the frames joined in one write: at most one full
	// TLS record (2^14 bytes, RFC 8446 section 5.1). TLS cuts a longer
	// write into records anyway, and each record is one WebSocket
	// message and one write to the network. A batch is one record from
	// the first write on: the inner TLS session does not start with
	// small records (see clientInner).
	batchBytes = 16384
)

func fillPad(b []byte) { shape.Fill(b) }

// wireParams is the JSON form of tunnel.Params in a frameParams frame.
type wireParams struct {
	Version   int            `json:"v"`
	Addresses []netip.Prefix `json:"addresses"`
	Routes    []netip.Prefix `json:"routes"`
	DNS       []netip.Addr   `json:"dns,omitempty"`
	MTU       int            `json:"mtu"`
	Gateways  []netip.Addr   `json:"gateways,omitempty"`
	Updates   bool           `json:"updates,omitempty"`
	Invite    string         `json:"invite,omitempty"`
}

func toWire(p tunnel.Params) wireParams {
	return wireParams{Version: 1, Addresses: p.Addresses, Routes: p.Routes, DNS: p.DNS, MTU: p.MTU, Gateways: p.Gateways, Updates: p.Updates, Invite: p.Invite}
}

// fromWire checks and converts parameters read from the wire.
func fromWire(body []byte) (tunnel.Params, error) {
	var w wireParams
	if err := json.Unmarshal(body, &w); err != nil {
		return tunnel.Params{}, fmt.Errorf("cdn: bad session parameters: %w", err)
	}
	if w.Version != 1 {
		return tunnel.Params{}, fmt.Errorf("cdn: unsupported parameters version %d", w.Version)
	}
	if len(w.Addresses) == 0 {
		return tunnel.Params{}, errors.New("cdn: the server assigned no address")
	}
	if w.MTU < 576 || w.MTU > tunnel.MaxMTU {
		return tunnel.Params{}, fmt.Errorf("cdn: unusable MTU %d", w.MTU)
	}
	return tunnel.Params{Addresses: w.Addresses, Routes: w.Routes, DNS: w.DNS, MTU: w.MTU, Gateways: w.Gateways, Updates: w.Updates, Invite: w.Invite}, nil
}

// session is a tunnel.Session over the inner TLS stream.
type session struct {
	tls      *tls.Conn
	params   tunnel.Live
	mtu      int // params.MTU, the same for the whole session
	server   bool
	peer     string
	underlay netip.Addr
	policy   shape.Policy

	wmu      sync.Mutex
	wbuf     []byte
	bbuf     []byte // a batch of frames (WritePackets), made on first use
	sent     uint64
	lastSent atomic.Int64

	// br buffers the inner TLS stream, so that a batch read can take
	// every frame that already arrived (one TLS record holds several
	// when the peer sends batches) without waiting for the next.
	br   *bufio.Reader
	rbuf []byte
	rerr error // a read error met in the middle of a batch; owned by the reader

	// peerUpdates (server side) says the client takes updates.
	peerUpdates atomic.Bool

	closeOnce sync.Once
	closed    chan struct{}
	closeFn   func()
	// writeFailed is set by the first write that fails, which starts
	// the close.
	writeFailed atomic.Bool
	// endErr is why the session ended, if it ended itself (fail).
	// A pointer, not an atomic.Value, which panics when reasons of
	// different concrete types meet.
	endErr atomic.Pointer[error]
}

func newSession(tc *tls.Conn, p tunnel.Params, peer string, policy shape.Policy, closeFn func()) *session {
	s := &session{
		tls:     tc,
		mtu:     p.MTU,
		peer:    peer,
		policy:  policy,
		wbuf:    make([]byte, 0, frameHeader+2+p.MTU+policy.MaxPad),
		br:      bufio.NewReaderSize(tc, readBuffer),
		rbuf:    make([]byte, maxFrameBody),
		closed:  make(chan struct{}),
		closeFn: closeFn,
	}
	s.params.Store(p)
	s.lastSent.Store(time.Now().UnixNano())
	go s.keepalive()
	return s
}

func (s *session) Params() tunnel.Params { return s.params.Load() }

// Changed is closed when the server sends new parameters (tunnel.Watchable).
func (s *session) Changed() <-chan struct{} { return s.params.Changed() }

// Update sends the client new parameters (tunnel.Updater, server side).
func (s *session) Update(p tunnel.Params) bool {
	if !s.server || !s.peerUpdates.Load() || !tunnel.SameNetwork(s.params.Load(), p) {
		return false
	}
	p.Updates = true
	body, err := json.Marshal(toWire(p))
	if err != nil {
		return false
	}
	s.wmu.Lock()
	err = s.writeLocked(frameUpdate, body, 0)
	s.wmu.Unlock()
	if err != nil {
		return false
	}
	s.params.Store(p)
	return true
}

// noticeUpdates tells a server that announced updates that this client
// takes them (client side).
func (s *session) noticeUpdates() error {
	if !s.params.Load().Updates {
		return nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.writeLocked(frameUpdates, nil, 0)
}
func (s *session) Transport() string    { return "ws" }
func (s *session) Peer() string         { return s.peer }
func (s *session) Underlay() netip.Addr { return s.underlay }

func (s *session) ReadPacket(b []byte) (int, error) {
	for {
		n, err := s.next(b)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

// ReadPackets reads at least one packet, and every further packet whose
// frame has already arrived (tunnel.BatchSession).
func (s *session) ReadPackets(bufs [][]byte, sizes []int) (int, error) {
	n := 0
	for n < len(bufs) {
		if n > 0 && s.buffered() < 0 {
			break
		}
		k, err := s.next(bufs[n])
		if err != nil {
			if n > 0 {
				// The packets read so far are good; the next call
				// meets the error again.
				s.rerr = err
				break
			}
			return 0, err
		}
		if k > 0 {
			sizes[n] = k
			n++
		}
	}
	return n, nil
}

// buffered returns the size of the frame at the front of the read
// buffer if all of it is there, so that reading it cannot block, and -1
// otherwise.
func (s *session) buffered() int {
	if s.br.Buffered() < frameHeader {
		return -1
	}
	hdr, err := s.br.Peek(frameHeader)
	if err != nil {
		return -1
	}
	size := frameHeader + int(hdr[1])<<8 + int(hdr[2])
	if s.br.Buffered() < size {
		return -1
	}
	return size
}

// next reads one frame. If it carries an IP packet, the packet is copied
// to dst and its length returned; 0 means the frame carried none.
func (s *session) next(dst []byte) (int, error) {
	if err := s.rerr; err != nil {
		return 0, err
	}
	var (
		typ  byte
		body []byte
		err  error
	)
	if size := s.buffered(); size >= 0 {
		// The whole frame is in the read buffer: take it from there,
		// with no copy in between.
		raw, _ := s.br.Peek(size)
		typ = raw[0]
		body, err = frameBody(typ, raw[frameHeader:])
		// body stays valid until the next read from br, which is
		// after this function is done with it.
		defer s.br.Discard(size)
	} else {
		// This read waits for the network: any frame within
		// idleTimeout (the peer's keepalives at least) keeps the
		// session.
		s.tls.SetReadDeadline(time.Now().Add(idleTimeout))
		typ, body, err = readFrame(s.br, s.rbuf)
	}
	if err != nil {
		return 0, err
	}
	switch typ {
	case framePacket, framePadded:
		if len(body) > s.mtu {
			return 0, nil
		}
		return copy(dst, body), nil
	case frameUpdates:
		if s.server {
			s.peerUpdates.Store(true)
		}
	case frameUpdate:
		if s.server {
			return 0, nil
		}
		p, err := fromWire(body)
		if err != nil {
			return 0, nil
		}
		if !tunnel.SameNetwork(s.params.Load(), p) {
			s.fail(tunnel.ErrParamsChanged)
			s.rerr = tunnel.ErrParamsChanged
			return 0, s.rerr
		}
		s.params.Store(p)
	default:
		// Keepalives, and frame types a newer peer may send.
	}
	return 0, nil
}

func (s *session) WritePacket(b []byte) ([]byte, error) {
	if len(b) > s.mtu {
		return nil, nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return nil, s.writeErr(s.writeOneLocked(b))
}

// writeOneLocked sends one packet as one frame in its own TLS record,
// padded while the start of the session is shaped.
func (s *session) writeOneLocked(b []byte) error {
	typ, pad := byte(framePacket), 0
	if s.policy.Active(s.sent) {
		typ = framePadded
		pad = s.policy.PadLen(len(b), s.mtu+s.policy.MaxPad)
	}
	s.sent++
	return s.writeLocked(typ, b, pad)
}

// WritePackets sends the packets in order (tunnel.BatchSession). After
// the shaped start of the session, where each packet keeps its own
// padded record, the frames of a batch are written together: the TLS
// layer cuts them into full records, and each record is one WebSocket
// message and one write to the network, instead of one per packet.
func (s *session) WritePackets(pkts [][]byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.writeErr(s.writePacketsLocked(pkts))
}

func (s *session) writePacketsLocked(pkts [][]byte) error {
	if s.bbuf == nil {
		s.bbuf = make([]byte, 0, batchBytes+frameHeader+s.mtu)
	}
	buf := s.bbuf[:0]
	wrote := false
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		err := s.writeBytesLocked(buf)
		buf = buf[:0]
		wrote = true
		return err
	}
	for _, b := range pkts {
		if len(b) == 0 || len(b) > s.mtu {
			continue
		}
		if s.policy.Active(s.sent) {
			if err := flush(); err != nil {
				return err
			}
			if err := s.writeOneLocked(b); err != nil {
				return err
			}
			continue
		}
		s.sent++
		if len(buf)+frameHeader+len(b) > batchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		buf, _ = appendFrame(buf, framePacket, b, 0)
	}
	if err := flush(); err != nil {
		return err
	}
	if wrote {
		s.lastSent.Store(time.Now().UnixNano())
	}
	return nil
}

// writeLocked sends one frame as one TLS record, which the WebSocket layer
// sends as one message.
func (s *session) writeLocked(typ byte, body []byte, pad int) error {
	buf, err := appendFrame(s.wbuf[:0], typ, body, pad)
	if err != nil {
		return err
	}
	if err := s.writeBytesLocked(buf); err != nil {
		return err
	}
	s.lastSent.Store(time.Now().UnixNano())
	return nil
}

// writeBytesLocked writes to the inner TLS session. A write that fails
// ends the session at once: TLS refuses every later write after a
// failed one, while reads would go on for as long as the peer sends,
// so the session would look alive and lose every packet it is given
// until the next keepalive found out.
//
// The close runs on its own goroutine, because the caller holds the
// write lock and a close can take seconds: TLS also fails a write when
// the reader met a bad record, with the WebSocket still open, and
// closing that waits for the peer's answer.
func (s *session) writeBytesLocked(buf []byte) error {
	s.tls.SetWriteDeadline(time.Now().Add(idleTimeout))
	if _, err := s.tls.Write(buf); err != nil {
		// Only the first failure starts the close: the router keeps
		// writing until the reader has ended, and each of those writes
		// fails too.
		if s.writeFailed.CompareAndSwap(false, true) {
			go s.Close()
		}
		return err
	}
	return nil
}

func (s *session) keepalive() {
	t := time.NewTicker(KeepaliveInterval / 2)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
		}
		if time.Since(time.Unix(0, s.lastSent.Load())) < KeepaliveInterval/2 {
			continue
		}
		s.wmu.Lock()
		err := s.writeLocked(frameKeepalive, nil, 0)
		s.wmu.Unlock()
		if err != nil {
			s.Close()
			return
		}
	}
}

// fail ends the session with err as the reason: writes that fail because
// of it return err, so a caller that first sees the end on the write side
// (tunnel.Pump takes whichever side fails first) learns the same reason
// as the reader, such as tunnel.ErrParamsChanged.
func (s *session) fail(err error) {
	s.endErr.CompareAndSwap(nil, &err)
	s.Close()
}

// writeErr turns a write error that came from the session ending itself
// into the reason it ended. Other errors are returned as they are.
func (s *session) writeErr(err error) error {
	if err == nil {
		return nil
	}
	select {
	case <-s.closed:
		if reason := s.endErr.Load(); reason != nil {
			return *reason
		}
	default:
	}
	return err
}

func (s *session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.tls.Close()
		if s.closeFn != nil {
			s.closeFn()
		}
	})
	return nil
}

// sendParams writes the session parameters as the first frame.
func sendParams(tc *tls.Conn, p tunnel.Params) error {
	body, err := json.Marshal(toWire(p))
	if err != nil {
		return err
	}
	buf, err := appendFrame(nil, frameParams, body, 0)
	if err != nil {
		return err
	}
	_, err = tc.Write(buf)
	return err
}

// recvParams reads the session parameters, which must be the first frame.
func recvParams(tc *tls.Conn) (tunnel.Params, error) {
	typ, body, err := readFrame(tc, make([]byte, maxFrameBody))
	if err != nil {
		return tunnel.Params{}, err
	}
	if typ != frameParams {
		return tunnel.Params{}, errors.New("cdn: the server did not start with the session parameters")
	}
	return fromWire(body)
}

// handshake runs the inner TLS handshake with a time limit.
func handshake(ctx context.Context, tc *tls.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	return tc.HandshakeContext(ctx)
}

func addrOf(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}
