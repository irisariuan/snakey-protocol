package cdn

import (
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
	sent     uint64
	lastSent atomic.Int64

	rbuf []byte

	// peerUpdates (server side) says the client takes updates.
	peerUpdates atomic.Bool

	closeOnce sync.Once
	closed    chan struct{}
	closeFn   func()
}

func newSession(tc *tls.Conn, p tunnel.Params, peer string, policy shape.Policy, closeFn func()) *session {
	s := &session{
		tls:     tc,
		mtu:     p.MTU,
		peer:    peer,
		policy:  policy,
		wbuf:    make([]byte, 0, frameHeader+2+p.MTU+policy.MaxPad),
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
		s.tls.SetReadDeadline(time.Now().Add(idleTimeout))
		typ, body, err := readFrame(s.tls, s.rbuf)
		if err != nil {
			return 0, err
		}
		switch typ {
		case framePacket, framePadded:
			if len(body) == 0 || len(body) > s.mtu {
				continue
			}
			return copy(b, body), nil
		case frameUpdates:
			if s.server {
				s.peerUpdates.Store(true)
			}
		case frameUpdate:
			if s.server {
				continue
			}
			p, err := fromWire(body)
			if err != nil {
				continue
			}
			if !tunnel.SameNetwork(s.params.Load(), p) {
				s.Close()
				return 0, tunnel.ErrParamsChanged
			}
			s.params.Store(p)
		default:
			// Keepalives, and frame types a newer peer may send.
		}
	}
}

func (s *session) WritePacket(b []byte) ([]byte, error) {
	if len(b) > s.mtu {
		return nil, nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	typ, pad := byte(framePacket), 0
	if s.policy.Active(s.sent) {
		typ = framePadded
		pad = s.policy.PadLen(len(b), s.mtu+s.policy.MaxPad)
	}
	s.sent++
	return nil, s.writeLocked(typ, b, pad)
}

// writeLocked sends one frame as one TLS record, which the WebSocket layer
// sends as one message.
func (s *session) writeLocked(typ byte, body []byte, pad int) error {
	buf, err := appendFrame(s.wbuf[:0], typ, body, pad)
	if err != nil {
		return err
	}
	s.tls.SetWriteDeadline(time.Now().Add(idleTimeout))
	if _, err := s.tls.Write(buf); err != nil {
		return err
	}
	s.lastSent.Store(time.Now().UnixNano())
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
