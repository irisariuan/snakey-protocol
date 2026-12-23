package cobra

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/passthru"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Target says how to reach a Cobra server. The keys are the Mamba keys.
type Target struct {
	// Addr is the server's TCP address, host:port.
	Addr string
	// ServerKey is the server's Mamba public key.
	ServerKey mamba.Key
	// Key is this device's Mamba private key.
	Key mamba.Key
	// Lanes is how many TCP connections to use; 0 means DefaultLanes.
	// The server may grant fewer.
	Lanes int
	// Congestion names the kernel congestion control for the lanes, such
	// as "bbr" (Linux only; a kernel without it keeps its default). Empty
	// keeps the system default.
	Congestion string
	// Passthrough encrypts only the headers of packets whose payload is
	// already encrypted (TLS after its handshake, QUIC short headers;
	// package passthru). Off by default: those payload bytes then cross
	// as they are. Every Cobra server understands such frames.
	Passthrough bool
}

// Client timers.
const (
	// joinWait is how long a client waits for the server to answer a
	// join before it tries again with the next generation.
	joinWait = 5 * time.Second
	// NoLaneFor is how long a client session lives with no lane up
	// before it fails, so the caller runs a new handshake. A server
	// that restarted lost the session and ignores joins.
	NoLaneFor = 6 * time.Second
	// maxGenerations is how many generations a server accepts ahead of
	// the oldest one it still accepts on a lane.
	maxGenerations uint32 = 16
)

// noLaneFor is NoLaneFor; tests shorten it.
var noLaneFor = NoLaneFor

// afterHandshake, if set, runs in Dial between the handshake and start;
// tests use it to fail a session in that gap.
var afterHandshake func(*clientSession)

// Dial runs the handshake on one TCP connection, opens the other lanes
// and returns the session. If d.Early is set, the packet it returns rides
// in the handshake's first message.
func Dial(ctx context.Context, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	host, port, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return nil, fmt.Errorf("cobra: %w", err)
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("cobra: bad port %q", port)
	}
	me, err := dhKey(t.Key)
	if err != nil {
		return nil, err
	}
	lanes := t.Lanes
	if lanes <= 0 {
		lanes = DefaultLanes
	}
	lanes = min(lanes, MaxLanes)
	addrs, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("cobra: %w", err)
	}
	nd := &net.Dialer{KeepAlive: 15 * time.Second, Control: control(d.Control, t.Congestion)}
	var early []byte
	if d.Early != nil {
		early = d.Early()
	}
	var lastErr error
	for _, a := range addrs {
		if err := d.Guard(a); err != nil {
			lastErr = err
			continue
		}
		raddr := netip.AddrPortFrom(a, uint16(pn))
		s, err := handshake(ctx, nd, raddr, t, me, lanes, early, d.Shape)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		s.peer = t.Addr
		s.under = a
		if afterHandshake != nil {
			afterHandshake(s)
		}
		s.start()
		if s.closed() {
			// The server ended the session on lane 0 before Dial could
			// return it (fromServer failed it: new parameters on another
			// network). Its reads would only fail, so report that now and
			// let the caller run a new handshake.
			return nil, fmt.Errorf("cobra: %w", s.ended())
		}
		return s, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no address")
	}
	return nil, fmt.Errorf("cobra: %w", lastErr)
}

func handshake(ctx context.Context, nd *net.Dialer, raddr netip.AddrPort, t Target, me noise.DHKey,
	lanes int, early []byte, sh shape.Policy) (*clientSession, error) {
	conn, err := nd.DialContext(ctx, "tcp", raddr.String())
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(handshakeTimeout))
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		Prologue:      prologue,
		StaticKeypair: me,
		PeerStatic:    t.ServerKey[:],
	})
	if err != nil {
		return nil, err
	}
	payload := make([]byte, msg1Header, msg1Header+len(early)+sh.MaxPad)
	payload[0] = version
	binary.BigEndian.PutUint64(payload[1:], uint64(time.Now().UnixNano()))
	payload[9] = byte(lanes)
	if len(early) > 0 && len(early) <= 1500 {
		payload = append(payload, early...)
	}
	if sh.Active(0) {
		payload = append(payload, make([]byte, sh.PadLen(len(payload), 1400))...)
	}
	msg, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, err
	}
	srvMac := newMacKey(t.ServerKey)
	if _, err := conn.Write(packHandshake(&srvMac, msg)); err != nil {
		return nil, err
	}
	myMac := newMacKey(mamba.Key(me.Public))
	reply, err := readHandshake(conn, &myMac, nil, restMin2)
	if err != nil {
		return nil, err
	}
	p2, _, _, err := hs.ReadMessage(nil, reply)
	if err != nil || len(p2) < msg2Header {
		return nil, errBadHandshake
	}
	var secret [secretSize]byte
	copy(secret[:], p2)
	granted := int(p2[secretSize])
	if granted < 1 || granted > lanes {
		return nil, errors.New("cobra: server granted a bad number of lanes")
	}
	var p tunnel.Params
	if err := json.Unmarshal(p2[msg2Header:], &p); err != nil || len(p.Addresses) == 0 {
		return nil, errors.New("cobra: server sent bad session parameters")
	}
	if p.MTU <= 0 {
		p.MTU = tunnel.DefaultMTU
	}
	if !stop() { // or its deadline could come after this one
		return nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	tuneConn(conn, t.Congestion)

	s := &clientSession{core: newCore(granted, sh, p.MTU), nd: nd, raddr: raddr,
		secret: secret, congestion: t.Congestion,
		gens: make([]uint32, granted), acked: make([]uint32, granted), joining: make([]bool, granted)}
	s.params.Store(p)
	s.onControl = s.fromServer
	if t.Passthrough {
		s.cls = passthru.New()
	}
	// laneDown may run as soon as lane 0 is installed (the server can drop
	// it right after message 2), so all rejoin state exists before that.
	s.laneDown = s.rejoinLater
	l0 := newLane(0, 0, conn, newSealer(&secret, 0, 0, toServer), newOpener(&secret, 0, 0, toClient))
	l0.up.Store(true)
	// Generation 0 of lane 0 was the handshake's connection.
	s.gens[0], s.acked[0] = 1, 1
	s.install(l0)
	ok = true
	return s, nil
}

type clientSession struct {
	*core
	nd         *net.Dialer
	raddr      netip.AddrPort
	secret     [secretSize]byte
	congestion string

	mu      sync.Mutex
	gens    []uint32 // next generation to try, per lane
	acked   []uint32 // the oldest generation the server still accepts, per lane
	joining []bool

	lastRev atomic.Uint64
	// closing is set when Close starts. Close says goodbye and waits a
	// moment before it shuts the session, and the server drops the lanes
	// on that goodbye: lanes ending then must not be opened again.
	closing atomic.Bool
}

// leaving reports whether the session is closed or being closed, so no
// lane should be opened for it.
func (s *clientSession) leaving() bool { return s.closing.Load() || s.closed() }

// fromServer handles a control message from the server: an update.
func (s *clientSession) fromServer(pt []byte) {
	rev, body, ok := parseUpdate(pt)
	if !ok {
		return
	}
	for {
		last := s.lastRev.Load()
		if rev <= last {
			return
		}
		if s.lastRev.CompareAndSwap(last, rev) {
			break
		}
	}
	var p tunnel.Params
	if err := json.Unmarshal(body, &p); err != nil || len(p.Addresses) == 0 {
		return
	}
	if p.MTU <= 0 {
		p.MTU = tunnel.DefaultMTU
	}
	if !tunnel.SameNetwork(s.params.Load(), p) {
		s.fail(tunnel.ErrParamsChanged)
		return
	}
	s.params.Store(p)
}

// Changed is closed when the server sends new parameters (tunnel.Watchable).
func (s *clientSession) Changed() <-chan struct{} { return s.params.Changed() }

// noticeUpdates tells a server that announced updates that this client
// takes them.
func (s *clientSession) noticeUpdates() {
	if s.params.Load().Updates {
		s.control(updatesNotice)
	}
}

func (s *clientSession) start() {
	s.noticeUpdates()
	for i := 1; i < len(s.lanes); i++ {
		s.rejoin(i)
	}
	go s.timers()
}

// rejoinLater is called when a lane ends: it opens the lane again.
func (s *clientSession) rejoinLater(l *lane) { s.rejoin(l.idx) }

// rejoin opens lane i in the background, unless that is under way.
func (s *clientSession) rejoin(i int) {
	if s.leaving() {
		return
	}
	s.mu.Lock()
	if s.joining[i] {
		s.mu.Unlock()
		return
	}
	s.joining[i] = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.joining[i] = false
			s.mu.Unlock()
		}()
		backoff := 200 * time.Millisecond
		for !s.leaving() {
			s.mu.Lock()
			gen := s.gens[i]
			if gen >= s.acked[i]+maxGenerations {
				s.mu.Unlock()
				return // the server would refuse it; a new handshake is due
			}
			s.gens[i] = gen + 1
			s.mu.Unlock()
			if s.join(i, gen) {
				s.mu.Lock()
				s.acked[i] = gen + 1
				s.mu.Unlock()
				return
			}
			select {
			case <-time.After(backoff):
			case <-s.done:
				return
			}
			backoff = min(backoff*2, 5*time.Second)
		}
	}()
}

// join opens lane i at generation gen and waits for the server's answer.
func (s *clientSession) join(i int, gen uint32) bool {
	ctx, cancel := context.WithTimeout(context.Background(), joinWait)
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	conn, err := s.nd.DialContext(ctx, "tcp", s.raddr.String())
	if err != nil {
		return false
	}
	if s.leaving() {
		// Close started while this connection was being dialed.
		conn.Close()
		return false
	}
	tok := joinToken(&s.secret, uint32(i), gen)
	if _, err := conn.Write(tok[:]); err != nil {
		conn.Close()
		return false
	}
	l := newLane(i, gen, conn, newSealer(&s.secret, uint32(i), gen, toServer), newOpener(&s.secret, uint32(i), gen, toClient))
	s.install(l)
	// The server's first frame (an empty one) marks the lane up.
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		if l.up.Load() {
			return true
		}
		select {
		case <-l.done:
			return false
		case <-ctx.Done():
			l.close()
			return false
		case <-t.C:
		}
	}
}

// timers sends keepalives and fails the session once it has had no lane
// for noLaneFor.
func (s *clientSession) timers() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var since time.Time
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.keepalives(now)
			if s.anyUp() {
				since = time.Time{}
				continue
			}
			if since.IsZero() {
				since = now
			} else if now.Sub(since) >= noLaneFor {
				s.shutdown()
				return
			}
		}
	}
}

func (s *clientSession) Close() error {
	s.closing.Store(true)
	if !s.closed() {
		s.goodbye()
	}
	s.shutdown()
	return nil
}
