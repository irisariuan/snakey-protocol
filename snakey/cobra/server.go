package cobra

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/passthru"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Config is what a Cobra server needs besides the shared tunnel.Endpoint.
type Config struct {
	// Key is the server's Mamba private key.
	Key mamba.Key
	// Device returns the allowed device with this Mamba public key.
	Device func(pub mamba.Key) (auth.Device, bool)
	// MaxLanes bounds the lanes one session may use; 0 means MaxLanes.
	MaxLanes int
	// Congestion names the kernel congestion control for what the server
	// sends, such as "bbr" (Linux only). Empty keeps the default.
	Congestion string
	// Passthrough encrypts only the headers of packets whose payload is
	// already encrypted (package passthru). Off by default. The server
	// understands such frames from clients either way.
	Passthrough bool
	// Control, if set, is called for the listening socket before it is
	// bound, as net.ListenConfig.Control: a program uses it to keep
	// the server's connections outside its own VPN routes (a socket
	// mark, which accepted connections inherit on Linux, or a bound
	// interface). For an address without a host the listener is one
	// dual-stack socket, which Control sees as "tcp6": set the IPv6
	// option there, and the IPv4 one too where the platform needs both
	// for IPv4-mapped traffic (Windows).
	Control func(network, address string, c syscall.RawConn) error

	// afterReply, if set, runs right after the server wrote message 2;
	// tests use it to hold the server there.
	afterReply func()
}

// maxPending bounds connections that have not finished a handshake or a
// join; more are closed at once.
const maxPending = 512

// Server is a listening Cobra server.
type Server struct {
	ln    net.Listener
	me    noise.DHKey
	mac   macKey
	cfg   Config
	ep    *tunnel.Endpoint
	fresh time.Duration

	mu     sync.Mutex
	byKey  map[mamba.Key]*serverSession
	tokens map[[tokenSize]byte]joinRef
	lastTS map[mamba.Key]uint64
	// serving holds connections between Accept and the end of serveConn:
	// handshakes, joins not yet handed to a lane, and silent() waits.
	serving map[net.Conn]struct{}

	pending chan struct{}
	dropped atomic.Uint64
	done    chan struct{}
	once    sync.Once
}

type joinRef struct {
	ss   *serverSession
	lane int
	gen  uint32
}

// freshFor is FreshFor; tests change it.
var freshFor = FreshFor

// Listen starts a Cobra server on a TCP address.
func Listen(addr string, cfg Config, ep *tunnel.Endpoint) (*Server, error) {
	if cfg.Device == nil {
		return nil, errors.New("cobra: no device lookup")
	}
	me, err := dhKey(cfg.Key)
	if err != nil {
		return nil, err
	}
	if cfg.MaxLanes <= 0 || cfg.MaxLanes > MaxLanes {
		cfg.MaxLanes = MaxLanes
	}
	ln, err := (&net.ListenConfig{Control: cfg.Control}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		ln: ln, me: me, mac: newMacKey(mamba.Key(me.Public)), cfg: cfg, ep: ep,
		fresh:   freshFor,
		byKey:   map[mamba.Key]*serverSession{},
		tokens:  map[[tokenSize]byte]joinRef{},
		lastTS:  map[mamba.Key]uint64{},
		serving: map[net.Conn]struct{}{},
		pending: make(chan struct{}, maxPending),
		done:    make(chan struct{}),
	}
	go s.acceptLoop()
	go s.timers()
	return s, nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Dropped counts connections the server gave up on without answering.
func (s *Server) Dropped() uint64 { return s.dropped.Load() }

// Close stops the server and ends its sessions.
func (s *Server) Close() error {
	s.once.Do(func() { close(s.done) })
	err := s.ln.Close()
	s.mu.Lock()
	all := make([]*serverSession, 0, len(s.byKey))
	for _, ss := range s.byKey {
		all = append(all, ss)
	}
	conns := make([]net.Conn, 0, len(s.serving))
	for c := range s.serving {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	return err
}

// track adds c to s.serving, unless the server is closed. Close takes its
// list under s.mu after closing s.done, so every connection is either in
// that list or refused here.
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	s.serving[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.serving, c)
	s.mu.Unlock()
}

func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.pending <- struct{}{}:
			go func() {
				defer func() { <-s.pending }()
				if !s.track(c) {
					c.Close()
					return
				}
				s.serveConn(c)
				s.untrack(c)
			}()
		default:
			c.Close()
		}
	}
}

// serveConn reads the first bytes of a new connection: a join token, or
// the start of a handshake.
func (s *Server) serveConn(c net.Conn) {
	tuneConn(c, s.cfg.Congestion)
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	var first [tokenSize]byte
	if _, err := io.ReadFull(c, first[:]); err != nil {
		c.Close()
		return
	}
	s.mu.Lock()
	ref, ok := s.tokens[first]
	if ok {
		ref.ss.useToken(ref.lane, ref.gen)
	}
	s.mu.Unlock()
	if ok {
		ref.ss.join(ref.lane, ref.gen, c)
		return
	}
	if !s.handshake(c, first[:]) {
		s.dropped.Add(1)
		s.silent(c)
	}
}

// silent keeps a connection that failed open for a while, reading and
// ignoring what comes, then closes it, so a prober learns nothing from
// when or how the server hangs up.
func (s *Server) silent(c net.Conn) {
	n, _ := rand.Int(rand.Reader, big.NewInt(10_000))
	c.SetReadDeadline(time.Now().Add(10*time.Second + time.Duration(n.Int64())*time.Millisecond))
	io.Copy(io.Discard, c)
	c.Close()
}

// handshake answers a message 1. It reports false if the message was not
// one, without having sent anything.
func (s *Server) handshake(c net.Conn, first []byte) bool {
	msg, err := readHandshake(c, &s.mac, first, restMin1)
	if err != nil {
		return false
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		Prologue:      prologue,
		StaticKeypair: s.me,
	})
	if err != nil {
		return false
	}
	payload, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil || len(payload) < msg1Header || payload[0] != version {
		return false
	}
	var pub mamba.Key
	copy(pub[:], hs.PeerStatic())
	dev, ok := s.cfg.Device(pub)
	if !ok {
		return false
	}
	ts := binary.BigEndian.Uint64(payload[1:])
	s.mu.Lock()
	if ts <= s.lastTS[pub] {
		s.mu.Unlock()
		return false // replayed or out of order
	}
	s.lastTS[pub] = ts
	s.mu.Unlock()
	p, ok := s.ep.Params(dev)
	if !ok {
		s.ep.Logger().Warn("cobra: device has no tunnel address", "device", dev.Name)
		return false
	}
	params, err := json.Marshal(p)
	if err != nil {
		return false
	}
	lanes := min(max(int(payload[9]), 1), s.cfg.MaxLanes)
	var secret [secretSize]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return false
	}
	reply := make([]byte, 0, msg2Header+len(params))
	reply = append(reply, secret[:]...)
	reply = append(reply, byte(lanes))
	reply = append(reply, params...)
	out, _, _, err := hs.WriteMessage(nil, reply)
	if err != nil {
		return false
	}
	ss := &serverSession{core: newCore(lanes, s.ep.Shape, p.MTU), srv: s, key: pub, dev: dev,
		secret: secret, next: make([]uint32, lanes), ts: ts}
	ss.params.Store(p)
	ss.peer = dev.Name
	ss.onControl = func(pt []byte) {
		if isUpdatesNotice(pt) {
			ss.peerUpdates.Store(true)
		}
	}
	if s.cfg.Passthrough {
		ss.cls = passthru.New()
	}
	if ap, err := netAddrPort(c.RemoteAddr()); err == nil {
		ss.under = ap
	}
	ss.onBye = func() { ss.Close() }
	ss.laneDown = func(*lane) { ss.lastDown.Store(time.Now().UnixNano()) }
	ss.lastDown.Store(time.Now().UnixNano())

	// The join tokens must work before message 2 leaves: a client opens
	// its other lanes as soon as it reads message 2, and a join that came
	// before its token would look like a bad handshake and go unanswered.
	// The session replaces an older one only once message 2 is sent.
	s.mu.Lock()
	ss.next[0] = 1 // generation 0 of lane 0 is this connection
	for i := range lanes {
		ss.addTokens(i, ss.next[i])
	}
	s.mu.Unlock()

	// No need to answer if the server closed meanwhile.
	select {
	case <-s.done:
		ss.Close()
		c.Close()
		return true
	default:
	}
	peerMac := newMacKey(pub)
	c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	_, err = c.Write(packHandshake(&peerMac, out))
	c.SetWriteDeadline(time.Time{})
	if s.cfg.afterReply != nil {
		s.cfg.afterReply()
	}
	if err != nil {
		ss.Close()
		c.Close()
		return true
	}

	// Close takes its list of sessions under s.mu after closing s.done, so
	// a session that gets here after that list was taken sees s.done
	// closed and ends itself; otherwise nothing would ever end it.
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		ss.Close()
		c.Close()
		return true
	default:
	}
	old := s.byKey[pub]
	if old != nil && old.ts > ts {
		// A newer handshake from this device finished first: it keeps
		// the session, and this older one ends.
		s.mu.Unlock()
		ss.Close()
		c.Close()
		return true
	}
	s.byKey[pub] = ss
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
	c.SetReadDeadline(time.Time{})

	l0 := newLane(0, 0, c, newSealer(&secret, 0, 0, toClient), newOpener(&secret, 0, 0, toServer))
	l0.up.Store(true)
	ss.install(l0)

	// The IP packet in message 1, unless it is old enough to be a replay
	// from before a restart.
	if early := payload[msg1Header:]; len(early) > 0 {
		age := time.Since(time.Unix(0, int64(ts)))
		if age < s.fresh && age > -s.fresh {
			if n := ipLen(early); n > 0 {
				bp := bufs.Get().(*[]byte)
				*bp = append((*bp)[:0], early[:n]...)
				select {
				case ss.in <- bp:
				default:
					bufs.Put(bp)
				}
			}
		}
	}
	s.ep.Logger().Info("cobra session", "device", dev.Name, "from", c.RemoteAddr().String(), "lanes", lanes)
	go func() {
		err := s.ep.Run(dev, ss)
		ss.Close()
		s.ep.Logger().Info("cobra session ended", "device", dev.Name, "err", err)
	}()
	return true
}

// timers sends keepalives and ends sessions that have had no lane for
// IdleAfter.
func (s *Server) timers() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			all := make([]*serverSession, 0, len(s.byKey))
			for _, ss := range s.byKey {
				all = append(all, ss)
			}
			s.mu.Unlock()
			for _, ss := range all {
				ss.keepalives(now)
				if !ss.hasLane() && now.Sub(time.Unix(0, ss.lastDown.Load())) > IdleAfter {
					ss.Close()
				}
			}
		}
	}
}

type serverSession struct {
	*core
	srv      *Server
	key      mamba.Key
	dev      auth.Device
	secret   [secretSize]byte
	ts       uint64   // timestamp of the handshake's message 1
	next     []uint32 // oldest generation accepted per lane; under srv.mu
	lastDown atomic.Int64
	closeMu  sync.Once

	rev         atomic.Uint64
	peerUpdates atomic.Bool // the client takes updates
}

// Update sends the client new parameters (tunnel.Updater).
func (ss *serverSession) Update(p tunnel.Params) bool {
	if !ss.peerUpdates.Load() || ss.closed() || !tunnel.SameNetwork(ss.params.Load(), p) {
		return false
	}
	p.Updates = true
	body, err := json.Marshal(p)
	if err != nil || len(body) > 0xffff {
		return false
	}
	if !ss.control(updateMessage(ss.rev.Add(1), body)) {
		return false
	}
	ss.params.Store(p)
	return true
}

// addTokens registers the join tokens of lane i for generations from
// `from`. The caller holds srv.mu.
func (ss *serverSession) addTokens(i int, from uint32) {
	for g := from; g < from+maxGenerations; g++ {
		ss.srv.tokens[joinToken(&ss.secret, uint32(i), g)] = joinRef{ss, i, g}
	}
}

func (ss *serverSession) dropTokens(i int, from uint32) {
	for g := from; g < from+maxGenerations; g++ {
		delete(ss.srv.tokens, joinToken(&ss.secret, uint32(i), g))
	}
}

// useToken retires generation gen of lane i and every older one. The
// caller holds srv.mu.
func (ss *serverSession) useToken(i int, gen uint32) {
	ss.dropTokens(i, ss.next[i])
	ss.next[i] = gen + 1
	ss.addTokens(i, ss.next[i])
}

// join makes c lane i at generation gen and answers with an empty frame.
func (ss *serverSession) join(i int, gen uint32, c net.Conn) {
	if ss.closed() {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	l := newLane(i, gen, c, newSealer(&ss.secret, uint32(i), gen, toClient), newOpener(&ss.secret, uint32(i), gen, toServer))
	l.up.Store(true)
	bp := bufs.Get().(*[]byte)
	*bp = (*bp)[:0]
	l.enqueue(bp)
	ss.install(l)
}

func (ss *serverSession) hasLane() bool {
	for i := range ss.lanes {
		if ss.lanes[i].Load() != nil {
			return true
		}
	}
	return false
}

func (ss *serverSession) Close() error {
	ss.closeMu.Do(func() {
		s := ss.srv
		s.mu.Lock()
		if s.byKey[ss.key] == ss {
			delete(s.byKey, ss.key)
		}
		for i := range ss.next {
			ss.dropTokens(i, ss.next[i])
		}
		s.mu.Unlock()
		ss.shutdown()
	})
	return nil
}

func netAddrPort(a net.Addr) (netip.Addr, error) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, errors.New("not a TCP address")
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return netip.Addr{}, errors.New("bad address")
	}
	return ip.Unmap(), nil
}
