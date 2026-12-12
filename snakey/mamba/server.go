package mamba

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Config is what a Mamba server needs besides the shared tunnel.Endpoint.
type Config struct {
	// Key is the server's Mamba private key.
	Key Key
	// Device returns the allowed device with this Mamba public key. The
	// device's session parameters come from the endpoint's Lookup.
	Device func(pub Key) (auth.Device, bool)
}

// Server is a listening Mamba server.
type Server struct {
	conn *net.UDPConn
	me   noise.DHKey
	mac  macKey
	cfg  Config
	ep   *tunnel.Endpoint
	// fresh is FreshFor, copied at start.
	fresh time.Duration

	mu     sync.Mutex
	byAddr map[netip.AddrPort]*serverSession
	byKey  map[Key]*serverSession
	lastTS map[Key]uint64 // newest message 1 timestamp per device

	dropped atomic.Uint64
	done    chan struct{}
	once    sync.Once
}

// Listen starts a Mamba server on a UDP address.
func Listen(addr string, cfg Config, ep *tunnel.Endpoint) (*Server, error) {
	if cfg.Device == nil {
		return nil, errors.New("mamba: no device lookup")
	}
	me, err := dhKey(cfg.Key)
	if err != nil {
		return nil, err
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	s := &Server{
		conn: conn, me: me, mac: newMacKey(Key(me.Public)), cfg: cfg, ep: ep,
		byAddr: map[netip.AddrPort]*serverSession{},
		byKey:  map[Key]*serverSession{},
		lastTS: map[Key]uint64{},
		done:   make(chan struct{}),
		fresh:  freshFor,
	}
	go s.readLoop()
	go s.reap()
	return s, nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.conn.LocalAddr() }

// Dropped counts packets the server threw away without answering.
func (s *Server) Dropped() uint64 { return s.dropped.Load() }

// Close stops the server and ends its sessions.
func (s *Server) Close() error {
	s.once.Do(func() { close(s.done) })
	err := s.conn.Close()
	s.mu.Lock()
	all := make([]*serverSession, 0, len(s.byKey))
	for _, ss := range s.byKey {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.Close()
	}
	return err
}

func (s *Server) readLoop() {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		pkt := buf[:n]
		s.mu.Lock()
		known := s.byAddr[from]
		s.mu.Unlock()
		if known != nil && known.receive(pkt) {
			continue
		}
		if n >= msg1Min {
			if body, ok := s.mac.open(pkt); ok {
				s.handshake(body, from)
				continue
			}
		}
		if s.roam(pkt, from, known) {
			continue
		}
		s.dropped.Add(1)
	}
}

// roam tries a packet from an unknown address against every session: a
// client whose network changed keeps its keys but not its address.
func (s *Server) roam(pkt []byte, from netip.AddrPort, skip *serverSession) bool {
	s.mu.Lock()
	all := make([]*serverSession, 0, len(s.byKey))
	for _, ss := range s.byKey {
		if ss != skip {
			all = append(all, ss)
		}
	}
	s.mu.Unlock()
	for _, ss := range all {
		if ss.receive(pkt) {
			s.mu.Lock()
			if s.byAddr[ss.addr()] == ss {
				delete(s.byAddr, ss.addr())
			}
			ss.setAddr(from)
			s.byAddr[from] = ss
			s.mu.Unlock()
			return true
		}
	}
	return false
}

// handshake answers a message 1 whose mac1 checked out.
func (s *Server) handshake(msg []byte, from netip.AddrPort) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		Prologue:      prologue,
		StaticKeypair: s.me,
	})
	if err != nil {
		return
	}
	payload, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil || len(payload) < msg1Header || payload[0] != version {
		s.dropped.Add(1)
		return
	}
	var pub Key
	copy(pub[:], hs.PeerStatic())
	dev, ok := s.cfg.Device(pub)
	if !ok {
		s.dropped.Add(1)
		return
	}
	ts := binary.BigEndian.Uint64(payload[1:])
	s.mu.Lock()
	if ts <= s.lastTS[pub] {
		s.mu.Unlock()
		s.dropped.Add(1) // replayed or out of order
		return
	}
	s.lastTS[pub] = ts
	s.mu.Unlock()
	p, ok := s.ep.Lookup(dev)
	if !ok || len(p.Addresses) == 0 {
		s.ep.Logger().Warn("mamba: device has no tunnel address", "device", dev.Name)
		return
	}
	p.MTU = s.ep.MTU
	if p.MTU <= 0 {
		p.MTU = tunnel.DefaultMTU
	}
	reply, err := json.Marshal(p)
	if err != nil {
		return
	}
	out, recv, send, err := hs.WriteMessage(make([]byte, 0, msg2Min+len(reply)), reply)
	if err != nil || send == nil {
		return
	}
	k := &keys{send: send.Cipher(), recv: recv.Cipher(), born: time.Now().UnixNano()}
	peerMac := newMacKey(pub)
	out = peerMac.seal(out)

	s.mu.Lock()
	ss := s.byKey[pub]
	fresh := ss == nil
	if fresh {
		ss = &serverSession{srv: s, key: pub, dev: dev, params: p,
			in: make(chan *[]byte, 256), done: make(chan struct{})}
		ss.lastRecv.Store(time.Now().UnixNano())
		s.byKey[pub] = ss
	} else if s.byAddr[ss.addr()] == ss {
		delete(s.byAddr, ss.addr())
	}
	ss.setAddr(from)
	s.byAddr[from] = ss
	// The new keys are used for sending only once the client shows it
	// has them, so a lost message 2 does not cut the tunnel.
	ss.next.Store(k)
	s.mu.Unlock()

	s.conn.WriteToUDPAddrPort(out, from)

	// The IP packet in message 1, unless it is old enough to be a
	// replay from before a restart.
	if early := payload[msg1Header:]; len(early) > 0 {
		age := time.Since(time.Unix(0, int64(ts)))
		if age < s.fresh && age > -s.fresh {
			if l := ipLen(early); l > 0 {
				ss.deliver(early[:l])
			}
		}
	}
	if fresh {
		s.ep.Logger().Info("mamba session", "device", dev.Name, "from", from.String())
		go func() {
			err := s.ep.Serve(ss)
			ss.Close()
			s.ep.Logger().Info("mamba session ended", "device", dev.Name, "err", err)
		}()
	}
}

// reap ends sessions nobody has spoken on for IdleAfter.
func (s *Server) reap() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		s.mu.Lock()
		var idle []*serverSession
		for _, ss := range s.byKey {
			if time.Since(time.Unix(0, ss.lastRecv.Load())) > IdleAfter {
				idle = append(idle, ss)
			}
		}
		s.mu.Unlock()
		for _, ss := range idle {
			ss.Close()
		}
	}
}

func (s *Server) remove(ss *serverSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byKey[ss.key] == ss {
		delete(s.byKey, ss.key)
	}
	if s.byAddr[ss.addr()] == ss {
		delete(s.byAddr, ss.addr())
	}
}

type serverSession struct {
	srv    *Server
	key    Key
	dev    auth.Device
	params tunnel.Params

	to             atomic.Pointer[netip.AddrPort]
	next, cur, old atomic.Pointer[keys]
	sent           atomic.Uint64
	lastSend       atomic.Int64
	lastRecv       atomic.Int64

	in        chan *[]byte
	done      chan struct{}
	closeOnce sync.Once
}

func (ss *serverSession) addr() netip.AddrPort {
	if p := ss.to.Load(); p != nil {
		return *p
	}
	return netip.AddrPort{}
}

func (ss *serverSession) setAddr(a netip.AddrPort) { ss.to.Store(&a) }

// receive decrypts a data packet if it belongs to this session. It runs
// only on the server's read goroutine.
func (ss *serverSession) receive(pkt []byte) bool {
	for i, k := range []*keys{ss.next.Load(), ss.cur.Load(), ss.old.Load()} {
		if k == nil {
			continue
		}
		bp := bufs.Get().(*[]byte)
		pt, n, ok := k.open((*bp)[:0], pkt)
		if !ok {
			bufs.Put(bp)
			continue
		}
		k.window.accept(n)
		if i == 0 {
			// The client uses the newest keys: switch to them.
			ss.old.Store(ss.cur.Load())
			ss.cur.Store(k)
			ss.next.CompareAndSwap(k, nil)
		}
		ss.lastRecv.Store(time.Now().UnixNano())
		if l := ipLen(pt); l > 0 {
			*bp = pt[:l]
			select {
			case ss.in <- bp:
			default:
				bufs.Put(bp)
			}
		} else {
			bufs.Put(bp)
			// A keepalive. Answer it if we have been quiet, so
			// the client knows the tunnel is alive.
			if time.Since(time.Unix(0, ss.lastSend.Load())) >= KeepaliveAfter/2 {
				ss.send(nil)
			}
		}
		return true
	}
	return false
}

func (ss *serverSession) deliver(p []byte) {
	bp := bufs.Get().(*[]byte)
	*bp = append((*bp)[:0], p...)
	select {
	case ss.in <- bp:
	default:
		bufs.Put(bp)
	}
}

func (ss *serverSession) send(pt []byte) error {
	k := ss.cur.Load()
	if k == nil {
		// A new session: the client has these keys as soon as
		// message 2 reaches it. Answers to the packet that came in
		// message 1 must not wait for its confirmation.
		if k = ss.next.Load(); k == nil {
			return nil
		}
	}
	n := atomic.AddUint64(&k.sendCtr, 1) - 1
	pol := ss.srv.ep.Shape
	if len(pt) > 0 {
		if seq := ss.sent.Add(1) - 1; pol.Active(seq) {
			pt = append(slices.Clip(pt), make([]byte, pol.PadLen(len(pt), ss.params.MTU))...)
		}
	}
	bp := bufs.Get().(*[]byte)
	_, err := ss.srv.conn.WriteToUDPAddrPort(k.seal((*bp)[:0], n, pt), ss.addr())
	bufs.Put(bp)
	ss.lastSend.Store(time.Now().UnixNano())
	return err
}

func (ss *serverSession) ReadPacket(b []byte) (int, error) {
	select {
	case bp := <-ss.in:
		n := copy(b, *bp)
		bufs.Put(bp)
		return n, nil
	case <-ss.done:
		return 0, tunnel.ErrClosed
	}
}

func (ss *serverSession) WritePacket(b []byte) ([]byte, error) {
	select {
	case <-ss.done:
		return nil, tunnel.ErrClosed
	default:
	}
	// A failed UDP send is a lost packet, not the end of the session.
	ss.send(b)
	return nil, nil
}

func (ss *serverSession) Params() tunnel.Params { return ss.params }
func (ss *serverSession) Transport() string     { return "mamba" }
func (ss *serverSession) Peer() string          { return ss.dev.Name }
func (ss *serverSession) Underlay() netip.Addr  { return ss.addr().Addr() }
func (ss *serverSession) Close() error {
	ss.closeOnce.Do(func() {
		close(ss.done)
		ss.srv.remove(ss)
	})
	return nil
}
