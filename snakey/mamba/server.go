package mamba

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/passthru"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Config is what a Mamba server needs besides the shared tunnel.Endpoint.
type Config struct {
	// Key is the server's Mamba private key.
	Key Key
	// Device returns the allowed device with this Mamba public key. The
	// device's session parameters come from the endpoint's Lookup.
	Device func(pub Key) (auth.Device, bool)
	// NoOffload keeps the kernel from joining datagrams (UDP GSO and
	// GRO on Linux). Batched sends and receives stay on.
	NoOffload bool
	// Passthrough encrypts only the headers of packets whose payload is
	// already encrypted (package passthru), for clients that understand
	// it. Off by default. The server understands such packets from
	// clients either way.
	Passthrough bool
	// Control, if set, is called for each of the server's sockets
	// before it is bound, as net.ListenConfig.Control: a program uses
	// it to keep the sockets outside its own VPN routes (a socket mark
	// or a bound interface), so answers reach the clients directly.
	Control func(network, address string, c syscall.RawConn) error
	// Transport is the name the sessions give as their Transport; empty
	// means "mamba".
	Transport string
	// Stray, if set, is offered each datagram that is not data of a
	// session at its address, before it is looked at as a handshake. It
	// reports whether the datagram was for it. reply answers from the
	// address and socket pkt came in on. pkt is only valid during the
	// call, which is made on the goroutine that reads the socket. Krait
	// finds the way to its clients with it (STUN on the same socket).
	Stray func(pkt []byte, from netip.AddrPort, reply func([]byte)) bool
}

// Server is a listening Mamba server.
type Server struct {
	socks []*udpSock
	me    noise.DHKey
	mac   macKey
	cfg   Config
	ep    *tunnel.Endpoint
	// fresh is FreshFor, copied at start.
	fresh time.Duration

	mu     sync.Mutex
	byAddr map[netip.AddrPort]*serverSession
	byKey  map[Key]*serverSession
	lastTS map[Key]uint64 // newest message 1 timestamp per device
	// sessions is byKey's values, so roam can walk them without mu: a
	// list never changes; each change of byKey drops it (under mu) and
	// the next roam lists them again (see roamSessions).
	sessions atomic.Pointer[[]*serverSession]

	dropped  atomic.Uint64
	done     chan struct{}
	once     sync.Once
	closeErr error // what the first Close returned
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
	conns, err := listenUDP(addr, cfg.Control)
	if err != nil {
		return nil, err
	}
	s := &Server{
		me: me, mac: newMacKey(Key(me.Public)), cfg: cfg, ep: ep,
		byAddr: map[netip.AddrPort]*serverSession{},
		byKey:  map[Key]*serverSession{},
		lastTS: map[Key]uint64{},
		done:   make(chan struct{}),
		fresh:  freshFor,
	}
	for _, c := range conns {
		sock := newSock(c, false, !cfg.NoOffload)
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la.IP.IsUnspecified() {
			// A wildcard socket must answer from the address each
			// client dialed (sticky.go).
			sock.stick()
		}
		s.socks = append(s.socks, sock)
		go s.readLoop(sock)
	}
	go s.reap()
	return s, nil
}

// listenUDP opens the server's sockets: one for an address with a host,
// one per IP version for a bare port, so each is read in batches with its
// own address family.
func listenUDP(addr string, control func(string, string, syscall.RawConn) error) ([]*net.UDPConn, error) {
	// ctlErr is the last error Control itself returned, so a socket
	// Control refused is told apart from a machine without IPv6.
	var ctlErr error
	lc := net.ListenConfig{}
	if control != nil {
		lc.Control = func(network, address string, c syscall.RawConn) error {
			err := control(network, address, c)
			if err != nil {
				ctlErr = err
			}
			return err
		}
	}
	listen := func(network string, ua *net.UDPAddr) (*net.UDPConn, error) {
		c, err := lc.ListenPacket(context.Background(), network, ua.String())
		if err != nil {
			return nil, err
		}
		return c.(*net.UDPConn), nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if h, err := netip.ParseAddr(host); host != "" && (err != nil || !h.IsUnspecified()) {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		network := "udp4"
		if ua.IP.To4() == nil {
			network = "udp6"
		}
		c, err := listen(network, ua)
		if err != nil {
			return nil, err
		}
		return []*net.UDPConn{c}, nil
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("mamba: bad port %q", port)
	}
	c4, err := listen("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(pn)})
	if err != nil {
		return nil, err
	}
	conns := []*net.UDPConn{c4}
	// IPv6 too, on the same port, where the machine has it.
	p := c4.LocalAddr().(*net.UDPAddr).Port
	// Control refusing the IPv6 socket is an error, not a missing IPv6:
	// the server would quietly serve IPv4 only.
	c6, err := listen("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: p})
	switch {
	case err == nil:
		conns = append(conns, c6)
	case ctlErr != nil:
		c4.Close()
		return nil, err
	}
	return conns, nil
}

// WriteTo sends a datagram that belongs to no session (see Config.Stray)
// from the server's socket of that IP version.
func (s *Server) WriteTo(pkt []byte, to netip.AddrPort) error {
	for _, sock := range s.socks {
		la, ok := sock.conn.LocalAddr().(*net.UDPAddr)
		if ok && (la.IP.To4() != nil) == to.Addr().Unmap().Is4() {
			return sock.write([][]byte{pkt}, to, local{})
		}
	}
	return fmt.Errorf("mamba: no socket for %s", to.Addr())
}

// Addrs are the addresses of the server's sockets, one per IP version.
func (s *Server) Addrs() []netip.AddrPort {
	var out []netip.AddrPort
	for _, sock := range s.socks {
		if la, ok := sock.conn.LocalAddr().(*net.UDPAddr); ok {
			ap := la.AddrPort()
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
	}
	return out
}

// Addr is the address the server listens on.
func (s *Server) Addr() net.Addr { return s.socks[0].conn.LocalAddr() }

// Offload reports whether the kernel joins datagrams for sending (GSO)
// and receiving (GRO) on the server's first socket.
func (s *Server) Offload() (tx, rx bool) { return s.socks[0].offloading() }

// Dropped counts packets the server threw away without answering,
// including data packets a session had no room for in its queue and
// those still in its queue when it ended.
func (s *Server) Dropped() uint64 { return s.dropped.Load() }

// Close stops the server and ends its sessions. The sessions end first,
// while the sockets are still open, so each can tell its client (a
// client that takes updates then connects again at once).
// Every call waits for the first to finish and returns its result.
func (s *Server) Close() error {
	s.once.Do(func() { s.closeErr = s.shutdown() })
	return s.closeErr
}

func (s *Server) shutdown() error {
	close(s.done)
	// No handshake goes on once done is closed (handshake checks it
	// under mu), so this list has every session.
	s.mu.Lock()
	all := make([]*serverSession, 0, len(s.byKey))
	for _, ss := range s.byKey {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.Close()
	}
	var err error
	for _, sock := range s.socks {
		if e := sock.conn.Close(); e != nil {
			err = e
		}
	}
	return err
}

// closing reports whether Close has begun. handshake checks it each time
// it takes mu: Close may already have listed the sessions it ends, so no
// handshake goes on (a new session would never be ended, a renewed one
// would race with the session's goodbye).
func (s *Server) closing() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *Server) readLoop(sock *udpSock) {
	slots := make([]rxSlot, cap(sock.pkts))
	sess := make([]*serverSession, cap(sock.pkts))
	// The keys the batch tried for each datagram (openBatch clears
	// slots[i].k when the counter is out of the window), so the slow
	// path does not open it with them again.
	tried := make([]*keys, cap(sock.pkts))
	for {
		pkts, from, dst, err := sock.read()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Which session each datagram claims to belong to, by source
		// address, and that session's current keys.
		s.mu.Lock()
		for i := range pkts {
			sess[i] = s.byAddr[from[i]]
		}
		s.mu.Unlock()
		for i := range pkts {
			slots[i].k = nil
			if ss := sess[i]; ss != nil {
				slots[i].k = ss.recvKeys()
			}
			tried[i] = slots[i].k
		}
		openBatch(pkts, slots[:len(pkts)])
		now := time.Now().UnixNano()
		for i, pkt := range pkts {
			sl, ss := &slots[i], sess[i]
			if sl.ok {
				ss.accepted(sl.k, now)
				if sock.sticky {
					ss.setLocal(dst[i])
				}
				if ipLen(sl.pt) > 0 {
					if queue(ss.in, sl.bp, sl.pt) {
						s.dropped.Add(1)
					}
				} else {
					bye := ss.control(sl.k, sl.pt)
					bufs.Put(sl.bp)
					if bye {
						ss.Close()
						continue
					}
				}
				ss.keepalive()
				continue
			}
			if sl.dup {
				s.dropped.Add(1)
				continue
			}
			var d local
			if sock.sticky {
				d = dst[i]
			}
			s.slow(sock, pkt, from[i], d, ss, tried[i])
		}
	}
}

// slow handles a datagram the batch could not: data under the session's
// other keys, a message 1, or a client that moved to a new address.
// tried are the keys the batch already failed to open it with.
func (s *Server) slow(sock *udpSock, pkt []byte, from netip.AddrPort, dst local, known *serverSession, tried *keys) {
	if known != nil && known.receive(pkt, tried) {
		known.setLocal(dst)
		return
	}
	if s.cfg.Stray != nil && s.cfg.Stray(pkt, from, func(b []byte) { sock.write([][]byte{b}, from, dst) }) {
		return
	}
	if len(pkt) >= msg1Min {
		if body, ok := s.mac.open(pkt); ok {
			s.handshake(sock, body, from, dst)
			return
		}
	}
	if s.roam(sock, pkt, from, dst, known) {
		return
	}
	s.dropped.Add(1)
}

// roam tries a packet from an unknown address against the sessions: a
// client whose network changed keeps its keys but not its address.
//
// Anyone can send such a packet, so it must not cost an AEAD open per
// session. A key set is tried only if the packet's counter is one its
// client could be sending (see keys.roamDistance), which a random
// counter is for about one key set in 2000; and of those, only the
// roamTries closest to their newest counter seen, so even a packet made
// to fit every session costs a few AEAD opens, as one from a known
// address does. (Finding them still reads every session's keys: cheap,
// but linear in the number of sessions.) A real client's next packet is
// just past the newest one seen, so it comes first. A client whose
// packets are not found starts a new handshake within UnansweredAfter
// from where it is now; its first packets under the new keys come from
// the address of that message 1, and are tried first of all.
func (s *Server) roam(sock *udpSock, pkt []byte, from netip.AddrPort, dst local, skip *serverSession) bool {
	if len(pkt) < Overhead {
		return false
	}
	// An earlier packet of the same read batch may have moved a session
	// here already (the batch looked addresses up before it): that one
	// alone is tried in full, as for a known address.
	s.mu.Lock()
	moved := s.byAddr[from]
	s.mu.Unlock()
	if moved != nil && moved != skip && moved.receive(pkt, nil) {
		moved.setLocal(dst)
		return true
	}
	var best [roamTries]roamCand
	for _, c := range s.roamCandidates(pkt, from, &best, skip, moved) {
		if !c.ss.receiveWith(c.k, pkt) {
			continue
		}
		ss := c.ss
		s.mu.Lock()
		if s.byKey[ss.key] != ss {
			// Ended meanwhile: do not register it again.
			s.mu.Unlock()
			return true
		}
		wasLost := s.moveTo(ss, from)
		ss.setLocal(dst)
		ss.sock.Store(sock)
		s.mu.Unlock()
		if wasLost {
			// The answer to this packet (see receiveWith) went nowhere:
			// send it now that the session has an address again.
			ss.lastSend.Store(0)
			ss.keepalive()
		}
		return true
	}
	return false
}

// roamCandidates picks the key sets roam tries pkt with, closest first,
// into best.
func (s *Server) roamCandidates(pkt []byte, from netip.AddrPort, best *[roamTries]roamCand, skip, moved *serverSession) []roamCand {
	nbest := 0
	low := counterOf(pkt)
	all := s.roamSessions()
	if len(all) == 0 {
		return nil
	}
	// Ties are broken by the order of the walk: start it anywhere, so no
	// session always comes last.
	start := mrand.IntN(len(all))
	for j := range all {
		ss := all[(start+j)%len(all)]
		if ss == skip || ss == moved {
			continue
		}
		var next, alt *keys
		if p := ss.pend.Load(); p != nil {
			next, alt = p.next, p.alt
		}
		// A client may send its tries from two addresses (its network
		// changed in between) and finish with either answer: both
		// tries' unused keys count as from here if either came from
		// here.
		hsFrom := (next != nil && next.from == from) || (alt != nil && alt.from == from)
		for _, k := range [...]*keys{next, alt, ss.cur.Load(), ss.old.Load()} {
			if k == nil {
				continue
			}
			d, unused, ok := k.roamDistance(low)
			if !ok {
				continue
			}
			if unused && (k.from == from || hsFrom && (k == next || k == alt)) {
				// Unused keys of a handshake from this very address.
				// Only a holder of a device key can make such keys,
				// so nobody else can win this way.
				d = 0
			}
			if nbest == roamTries && d >= best[nbest-1].d {
				continue
			}
			// Insert in order of distance, dropping the farthest.
			i := min(nbest, roamTries-1)
			for ; i > 0 && best[i-1].d > d; i-- {
				best[i] = best[i-1]
			}
			best[i] = roamCand{ss, k, d}
			nbest = min(nbest+1, roamTries)
		}
	}
	return best[:nbest]
}

// roamTries is the most key sets roam opens a packet with: twice what a
// packet from a known address may cost (see serverSession.receive).
const roamTries = 8

type roamCand struct {
	ss *serverSession
	k  *keys
	d  uint64
}

// roamAhead is how far past the newest counter seen under a key set a
// packet from a new address may be: 2^20 packets is over 5 s of sending
// at 2 Gbit/s, longer than a client sends unanswered before it starts a
// new handshake (UnansweredAfter).
const roamAhead = 1 << 20

// roamDistance reports whether a packet whose counter has these low bits
// could be from the client of these keys (within the replay window or at
// most roamAhead past the newest one seen, or below roamAhead if none
// was), and how far past the newest one it is (unused keys count from
// -1; packets a little late rank after all that are ahead), and whether no packet was taken
// under these keys yet (unused). It costs no cryptography and no lock.
func (k *keys) roamDistance(low uint32) (d uint64, unused, ok bool) {
	// Without win: this runs for every key set of every session, for
	// packets anyone can send. A stale copy only changes which key sets
	// are tried; k.open checks the counter again under win, and a packet
	// it already saw costs no decryption.
	seen := k.seen.Load()
	if seen == 0 {
		return uint64(low) + 1, true, uint64(low) < roamAhead
	}
	top := seen - 1
	n := decodeCounter(top, true, low)
	switch {
	case n > top:
		return n - top, false, n-top <= roamAhead
	case top-n >= windowSize:
		return 0, false, false
	default:
		// Late, or already seen (the bitmap is not read here): ranked
		// after every packet past the newest one, so that the many
		// sessions whose counters lie just above a roaming client's
		// cannot crowd it out.
		return roamAhead + 1 + (top - n), false, true
	}
}

// handshake answers a message 1 whose mac1 checked out.
func (s *Server) handshake(sock *udpSock, msg []byte, from netip.AddrPort, dst local) {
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
	// The newest update the parameters below can carry: read before
	// them, so an update made in between is not counted as carried.
	// Message 2 also names the session's updates (sid) and the newest
	// one it carries, so a client that already took a newer update keeps
	// it (see clientSession.slow).
	revOf := s.byKey[pub]
	var rev uint64
	var sid string
	if revOf != nil {
		rev, sid = revOf.rev.Load(), revOf.sid
	} else {
		sid = newSID()
	}
	s.mu.Unlock()
	p, ok := s.ep.Params(dev)
	if !ok {
		s.ep.Logger().Warn("mamba: device has no tunnel address", "device", dev.Name)
		return
	}
	p.Passthrough = true
	m2 := msg2Params{Params: p, MambaSession: sid, MambaRev: &rev}
	if legacyMsg2.Load() {
		m2 = msg2Params{Params: p}
	}
	reply, err := json.Marshal(m2)
	if err != nil {
		return
	}
	out, recv, send, err := hs.WriteMessage(make([]byte, 0, msg2Min+len(reply)), reply)
	if err != nil || send == nil {
		return
	}
	k := &keys{send: send.Cipher(), recv: recv.Cipher(), born: time.Now().UnixNano(), from: from}
	peerMac := newMacKey(pub)
	out = peerMac.seal(out)

	s.mu.Lock()
	if s.closing() {
		s.mu.Unlock()
		return
	}
	ss := s.byKey[pub]
	if ss != nil && (ss.dev != dev || !tunnel.SameNetwork(ss.Params(), p)) {
		// The device's address or MTU changed (or the key now belongs to
		// another device): the running session is registered under the
		// old ones, so it ends and a new one starts. The client ends its
		// own side when it sees the new parameters in message 2.
		old := ss
		ss = nil
		s.mu.Unlock()
		old.Close()
		s.mu.Lock()
		if s.closing() {
			s.mu.Unlock()
			return
		}
		if cur := s.byKey[pub]; cur != nil && cur != old {
			ss = cur
		}
	}
	if ss != nil && ss.sid != sid {
		// Another handshake of this device made the session after this
		// one read it, so message 2 names a numbering the session does
		// not have. The client tries again within a second.
		s.mu.Unlock()
		return
	}
	fresh := ss == nil
	if fresh {
		// Message 2 named sid and rev: a session that replaces revOf
		// carries on its updates' numbering, so the client still takes
		// the next one.
		ss = &serverSession{srv: s, key: pub, dev: dev, mtu: p.MTU, sid: sid,
			in: make(chan *[]byte, queueLen), done: make(chan struct{}),
			noticed: make(chan struct{})}
		// Its own updates are numbered above any revOf sent, also
		// after message 2's rev was read.
		next := rev
		if revOf != nil {
			next = max(next, revOf.rev.Load())
		}
		ss.rev.Store(next)
		ss.acked.Store(rev)
		ss.params.Store(p)
		if s.cfg.Passthrough {
			ss.cls = passthru.New()
		}
		ss.lastRecv.Store(time.Now().UnixNano())
		s.byKey[pub] = ss
		s.sessions.Store(nil)
		s.moveTo(ss, from)
		ss.setLocal(dst)
		ss.sock.Store(sock)
		ss.hsAt.Store(monoNow())
	}
	// A running session keeps its address until the client uses the new
	// keys: message 2 goes straight back to where message 1 came from,
	// and a client that moved is found by its next packet (see roam). A
	// late message 1 from a try the client gave up on (possibly from an
	// address it has left) so moves nothing.
	// The client says again after this handshake whether it understands
	// passthrough packets: that is kept with the new keys (keys.peerRx),
	// so it starts over only once the client takes them. A message 1
	// from a try the client already gave up on (it finished with an
	// earlier one) changes nothing the client relies on. That it takes
	// updates is kept: the session lives on only for the same key, device
	// and network, and forgetting it until the client's notice arrives
	// would cut the session if the server's settings changed in that round
	// trip (see Update). Message 2 carries the current parameters, so an
	// update still waiting for its answer is done once the client takes
	// these keys (see accepted), not before.
	if !fresh && ss == revOf {
		k.rev = rev
		// The session's parameters become the ones message 2 carries,
		// unless an update stored newer ones after they were read.
		ss.upMu.Lock()
		if ss.rev.Load() == rev {
			ss.params.Store(p)
		}
		ss.upMu.Unlock()
	}
	// The IP packet in message 1, unless it is old enough to be a replay
	// from before a restart. Each try of message 1 carries the same
	// packet, so one equal to the last passed on is a retry's copy.
	var early []byte
	if e := payload[msg1Header:]; len(e) > 0 {
		age := time.Since(time.Unix(0, int64(ts)))
		if l := ipLen(e); l > 0 && age < s.fresh && age > -s.fresh {
			early = e[:l]
		}
	}
	if early != nil {
		// Tries of one dial are retryAfter apart by the client's clock
		// (their timestamps), allowing one lost try in between; a later
		// dial may well send the same packet again (an app's
		// retransmission) and that one is passed on.
		retry := bytes.Equal(early, ss.lastEarly) && ts-ss.lastEarlyTS < uint64(3*retryAfter)
		ss.lastEarlyTS = ts
		if retry {
			early = nil
		} else {
			ss.lastEarly = append(ss.lastEarly[:0], early...)
		}
	}
	// The new keys are used for sending only once the client shows it
	// has them, so a lost message 2 does not cut the tunnel. The keys of
	// the try before stay too: a client takes the answer to either of its
	// last two tries (see clientSession.handshake), so when the round trip
	// is longer than its retry it may finish with the older answer.
	// Both are replaced in one step, so a packet promoting the older
	// keys at the same moment (on another socket's goroutine) cannot
	// wipe out these, nor be undone by them. Handshakes run under s.mu
	// and promote only clears pend, so this loops at most twice.
	for {
		p := ss.pend.Load()
		var prev *keys
		if p != nil {
			prev = p.next
		}
		if ss.pend.CompareAndSwap(p, &pendingKeys{next: k, alt: prev}) {
			break
		}
	}
	s.mu.Unlock()

	if fresh {
		ss.write([][]byte{out})
	} else {
		sock.write([][]byte{out}, from, dst)
	}
	if early != nil {
		ss.deliver(early)
	}
	if fresh {
		s.ep.Logger().Info(cmp.Or(s.cfg.Transport, "mamba")+" session", "device", dev.Name, "from", from.String())
		go func() {
			err := s.ep.Run(dev, ss)
			ss.Close()
			s.ep.Logger().Info(cmp.Or(s.cfg.Transport, "mamba")+" session ended", "device", dev.Name, "err", err)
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

// roamSessions returns byKey's values, listing them again only if byKey
// changed since the last list: so ending many sessions at once (reap)
// costs one list, not one per session.
func (s *Server) roamSessions() []*serverSession {
	if p := s.sessions.Load(); p != nil {
		return *p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.sessions.Load(); p != nil {
		return *p
	}
	all := make([]*serverSession, 0, len(s.byKey))
	for _, ss := range s.byKey {
		all = append(all, ss)
	}
	s.sessions.Store(&all)
	return all
}

// moveTo registers ss at the client address from, in place of its old
// one. Two clients cannot send from one address at once, so a session
// that was there has a client that left it (a NAT gave its port to
// another device, say): it sends nothing until its client turns up
// again (see serverSession.lost), rather than send that client's traffic
// to whoever has the address now. It reports whether ss itself was lost.
// Call with mu held.
func (s *Server) moveTo(ss *serverSession, from netip.AddrPort) (wasLost bool) {
	if s.byAddr[ss.addr()] == ss {
		delete(s.byAddr, ss.addr())
	}
	if prev := s.byAddr[from]; prev != nil && prev != ss {
		prev.lost.Store(true)
	}
	ss.setAddr(from)
	wasLost = ss.lost.Swap(false)
	s.byAddr[from] = ss
	return wasLost
}

func (s *Server) remove(ss *serverSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byKey[ss.key] == ss {
		delete(s.byKey, ss.key)
		s.sessions.Store(nil)
	}
	if s.byAddr[ss.addr()] == ss {
		delete(s.byAddr, ss.addr())
	}
}

// msg2Params is the payload of message 2: the session parameters, the
// session's updates (MambaSession, random) and the newest update the
// parameters carry. Clients from before these fields ignore them.
type msg2Params struct {
	tunnel.Params
	MambaSession string  `json:",omitempty"`
	MambaRev     *uint64 `json:",omitempty"`
}

// legacyMsg2 makes servers send message 2 as builds from before
// MambaSession and MambaRev did (for tests).
var legacyMsg2 atomic.Bool

// newSID returns a random name for a session's updates.
func newSID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// pendingKeys are the keys of a handshake the client has not confirmed
// yet: next from its latest try, alt from the try before.
type pendingKeys struct{ next, alt *keys }

type serverSession struct {
	srv    *Server
	key    Key
	dev    auth.Device
	params tunnel.Live
	mtu    int // params.MTU, which never changes within a session

	// Updates (see Update): rev numbers them, acked is the newest the
	// client confirmed, peerUpdates says the client takes them (it never
	// goes back to false), noticed is closed when it turns true, and
	// hsAt is when the session started or last took new keys (monoNow).
	sid         string // names this numbering of updates in message 2
	rev, acked  atomic.Uint64
	upMu        sync.Mutex // orders params with rev (Update, handshake)
	peerUpdates atomic.Bool
	noticed     chan struct{}
	noticeOnce  sync.Once
	hsAt        atomic.Int64
	noBye       atomic.Bool // the client said goodbye: none needed back

	to        atomic.Pointer[netip.AddrPort]
	lost      atomic.Bool           // another session has the address now (see Server.moveTo)
	src       atomic.Pointer[local] // address the client sends to
	sock      atomic.Pointer[udpSock]
	pend      atomic.Pointer[pendingKeys] // nil once the client confirmed
	promoteMu sync.Mutex                  // see promote
	cur, old  atomic.Pointer[keys]
	sent      atomic.Uint64
	lastSend  atomic.Int64
	lastRecv  atomic.Int64
	cls       *passthru.Classifier // nil unless passthrough is on

	// The IP packet last passed on from a message 1, and the timestamp
	// of the last message 1 that carried it; guarded by srv.mu.
	lastEarly   []byte
	lastEarlyTS uint64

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

// setLocal notes the local address the client's packets arrive at; replies
// go out from it.
func (ss *serverSession) setLocal(l local) {
	if !l.ok() {
		return
	}
	if p := ss.src.Load(); p != nil && *p == l {
		return
	}
	ss.src.Store(&l)
}

// write sends datagrams to the client from the address it sends to. If
// that address is gone from this machine, the kernel chooses again.
func (ss *serverSession) write(pkts [][]byte) error {
	if ss.lost.Load() {
		// Another client has the address now (see Server.moveTo):
		// these are lost, as on any path while a client moves.
		return nil
	}
	sock := ss.sock.Load()
	p := ss.src.Load()
	var src local
	if p != nil {
		src = *p
	}
	err := sock.write(pkts, ss.addr(), src)
	if err != nil && src.ok() && sourceRefused(err) {
		ss.src.CompareAndSwap(p, nil)
		err = sock.write(pkts, ss.addr(), local{})
	}
	return err
}

// receive decrypts a data packet if it belongs to this session. It runs
// on the read goroutine of the socket pkt came in on. skip, if not nil,
// are keys the caller already failed to open pkt with: opening it again
// would fail too (the caller's window check happened before this one, and
// a window only moves forward). A packet that opens but that another
// goroutine kept first is a duplicate: receive drops it and reports
// false, so roam does not move the session for it.
func (ss *serverSession) receive(pkt []byte, skip *keys) bool {
	var next, alt *keys
	if p := ss.pend.Load(); p != nil {
		next, alt = p.next, p.alt
	}
	for _, k := range [...]*keys{next, alt, ss.cur.Load(), ss.old.Load()} {
		if k != nil && k != skip && ss.receiveWith(k, pkt) {
			return true
		}
	}
	return false
}

// receiveWith is receive with one of the session's key sets.
func (ss *serverSession) receiveWith(k *keys, pkt []byte) bool {
	bp := bufs.Get().(*[]byte)
	pt, n, ok := k.open((*bp)[:0], pkt)
	if !ok {
		bufs.Put(bp)
		return false
	}
	if !k.keep(n) {
		// Opened, but another socket's goroutine took it first: a
		// duplicate, which must not move the session (roam).
		bufs.Put(bp)
		return false
	}
	ss.accepted(k, time.Now().UnixNano())
	if ipLen(pt) > 0 {
		if queue(ss.in, bp, pt) {
			ss.srv.dropped.Add(1)
		}
	} else {
		bye := ss.control(k, pt)
		bufs.Put(bp)
		if bye {
			ss.Close()
			return true
		}
	}
	ss.keepalive()
	return true
}

// accepted notes a packet that decrypted under k: the session is alive,
// and if k are keys of the latest handshake (either of its last two
// tries) the client has them, so the server switches to them too. The
// other try's keys are dropped: the client never uses them.
func (ss *serverSession) accepted(k *keys, now int64) {
	// k != cur: a packet under the keys in use confirms nothing (see
	// promote), and must not take the lock.
	if p := ss.pend.Load(); p != nil && (k == p.next || k == p.alt) && k != ss.cur.Load() {
		ss.promote(p, k)
	}
	ss.lastRecv.Store(now)
}

// promote makes k the keys to send with and clears p. cur is stored
// before pend is cleared, and senders read pend before cur (see
// sendKeys): a sender that finds pend cleared then finds cur. In any
// other order one in between could find neither and drop a new
// session's packet. The lock lets only one packet promote (packets read
// by several sockets' goroutines can race here); it is taken once per
// handshake, not per packet.
func (ss *serverSession) promote(p *pendingKeys, k *keys) {
	ss.promoteMu.Lock()
	defer ss.promoteMu.Unlock()
	if ss.pend.Load() != p {
		// Another packet promoted, or a new handshake replaced p.
		return
	}
	if ss.cur.Load() == k {
		// k is current already: a handshake replaced the pend that
		// promoted it before that pend could be cleared, and k came
		// along as the new pend's alt. A packet under the keys in use
		// confirms nothing; the new pend stays for the client's answer.
		return
	}
	ss.old.Store(ss.cur.Load())
	ss.cur.Store(k)
	// The client has the parameters message 2 carried, and its notices
	// for this handshake come next (see awaitingNotice).
	ss.ack(k.rev)
	ss.hsAt.Store(monoNow())
	// Fails only if a handshake replaced p since the check above (it
	// runs under s.mu, not this lock). k stays current, which is right
	// (the client showed it has k), and the new pend stays as it is.
	ss.pend.CompareAndSwap(p, nil)
}

// keepalive answers a client's packet with an empty one if the server has
// sent nothing for AnswerWithin, so the client knows the session is alive
// (see UnansweredAfter).
func (ss *serverSession) keepalive() {
	if time.Since(time.Unix(0, ss.lastSend.Load())) >= AnswerWithin {
		ss.send(nil)
	}
}

func (ss *serverSession) deliver(p []byte) {
	bp := bufs.Get().(*[]byte)
	*bp = append((*bp)[:0], p...)
	select {
	case ss.in <- bp:
	default:
		bufs.Put(bp)
		ss.srv.dropped.Add(1)
	}
}

func (ss *serverSession) send(pt []byte) error {
	k, alt := ss.sendKeys()
	if k == nil {
		return nil
	}
	pol := ss.srv.ep.Shape
	split := 0
	if len(pt) > 0 {
		if seq := ss.sent.Add(1) - 1; pol.Active(seq) {
			pt = append(slices.Clip(pt), make([]byte, pol.PadLen(len(pt), ss.mtu))...)
		} else if ss.cls != nil && k.peerRx.Load() {
			split = ss.cls.Split(pt)
		}
	}
	bp := bufs.Get().(*[]byte)
	*bp = k.sealSplit((*bp)[:0], atomic.AddUint64(&k.sendCtr, 1)-1, pt, split)
	var err error
	if alt == nil {
		err = ss.write([][]byte{*bp})
	} else {
		ap := bufs.Get().(*[]byte)
		*ap = alt.sealSplit((*ap)[:0], atomic.AddUint64(&alt.sendCtr, 1)-1, pt, split)
		err = ss.write([][]byte{*ap, *bp})
		bufs.Put(ap)
	}
	bufs.Put(bp)
	ss.lastSend.Store(time.Now().UnixNano())
	return err
}

// sendControl sends a control message as it is: no padding, never
// passthrough.
func (ss *serverSession) sendControl(msg []byte) {
	k, alt := ss.sendKeys()
	if k == nil {
		return
	}
	bp := bufs.Get().(*[]byte)
	*bp = k.seal((*bp)[:0], atomic.AddUint64(&k.sendCtr, 1)-1, msg)
	if alt == nil {
		ss.write([][]byte{*bp})
	} else {
		ap := bufs.Get().(*[]byte)
		*ap = alt.seal((*ap)[:0], atomic.AddUint64(&alt.sendCtr, 1)-1, msg)
		ss.write([][]byte{*ap, *bp})
		bufs.Put(ap)
	}
	bufs.Put(bp)
	ss.lastSend.Store(time.Now().UnixNano())
}

// sendKeys returns the keys to send with: the confirmed ones, or for a
// new session the ones message 2 just gave the client (the answer to the
// packet that came in message 1 must not wait for its confirmation).
// alt is set only while a new session holds the answers to two tries and
// the client has not yet shown which one it took (when the round trip is
// longer than its retry it usually takes the older one): each packet then
// goes out under both (alt's copy first), and the client opens the copy
// under its keys and drops the other. It stops at the client's first
// packet.
//
// pend is read before cur, and promote stores cur before it clears pend,
// so a sender racing a promotion finds at least one of them.
func (ss *serverSession) sendKeys() (k, alt *keys) {
	p := ss.pend.Load()
	if k := ss.cur.Load(); k != nil {
		return k, nil
	}
	if p != nil {
		return p.next, p.alt
	}
	return nil, nil
}

// recvKeys returns the keys a packet from the client most likely uses:
// the confirmed ones, or the newest unconfirmed ones. Others are tried on
// the slow path (see receive).
func (ss *serverSession) recvKeys() *keys {
	k, _ := ss.sendKeys()
	return k
}

// WritePackets sends a batch: encrypted on several cores, sent with as
// few system calls as the kernel allows.
func (ss *serverSession) WritePackets(pkts [][]byte) error {
	select {
	case <-ss.done:
		return tunnel.ErrClosed
	default:
	}
	k, alt := ss.sendKeys()
	if k == nil {
		return nil
	}
	pol := ss.srv.ep.Shape
	var splits []int
	if ss.cls != nil && k.peerRx.Load() {
		splits = make([]int, len(pkts))
	}
	for i, pt := range pkts {
		if seq := ss.sent.Add(1) - 1; pol.Active(seq) {
			pkts[i] = append(slices.Clip(pt), make([]byte, pol.PadLen(len(pt), ss.mtu))...)
		} else if splits != nil {
			splits[i] = ss.cls.Split(pt)
		}
	}
	n := len(pkts)
	if alt != nil {
		n *= 2
	}
	outs := make([]*[]byte, n)
	sealBatch(k, pkts, outs[:len(pkts)], splits)
	if alt != nil {
		sealBatch(alt, pkts, outs[len(pkts):], splits)
	}
	wire := make([][]byte, len(outs))
	if alt == nil {
		for i, bp := range outs {
			wire[i] = *bp
		}
	} else {
		// Pairs, the older try's copy first: the client usually took
		// that one, and a failed write drops the rest of the batch.
		m := len(pkts)
		for i := 0; i < m; i++ {
			wire[2*i] = *outs[m+i]
			wire[2*i+1] = *outs[i]
		}
	}
	// A failed UDP send is lost packets, not the end of the session.
	ss.write(wire)
	for _, bp := range outs {
		bufs.Put(bp)
	}
	ss.lastSend.Store(time.Now().UnixNano())
	return nil
}

// ReadPackets reads at least one packet and whatever else is waiting.
func (ss *serverSession) ReadPackets(b [][]byte, sizes []int) (int, error) {
	n, ok := readQueued(ss.in, ss.done, b, sizes)
	if !ok {
		return 0, tunnel.ErrClosed
	}
	return n, nil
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

func (ss *serverSession) Params() tunnel.Params { return ss.params.Load() }
func (ss *serverSession) Transport() string     { return cmp.Or(ss.srv.cfg.Transport, "mamba") }
func (ss *serverSession) Peer() string          { return ss.dev.Name }
func (ss *serverSession) Underlay() netip.Addr  { return ss.addr().Addr() }
func (ss *serverSession) Close() error {
	ss.closeOnce.Do(func() {
		if !ss.noBye.Load() {
			// A client that takes updates connects again at once
			// instead of after its next unanswered packets. It is sent
			// even if the client has not said so yet (its notice may
			// be lost or still on its way): clients that do not know
			// it drop it, as it is not an IP packet.
			ss.sendControl(serverBye)
			ss.sendControl(serverBye)
		}
		close(ss.done)
		// No update gets a number once the session is off the list: a
		// handshake that replaces it numbers its updates above its last
		// one (Update checks done under upMu).
		ss.upMu.Lock()
		ss.upMu.Unlock() //nolint:staticcheck // a barrier, nothing to guard
		ss.srv.remove(ss)
		ss.drain()
	})
	return nil
}

// drain empties the queue of a session that ended: its packets were
// received but will never be delivered, so they count as dropped. It
// runs after the session is off the server's lists. A packet can still
// be queued after it (the rest of a batch that held the session, or a
// handshake's early packet): such packets are not counted and their
// buffers go to the garbage collector, not the pool.
func (ss *serverSession) drain() {
	var n uint64
	for {
		select {
		case bp := <-ss.in:
			bufs.Put(bp)
			n++
		default:
			if n > 0 {
				ss.srv.dropped.Add(n)
			}
			return
		}
	}
}

// ack notes that the client has the parameters of update rev.
func (ss *serverSession) ack(rev uint64) {
	for {
		cur := ss.acked.Load()
		if rev <= cur || ss.acked.CompareAndSwap(cur, rev) {
			return
		}
	}
}

// control handles a control message from the client, which came under
// keys k, and reports whether it was a goodbye.
func (ss *serverSession) control(k *keys, pt []byte) bool {
	switch {
	case isRxNotice(pt):
		// peerRx sits with what the hot path only reads: write it once,
		// so a client repeating the notice cannot keep taking that line.
		if !k.peerRx.Load() {
			k.peerRx.Store(true)
		}
	case isUpdatesNotice(pt):
		ss.peerUpdates.Store(true)
		ss.noticeOnce.Do(func() { close(ss.noticed) })
	case isBye(pt):
		ss.noBye.Store(true)
		return true
	default:
		if rev, ok := parseUpdateAck(pt); ok {
			ss.ack(rev)
		}
	}
	return false
}

// Update sends the client new parameters in an update message, sent
// again every second until the client confirms it. A client that does not
// confirm within UpdateTries seconds is cut off (it then runs a new
// handshake, whose message 2 carries the new parameters).
//
// Within noticeWait of the session starting or taking new keys (see
// promote), a client that has not yet said it takes updates may still be
// about to: its notice comes with its first packets under those keys. The
// update then waits for the notice, and the session is cut only if none
// comes within noticeWait.
func (ss *serverSession) Update(p tunnel.Params) bool {
	if !tunnel.SameNetwork(ss.params.Load(), p) {
		return false
	}
	if !ss.peerUpdates.Load() && !ss.awaitingNotice() {
		return false
	}
	select {
	case <-ss.done:
		return false
	default:
	}
	p.Passthrough = true
	p.Updates = true
	body, err := json.Marshal(p)
	if err != nil {
		return false
	}
	ss.upMu.Lock()
	select {
	case <-ss.done:
		// Closed meanwhile: a handshake replacing this session may
		// already have read its last rev (see Close).
		ss.upMu.Unlock()
		return false
	default:
	}
	ss.params.Store(p)
	rev := ss.rev.Add(1)
	ss.upMu.Unlock()
	msg := updateMessage(rev, body)
	go ss.sendUpdate(rev, msg)
	return true
}

// awaitingNotice reports whether the session started or took new keys
// recently enough that the client's notice that it takes updates may
// still come.
func (ss *serverSession) awaitingNotice() bool {
	return sinceMono(ss.hsAt.Load()) < noticeWait
}

// sendUpdate sends update rev until the client confirms it, a newer
// update or a handshake takes over, or the client is cut off.
func (ss *serverSession) sendUpdate(rev uint64, msg []byte) {
	done := func() bool { return ss.acked.Load() >= rev || ss.rev.Load() != rev }
	for !ss.peerUpdates.Load() {
		wait := time.NewTimer(noticeWait - sinceMono(ss.hsAt.Load()))
		select {
		case <-ss.noticed:
			wait.Stop()
			continue
		case <-ss.done:
			wait.Stop()
			return
		case <-wait.C:
		}
		// A handshake in the meantime may have carried the new
		// parameters (done once the client took its keys), and the
		// client taking new keys opens a new wait for the notice, so
		// the wait starts over from that.
		if done() {
			return
		}
		if !ss.peerUpdates.Load() && !ss.awaitingNotice() {
			ss.srv.ep.Logger().Info("mamba: client did not say it takes updates, cutting it off", "device", ss.dev.Name)
			ss.Close()
			return
		}
	}
	t := time.NewTicker(updateRetry)
	defer t.Stop()
	for try := 0; try < UpdateTries; try++ {
		if done() {
			return // confirmed, or a newer update took over
		}
		ss.sendControl(msg)
		select {
		case <-ss.done:
			return
		case <-t.C:
		}
	}
	if !done() {
		ss.srv.ep.Logger().Info("mamba: client did not confirm an update, cutting it off", "device", ss.dev.Name)
		ss.Close()
	}
}
