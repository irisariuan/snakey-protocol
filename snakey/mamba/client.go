package mamba

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/passthru"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Timers. They follow WireGuard's where WireGuard has one
// (wireguard.com/papers/wireguard.pdf §6.1: Rekey-After-Time 120 s,
// Rekey-Timeout 5 s; wg(8): a client behind a NAT "might benefit from
// having a persistent keepalive interval of 25 seconds").
const (
	// RekeyAfter is how old a session's keys get before the client runs
	// a new handshake.
	RekeyAfter = 120 * time.Second
	// KeepaliveAfter is how long a client stays silent before it sends an
	// empty packet, so NAT mappings stay open and the server can tell the
	// client is there. The server answers it. Each one wakes a phone's
	// radio, so they are as rare as DeadAfter and the server's IdleAfter
	// allow: one that is lost must still be noticed in time.
	KeepaliveAfter = 25 * time.Second
	// holeKeepaliveAfter is the same on a path a new handshake cannot
	// bring back (Path.GiveUp): a hole in a NAT that must not close.
	holeKeepaliveAfter = 10 * time.Second
	// DeadAfter is how long a client waits without hearing from the
	// server before it gives the session up.
	DeadAfter = 35 * time.Second
	// UnansweredAfter is how long a client keeps sending without hearing
	// anything back before it runs a new handshake on the same socket.
	// A server answers any packet within AnswerWithin, so a longer
	// silence means the server lost the session (it restarted, or a NAT
	// mapping changed); the new handshake recovers in one round trip
	// instead of waiting for DeadAfter.
	UnansweredAfter = 3 * time.Second
	// AnswerWithin is how soon a server answers a client's packet with an
	// empty one when it has sent nothing else meanwhile, so a client
	// that only sends (an upload) still hears from the server.
	AnswerWithin = time.Second
	// IdleAfter is how long a server keeps a session nobody speaks on.
	IdleAfter = 60 * time.Second
	// retryAfter is how long a client waits for message 2 before it
	// sends a new message 1.
	retryAfter = time.Second
	// FreshFor bounds how far a message 1's timestamp may be from the
	// server's clock for its IP packet to be passed on.
	FreshFor = time.Minute
)

// Tests shorten these. Each session and server copies them when it
// starts, so a change never races with one that is running.
var (
	rekeyAfter      = RekeyAfter
	unansweredAfter = UnansweredAfter
	keepaliveAfter  = KeepaliveAfter
	freshFor        = FreshFor
)

// Target says how to reach a Mamba server.
type Target struct {
	// Addr is the server's UDP address, host:port.
	Addr string
	// ServerKey is the server's Mamba public key.
	ServerKey Key
	// Key is this device's Mamba private key.
	Key Key
	// NoOffload keeps the kernel from joining datagrams (UDP GSO and
	// GRO on Linux). Batched sends and receives stay on. Offload is used
	// only where the kernel supports it.
	NoOffload bool
	// Passthrough encrypts only the headers of packets whose payload is
	// already encrypted (TLS after its handshake, QUIC short headers;
	// package passthru), where the server understands it. Off by
	// default: those payload bytes then cross as they are.
	Passthrough bool
}

// Path is a way to a server that is already open: a UDP socket and the
// address on it that the server answers at. A protocol that finds the way
// to the server by itself (Krait) hands it to DialPath.
type Path struct {
	// Conn is an unconnected socket. The session owns it from the call
	// to DialPath on, also when that fails.
	Conn *net.UDPConn
	// To is the server's address as seen from Conn.
	To netip.AddrPort
	// Transport is the session's Transport name.
	Transport string
	// Peer is the session's Peer name.
	Peer string
	// GiveUp, if not 0, ends the session once packets went unanswered
	// for this long, instead of after DeadAfter. It is for a path that a
	// new handshake cannot bring back once it is gone (a hole in a NAT),
	// so the caller finds a new one sooner.
	GiveUp time.Duration
}

// DialPath is Dial over a path that is already open. t.Addr is not used.
func DialPath(ctx context.Context, p Path, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	me, err := dhKey(t.Key)
	if err != nil {
		p.Conn.Close()
		return nil, err
	}
	s := newClientSession(p.Conn, p.To, t, me, d)
	s.transport, s.peer, s.giveUp = p.Transport, p.Peer, p.GiveUp
	if p.GiveUp > 0 {
		s.quiet = min(s.quiet, holeKeepaliveAfter)
	}
	if err := s.connect(ctx, d); err != nil {
		return nil, fmt.Errorf("%s: %w", p.Transport, err)
	}
	return s, nil
}

// newClientSession makes a session on conn, which is connected to the
// server unless to is set. It has not spoken to the server yet.
func newClientSession(conn *net.UDPConn, to netip.AddrPort, t Target, me noise.DHKey, d *tunnel.Dialer) *clientSession {
	s := &clientSession{
		conn:       conn,
		sock:       newSock(conn, !to.IsValid(), !t.NoOffload),
		to:         to,
		server:     t.ServerKey,
		me:         me,
		myMac:      newMacKey(Key(me.Public)),
		srvMac:     newMacKey(t.ServerKey),
		shape:      d.Shape,
		transport:  "mamba",
		peer:       t.Addr,
		rekey:      rekeyAfter,
		unanswered: unansweredAfter,
		quiet:      keepaliveAfter,
		under:      to.Addr(),
		in:         make(chan *[]byte, queueLen),
		done:       make(chan struct{}),
	}
	if t.Passthrough {
		s.cls = passthru.New()
	}
	return s
}

// connect runs the handshake and starts the session. If it fails, the
// socket is closed.
func (s *clientSession) connect(ctx context.Context, d *tunnel.Dialer) error {
	var early []byte
	if d.Early != nil {
		early = d.Early()
	}
	if err := s.handshake(ctx, early); err != nil {
		s.conn.Close()
		return err
	}
	s.start()
	return nil
}

// Dial runs the handshake and returns the session. If d.Early is set, the
// packet it returns rides in the handshake's first message, so it reaches
// the server one round trip sooner.
func Dial(ctx context.Context, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	host, port, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return nil, fmt.Errorf("mamba: %w", err)
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("mamba: bad port %q", port)
	}
	me, err := dhKey(t.Key)
	if err != nil {
		return nil, err
	}
	addrs, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("mamba: %w", err)
	}
	var lastErr error
	for _, a := range addrs {
		if err := d.Guard(a); err != nil {
			lastErr = err
			continue
		}
		raddr := netip.AddrPortFrom(a, uint16(pn))
		conn, err := d.DialUDP(ctx, raddr)
		if err != nil {
			lastErr = err
			continue
		}
		s := newClientSession(conn, netip.AddrPort{}, t, me, d)
		s.under = a
		if err := s.connect(ctx, d); err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		return s, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no address")
	}
	return nil, fmt.Errorf("mamba: %w", lastErr)
}

type clientSession struct {
	conn          *net.UDPConn
	sock          *udpSock
	to            netip.AddrPort // the server's address; zero: conn is connected to it
	slots         []rxSlot       // owned by readLoop
	server        Key
	me            noise.DHKey
	myMac, srvMac macKey
	shape         shape.Policy
	cls           *passthru.Classifier // nil unless passthrough is on
	transport     string               // Transport()
	peer          string
	under         netip.Addr
	params        tunnel.Live
	mtu           int         // params.MTU, the same for the whole session
	ptServer      atomic.Bool // the server understands passthrough
	lastRev       atomic.Uint64
	srvSID        string // the server's MambaSession; readLoop only after start
	rekey         time.Duration

	cur, prev atomic.Pointer[keys]
	sent      atomic.Uint64 // data packets sent, for shaping
	dropped   atomic.Uint64 // see Dropped
	lastSend  atomic.Int64
	lastRecv  atomic.Int64
	// waitSince is when the client first sent after it last heard from
	// the server, 0 while nothing is unanswered.
	waitSince  atomic.Int64
	unanswered time.Duration
	giveUp     time.Duration // see Path.GiveUp; 0 for none
	quiet      time.Duration // see KeepaliveAfter

	mu       sync.Mutex
	pending  *noise.HandshakeState
	pendAt   time.Time
	pendHold []byte // early packet that did not fit into message 1

	in        chan *[]byte
	done      chan struct{}
	closeOnce sync.Once
	err       atomic.Value // error
}

// newInit builds a message 1. early, if it fits, goes inside.
func (s *clientSession) newInit(early []byte) (*noise.HandshakeState, []byte, bool, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		Prologue:      prologue,
		StaticKeypair: s.me,
		PeerStatic:    s.server[:],
	})
	if err != nil {
		return nil, nil, false, err
	}
	payload := make([]byte, msg1Header, msg1Header+len(early)+shape.Default.MaxPad)
	payload[0] = version
	binary.BigEndian.PutUint64(payload[1:], uint64(time.Now().UnixNano()))
	// Keep message 1 inside a 1500-byte path with IPv6 underneath.
	fits := len(early) > 0 && msg1Min+len(early)+48 <= 1500
	if fits {
		payload = append(payload, early...)
	}
	if s.shape.Active(0) {
		payload = append(payload, make([]byte, s.shape.PadLen(len(payload), 1500-48-msg1Min+msg1Header))...)
	}
	msg, _, _, err := hs.WriteMessage(make([]byte, 0, msg1Min+len(payload)), payload)
	if err != nil {
		return nil, nil, false, err
	}
	return hs, s.srvMac.seal(msg), fits, nil
}

// finish completes a handshake from a message 2 and returns the new keys
// and the payload.
func (s *clientSession) finish(hs *noise.HandshakeState, pkt []byte) (*keys, []byte, bool) {
	body, ok := s.myMac.open(pkt)
	if !ok || len(pkt) < msg2Min {
		return nil, nil, false
	}
	payload, send, recv, err := hs.ReadMessage(nil, body)
	if err != nil || send == nil {
		return nil, nil, false
	}
	return &keys{send: send.Cipher(), recv: recv.Cipher(), born: time.Now().UnixNano()}, payload, true
}

// raw sends one datagram that is not data (a message 1).
func (s *clientSession) raw(msg []byte) error {
	var err error
	if s.to.IsValid() {
		_, err = s.conn.WriteToUDPAddrPort(msg, s.to)
	} else {
		_, err = s.conn.Write(msg)
	}
	if err != nil && queueFull(err) {
		return nil // as if it was lost on the way: the next try is soon
	}
	return err
}

// handshake brings the session up: message 1, retried with a fresh one
// each second, until a message 2 answers it.
func (s *clientSession) handshake(ctx context.Context, early []byte) error {
	var sent []*noise.HandshakeState
	buf := make([]byte, maxPacket)
	stop := context.AfterFunc(ctx, func() { s.conn.SetReadDeadline(time.Now()) })
	defer stop()
	for {
		hs, msg, fits, err := s.newInit(early)
		if err != nil {
			return err
		}
		if !fits && len(early) > 0 {
			s.pendHold = early
		}
		// Answers to the last two attempts count, in case the
		// round trip is longer than the retry.
		sent = append(sent, hs)
		if len(sent) > 2 {
			sent = sent[1:]
		}
		if err := s.raw(msg); err != nil {
			return err
		}
		deadline := time.Now().Add(retryAfter)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		s.conn.SetReadDeadline(deadline)
		if ctx.Err() != nil { // the deadline of stop may have come first
			return ctx.Err()
		}
		for {
			n, err := s.conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return err
			}
			for _, h := range sent {
				k, payload, ok := s.finish(h, buf[:n])
				if !ok {
					continue
				}
				var m msg2Params
				if err := json.Unmarshal(payload, &m); err != nil || len(m.Addresses) == 0 {
					return errors.New("server sent bad session parameters")
				}
				p := m.Params
				if p.MTU <= 0 {
					p.MTU = tunnel.DefaultMTU
				}
				if m.MambaSession != "" && m.MambaRev != nil {
					s.srvSID = m.MambaSession
					s.lastRev.Store(*m.MambaRev)
				}
				s.params.Store(p)
				s.mtu = p.MTU
				s.ptServer.Store(p.Passthrough)
				if !stop() { // or its deadline could come after this one
					return ctx.Err()
				}
				s.conn.SetReadDeadline(time.Time{})
				s.cur.Store(k)
				now := time.Now().UnixNano()
				s.heard(now)
				return nil
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (s *clientSession) start() {
	// The first data packet tells the server the client has the new
	// keys; until then the server answers with the old ones.
	s.noticeRx()
	if s.pendHold != nil {
		s.WritePacket(s.pendHold)
		s.pendHold = nil
	} else {
		s.send(nil)
	}
	go s.readLoop()
	go s.timers()
}

func (s *clientSession) fail(err error) {
	s.closeOnce.Do(func() {
		s.err.Store(err)
		close(s.done)
		s.conn.Close()
	})
}

func (s *clientSession) readLoop() {
	s.slots = make([]rxSlot, cap(s.sock.pkts))
	for {
		pkts, _, _, err := s.sock.read()
		if err != nil {
			s.fail(err)
			return
		}
		s.receiveBatch(pkts)
	}
}

// receiveBatch handles one read's datagrams: data under the current keys
// is decrypted on several cores; anything else takes the slow path.
func (s *clientSession) receiveBatch(pkts [][]byte) {
	k := s.cur.Load()
	slots := s.slots[:len(pkts)]
	for i := range slots {
		slots[i].k = k
	}
	openBatch(pkts, slots)
	got := false
	for i, p := range pkts {
		sl := &slots[i]
		if sl.ok {
			got = true
			if len(sl.pt) > 0 && sl.pt[0] == 0 {
				s.fromServer(sl.pt)
				bufs.Put(sl.bp)
				continue
			}
			queueWait(s.in, s.done, sl.bp, sl.pt)
			continue
		}
		if sl.dup {
			s.dropped.Add(1)
			continue
		}
		s.slow(p, k)
	}
	if got {
		s.heard(time.Now().UnixNano())
	}
}

// slow handles a datagram that is not data under the current keys: data
// under the previous keys, or the answer to a rekey. tried are the keys
// the batch already failed to open it with. They are not always s.cur:
// a rekey that finished earlier in the same batch changed s.cur.
func (s *clientSession) slow(pkt []byte, tried *keys) {
	if s.receive(pkt, tried) {
		return
	}
	s.mu.Lock()
	hs := s.pending
	s.mu.Unlock()
	if hs == nil {
		s.dropped.Add(1)
		return
	}
	if k, payload, ok := s.finish(hs, pkt); !ok {
		s.dropped.Add(1)
	} else {
		s.mu.Lock()
		s.pending = nil
		s.mu.Unlock()
		// Message 2 carries the server's parameters as they are now: it
		// may have restarted with other settings, or changed them while
		// it could not reach this client.
		var m msg2Params
		if err := json.Unmarshal(payload, &m); err != nil || len(m.Addresses) == 0 {
			s.fail(errors.New("mamba: server sent bad session parameters"))
			return
		}
		p := m.Params
		if p.MTU <= 0 {
			p.MTU = tunnel.DefaultMTU
		}
		if !tunnel.SameNetwork(s.params.Load(), p) {
			s.fail(tunnel.ErrParamsChanged)
			return
		}
		// A server that names its updates says which one these
		// parameters carry. In the same numbering, an update this client
		// already took that is newer than that stays; a new numbering
		// (the server restarted or replaced the session) starts over, so
		// its updates are taken from the first.
		// Updates up to the one message 2 carries are then done: a late
		// copy of an older one must not undo these parameters. A server
		// that named its numbering before and now sends no name was
		// replaced by an older build, which numbers from 1 again.
		older, renumbered := false, false
		switch {
		case m.MambaSession != "" && m.MambaRev != nil:
			if m.MambaSession == s.srvSID && *m.MambaRev < s.lastRev.Load() {
				older = true
			} else {
				renumbered = m.MambaSession != s.srvSID
				s.srvSID = m.MambaSession
				s.lastRev.Store(*m.MambaRev)
			}
		case s.srvSID != "":
			renumbered = true
			s.srvSID = ""
			s.lastRev.Store(0)
		}
		if !older {
			s.params.Store(p)
		}
		s.ptServer.Store(p.Passthrough)
		if old := s.cur.Load(); old != nil && !renumbered {
			s.prev.Store(old)
		} else {
			// A new numbering is another server session: what still
			// comes under the old keys (a late update of the old
			// numbering) must not count in the new one.
			s.prev.Store(nil)
		}
		s.cur.Store(k)
		s.heard(time.Now().UnixNano())
		s.send(nil) // confirms the new keys to the server
		s.noticeRx()
	}
}

// noticeRx tells a server that announced passthrough that this client
// understands passthrough packets too. The server forgets it at every
// handshake, so it is sent after each one.
func (s *clientSession) noticeRx() {
	p := s.params.Load()
	if p.Passthrough {
		s.control(rxNotice)
	}
	if p.Updates && !dropUpdatesNotice.Load() {
		s.control(updatesNotice)
	}
}

// dropUpdatesNotice keeps the updates notice from being sent, so tests can
// play it lost or late.
var dropUpdatesNotice atomic.Bool

// fromServer handles a control message from the server: an update.
func (s *clientSession) fromServer(pt []byte) {
	if len(pt) == 2 && pt[1] == serverBye[1] {
		s.fail(ErrServerEnded)
		return
	}
	rev, body, ok := parseUpdate(pt)
	if !ok {
		return
	}
	// Confirm every copy (the answer may have been lost), apply each
	// update once.
	defer s.control(updateAck(rev))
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

// Dropped counts datagrams from the server that the client threw away
// unopened or as copies: datagrams the replay window refuses (copies of
// one already taken, or too old), and datagrams that are neither data
// under the session's keys nor a valid answer to a waiting rekey.
// Packets that opened but held no IP packet are not counted here. (A full
// queue drops nothing: the client waits for room.)
func (s *clientSession) Dropped() uint64 { return s.dropped.Load() }

// Changed is closed when the server sends new parameters (tunnel.Watchable).
func (s *clientSession) Changed() <-chan struct{} { return s.params.Changed() }

// split returns how many header bytes of pt to encrypt alone, or 0 to
// encrypt it whole.
func (s *clientSession) split(pt []byte) int {
	if s.cls == nil || !s.ptServer.Load() {
		return 0
	}
	return s.cls.Split(pt)
}

// receive decrypts a packet under the current or previous keys. skip, if
// not nil, are keys the caller already failed to open pkt with: opening it
// again would fail too (the caller's window check happened before this
// one, and a window only moves forward).
func (s *clientSession) receive(pkt []byte, skip *keys) bool {
	for _, k := range [...]*keys{s.cur.Load(), s.prev.Load()} {
		if k == nil || k == skip {
			continue
		}
		bp := bufs.Get().(*[]byte)
		pt, n, ok := k.open((*bp)[:0], pkt)
		if !ok {
			bufs.Put(bp)
			continue
		}
		if !k.keep(n) {
			bufs.Put(bp)
			return false
		}
		s.heard(time.Now().UnixNano())
		if len(pt) > 0 && pt[0] == 0 {
			s.fromServer(pt)
			bufs.Put(bp)
			return true
		}
		// Waits for room like the batch path: a packet under the
		// previous keys (late, just after a rekey) is not lost to a
		// full queue while one under the current keys would wait.
		queueWait(s.in, s.done, bp, pt)
		return true
	}
	return false
}

// heard notes a packet from the server.
func (s *clientSession) heard(now int64) {
	s.lastRecv.Store(now)
	if s.waitSince.Load() != 0 {
		s.waitSince.Store(0)
	}
}

// sentAt notes a packet sent to the server.
func (s *clientSession) sentAt(now int64) {
	s.lastSend.Store(now)
	if s.waitSince.Load() == 0 {
		s.waitSince.CompareAndSwap(0, now)
	}
}

func (s *clientSession) timers() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Sub(time.Unix(0, s.lastRecv.Load())) > DeadAfter {
			s.fail(errors.New("mamba: no answer from the server"))
			return
		}
		if ws := s.waitSince.Load(); s.giveUp > 0 && ws != 0 && now.Sub(time.Unix(0, ws)) >= s.giveUp {
			s.fail(errors.New(s.transport + ": the way to the server is gone"))
			return
		}
		if now.Sub(time.Unix(0, s.lastSend.Load())) >= s.quiet {
			s.send(nil)
		}
		cur := s.cur.Load()
		s.mu.Lock()
		ws := s.waitSince.Load()
		lost := ws != 0 && now.Sub(time.Unix(0, ws)) >= s.unanswered
		due := (lost || now.Sub(time.Unix(0, cur.born)) >= s.rekey) &&
			(s.pending == nil || now.Sub(s.pendAt) >= s.unanswered)
		s.mu.Unlock()
		if due {
			hs, msg, _, err := s.newInit(nil)
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.pending, s.pendAt = hs, now
			s.mu.Unlock()
			s.raw(msg)
		}
	}
}

// send seals pt (an IP packet, or nothing for a keepalive) and sends it.
func (s *clientSession) send(pt []byte) error {
	k := s.cur.Load()
	n := atomic.AddUint64(&k.sendCtr, 1) - 1
	split := 0
	if len(pt) > 0 {
		if seq := s.sent.Add(1) - 1; s.shape.Active(seq) {
			pt = append(slices.Clip(pt), make([]byte, s.shape.PadLen(len(pt), s.mtu))...)
		} else {
			split = s.split(pt)
		}
	}
	bp := bufs.Get().(*[]byte)
	*bp = k.sealSplit((*bp)[:0], n, pt, split)
	err := s.sock.write([][]byte{*bp}, s.to, local{})
	bufs.Put(bp)
	s.sentAt(time.Now().UnixNano())
	return err
}

// WritePackets sends a batch: encrypted on several cores, sent with as
// few system calls as the kernel allows.
func (s *clientSession) WritePackets(pkts [][]byte) error {
	select {
	case <-s.done:
		return s.closedErr()
	default:
	}
	var splits []int
	if s.cls != nil && s.ptServer.Load() {
		splits = make([]int, len(pkts))
	}
	for i, pt := range pkts {
		if seq := s.sent.Add(1) - 1; s.shape.Active(seq) {
			pkts[i] = append(slices.Clip(pt), make([]byte, s.shape.PadLen(len(pt), s.mtu))...)
		} else if splits != nil {
			splits[i] = s.cls.Split(pt)
		}
	}
	k := s.cur.Load()
	outs := make([]*[]byte, len(pkts))
	sealBatch(k, pkts, outs, splits)
	wire := make([][]byte, len(outs))
	for i, bp := range outs {
		wire[i] = *bp
	}
	err := s.sock.write(wire, s.to, local{})
	for _, bp := range outs {
		bufs.Put(bp)
	}
	s.sentAt(time.Now().UnixNano())
	return s.writeErr(err)
}

// ReadPackets reads at least one packet and whatever else is waiting.
func (s *clientSession) ReadPackets(b [][]byte, sizes []int) (int, error) {
	n, ok := readQueued(s.in, s.done, b, sizes)
	if !ok {
		return 0, s.closedErr()
	}
	return n, nil
}

func (s *clientSession) ReadPacket(b []byte) (int, error) {
	select {
	case bp := <-s.in:
		n := copy(b, *bp)
		bufs.Put(bp)
		return n, nil
	case <-s.done:
		return 0, s.closedErr()
	}
}

func (s *clientSession) WritePacket(b []byte) ([]byte, error) {
	select {
	case <-s.done:
		return nil, s.closedErr()
	default:
	}
	return nil, s.writeErr(s.send(b))
}

// closedErr is why the session ended: the error it failed with (such as
// tunnel.ErrParamsChanged), so callers that see the end from the write
// side learn the same reason as the read side, or tunnel.ErrClosed.
func (s *clientSession) closedErr() error {
	if err, ok := s.err.Load().(error); ok && err != nil {
		return err
	}
	return tunnel.ErrClosed
}

// writeErr turns a send error that only happened because the session
// ended meanwhile (fail closes the socket) into the reason it ended.
func (s *clientSession) writeErr(err error) error {
	if err == nil {
		return nil
	}
	select {
	case <-s.done:
		return s.closedErr()
	default:
		return err
	}
}

func (s *clientSession) Params() tunnel.Params { return s.params.Load() }
func (s *clientSession) Transport() string     { return s.transport }
func (s *clientSession) Peer() string          { return s.peer }
func (s *clientSession) Underlay() netip.Addr  { return s.under }
func (s *clientSession) Close() error {
	select {
	case <-s.done:
	default:
		s.bye()
	}
	s.fail(tunnel.ErrClosed)
	return nil
}

// bye tells the server the session is over, so it ends it at once instead
// of after IdleAfter. Sent twice, since UDP may lose one; best effort.
func (s *clientSession) bye() {
	s.control(byePacket)
}

// control sends a control message twice (UDP may lose one), unpadded.
func (s *clientSession) control(msg []byte) {
	k := s.cur.Load()
	if k == nil {
		return
	}
	for range 2 {
		n := atomic.AddUint64(&k.sendCtr, 1) - 1
		bp := bufs.Get().(*[]byte)
		*bp = k.seal((*bp)[:0], n, msg)
		s.sock.write([][]byte{*bp}, s.to, local{})
		bufs.Put(bp)
	}
}
