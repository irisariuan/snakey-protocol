package mamba

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// rawKeys is a key pair for tests that need no handshake: a sender's
// keys and the receiver's keys for the same direction.
func rawKeys(tb testing.TB) (send, recv *keys) {
	tb.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		tb.Fatal(err)
	}
	var back [32]byte
	if _, err := rand.Read(back[:]); err != nil {
		tb.Fatal(err)
	}
	// The receiver can answer too (under keys nobody here opens).
	return &keys{send: suite.Cipher(k)}, &keys{recv: suite.Cipher(k), send: suite.Cipher(back)}
}

// curTop is the newest counter session i of roamServer has seen under
// its current keys.
func curTop(i int) uint64 { return 100000 + 1000*uint64(i) }

// roamSenders seal packets the way session i's client would: under the
// session's current keys, or under its pending handshake's newest keys.
type roamSenders struct{ cur, next *keys }

// roamServer is a Server with n running sessions (no sockets, no
// goroutines), each with current and old keys; sessions 1, 5 and 6
// also have a pending handshake. sends[i] seals for session i.
func roamServer(tb testing.TB, n int) (*Server, []roamSenders) {
	tb.Helper()
	s := &Server{byAddr: map[netip.AddrPort]*serverSession{}, byKey: map[Key]*serverSession{}}
	sends := make([]roamSenders, n)
	for i := 0; i < n; i++ {
		var pub Key
		pub[0], pub[1] = byte(i), byte(i>>8)
		ss := &serverSession{srv: s, key: pub, in: make(chan *[]byte, queueLen), done: make(chan struct{})}
		send, cur := rawKeys(tb)
		_, old := rawKeys(tb)
		sendNext, next := rawKeys(tb)
		_, alt := rawKeys(tb)
		ss.cur.Store(cur)
		ss.old.Store(old)
		// A few sessions are in the middle of a handshake.
		if i == 1 || i == 5 || i == 6 {
			ss.pend.Store(&pendingKeys{next: next, alt: alt})
		}
		// The session has been carrying traffic for a while.
		cur.acceptLocked(curTop(i))
		old.acceptLocked(50000 + 1000*uint64(i))
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 5000)
		ss.setAddr(addr)
		s.byKey[pub] = ss
		s.byAddr[addr] = ss
		// No keepalive: these sessions have no socket.
		ss.lastSend.Store(time.Now().Add(time.Hour).UnixNano())
		sends[i] = roamSenders{cur: send, next: sendNext}
	}
	return s, sends
}

// BenchmarkRoamJunk: what one datagram of random bytes from an unknown
// address costs the server, by number of sessions.
func BenchmarkRoamJunk(b *testing.B) {
	for _, n := range []int{1, 8, 64, 256} {
		b.Run(fmt.Sprintf("sessions=%d", n), func(b *testing.B) {
			s, _ := roamServer(b, n)
			const variants = 1024
			pkts := make([][]byte, variants)
			for i := range pkts {
				pkts[i] = make([]byte, 1400)
				rand.Read(pkts[i])
			}
			from := netip.MustParseAddrPort("192.0.2.1:4000")
			b.SetBytes(1400)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if s.roam(nil, pkts[i%variants], from, local{}, nil) {
					b.Fatal("junk was taken for a session's packet")
				}
			}
		})
	}
}

// TestRoamTakesPlausibleCounters: a packet from a new address is taken
// (and moves the session) when its counter is one the client could be
// sending; a replay, or a counter further ahead than roamAhead, is not
// even tried. That client starts a new handshake when it gets no answers,
// and the new keys count from 0, which roam takes.
func TestRoamTakesPlausibleCounters(t *testing.T) {
	s, sends := roamServer(t, 8)
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	from := netip.MustParseAddrPort("198.51.100.7:6000")
	target := func(i int) *serverSession {
		var pub Key
		pub[0] = byte(i)
		return s.byKey[pub]
	}

	top := curTop(3)
	// Past roamAhead under the current keys.
	far := sends[3].cur.seal(nil, top+roamAhead+1, pt)
	if s.roam(nil, far, from, local{}, nil) {
		t.Fatal("a counter past roamAhead was taken")
	}
	// Within roamAhead: taken, and the session moves.
	near := sends[3].cur.seal(nil, top+roamAhead, pt)
	if !s.roam(nil, near, from, local{}, nil) {
		t.Fatal("a counter within roamAhead was not taken")
	}
	if ss := target(3); ss.addr() != from || s.byAddr[from] != ss {
		t.Fatal("the session did not move to the new address")
	}
	// The same packet again, from yet another address: a replay.
	if s.roam(nil, near, netip.MustParseAddrPort("198.51.100.8:6000"), local{}, nil) {
		t.Fatal("a replayed packet moved the session")
	}
	if s.byAddr[from] != target(3) {
		t.Fatal("a replayed packet moved the session")
	}
	// A reordered packet a little behind the newest seen is still fine.
	if !s.roam(nil, sends[3].cur.seal(nil, top+roamAhead-10, pt), from, local{}, nil) {
		t.Fatal("a slightly late packet was not taken")
	}
	// A new handshake's keys, whose first counter is 0.
	from2 := netip.MustParseAddrPort("203.0.113.9:7000")
	if !s.roam(nil, sends[5].next.seal(nil, 0, pt), from2, local{}, nil) {
		t.Fatal("the first packet under a new handshake's keys was not taken")
	}
	if target(5).addr() != from2 {
		t.Fatal("the session did not move with its new keys")
	}
	// Under new keys, a counter past roamAhead is not (one also past
	// roamAhead of every session's current keys).
	if s.roam(nil, sends[6].next.seal(nil, curTop(8)+roamAhead+1, pt), from2, local{}, nil) {
		t.Fatal("a counter past roamAhead under unused keys was taken")
	}
	drain(s)
}

// TestRoamSkipsUnlikelySessions: random datagrams pass the counter
// check for only a small share of key sets.
func TestRoamSkipsUnlikelySessions(t *testing.T) {
	s, _ := roamServer(t, 64)
	pkt := make([]byte, 200)
	passed, sets := 0, 0
	var best [roamTries]roamCand
	for i := 0; i < 2000; i++ {
		rand.Read(pkt)
		sets += 4 * len(s.byKey)
		passed += len(s.roamCandidates(pkt, netip.AddrPort{}, &best, nil, nil))
	}
	// Each key set passes with p ~ 2^20/2^31 (current and old: also the
	// replay window): ~0.05%.
	if frac := float64(passed) / float64(sets); frac > 0.005 {
		t.Fatalf("%.2f%% of key sets would be tried for random datagrams", frac*100)
	}
}

// TestRoamCostIsBounded: a counter that fits every session (keys
// rotate, so most have seen under 2^20 packets) still costs at most
// roamTries opens, and a real client's packet among such sessions is
// tried first.
func TestRoamCostIsBounded(t *testing.T) {
	s, sends := roamServer(t, 64)
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	crafted := make([]byte, 200)
	crafted[1], crafted[2], crafted[3] = 0x0f, 0xff, 0xff // roamAhead-1
	var best [roamTries]roamCand
	if n := len(s.roamCandidates(crafted, netip.AddrPort{}, &best, nil, nil)); n != roamTries {
		t.Fatalf("crafted counter: %d candidates, want roamTries (%d)", n, roamTries)
	}
	var pub Key
	pub[0] = 9
	real := s.byKey[pub]
	top := real.cur.Load().window.top
	from := netip.MustParseAddrPort("198.51.100.20:9000")
	// Every session's keys fit this counter too, all farther behind.
	if !s.roam(nil, sends[9].cur.seal(nil, top+3, pt), from, local{}, nil) {
		t.Fatal("the real client's packet was not found among sessions that all fit")
	}
	if real.addr() != from {
		t.Fatal("the real client's session did not move")
	}
	drain(s)
}

// TestRoamSameBatchMovedSession: once a packet moved a session to an
// address, the next packet from there is tried against that session in
// full, as from a known address, even if roam's counter check would not
// pick it.
func TestRoamSameBatchMovedSession(t *testing.T) {
	s, sends := roamServer(t, 8)
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	from := netip.MustParseAddrPort("198.51.100.30:9000")
	if !s.roam(nil, sends[2].cur.seal(nil, curTop(2)+10, pt), from, local{}, nil) {
		t.Fatal("first packet not taken")
	}
	if !s.roam(nil, sends[2].cur.seal(nil, curTop(2)+10+roamAhead+5, pt), from, local{}, nil) {
		t.Fatal("a packet from the address its session moved to was not taken")
	}
	drain(s)
}

func drain(s *Server) {
	for _, ss := range s.byKey {
		for len(ss.in) > 0 {
			bufs.Put(<-ss.in)
		}
	}
}

// BenchmarkRoamCrafted: a datagram whose counter fits every session
// (roamAhead-1 is past the newest counter of every key set that has seen
// fewer packets), from an unknown address.
func BenchmarkRoamCrafted(b *testing.B) {
	for _, n := range []int{1, 8, 64, 256} {
		b.Run(fmt.Sprintf("sessions=%d", n), func(b *testing.B) {
			s, _ := roamServer(b, n)
			const variants = 1024
			pkts := make([][]byte, variants)
			for i := range pkts {
				pkts[i] = make([]byte, 1400)
				rand.Read(pkts[i])
				ctr := uint32(roamAhead - 1 - i)
				pkts[i][0], pkts[i][1], pkts[i][2], pkts[i][3] = byte(ctr>>24), byte(ctr>>16), byte(ctr>>8), byte(ctr)
			}
			from := netip.MustParseAddrPort("192.0.2.1:4000")
			b.SetBytes(1400)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if s.roam(nil, pkts[i%variants], from, local{}, nil) {
					b.Fatal("junk was taken for a session's packet")
				}
			}
		})
	}
}

// TestRoamMovedClientNotCrowdedOut: many sessions hold unused keys (in
// the middle of a handshake, or a client that never took them), all as
// close to a counter of 0 as a moved client's new keys. The moved
// client's packets come from the address of its message 1, so they are
// tried first.
func TestRoamMovedClientNotCrowdedOut(t *testing.T) {
	s, _ := roamServer(t, 64)
	for _, ss := range s.byKey {
		if ss.pend.Load() == nil {
			_, next := rawKeys(t)
			_, alt := rawKeys(t)
			ss.pend.Store(&pendingKeys{next: next, alt: alt})
		}
	}
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	for i := 0; i < 64; i += 7 {
		var pub Key
		pub[0] = byte(i)
		ss := s.byKey[pub]
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 7000)
		send, next := rawKeys(t)
		next.from = from
		ss.pend.Store(&pendingKeys{next: next, alt: ss.pend.Load().next})
		for c := uint64(0); c < 3; c++ {
			if !s.roam(nil, send.seal(nil, c, pt), from, local{}, nil) {
				t.Fatalf("session %d: packet %d under new keys from its message 1's address not found", i, c)
			}
			if ss.addr() != from {
				t.Fatalf("session %d did not move", i)
			}
		}
	}
	drain(s)
}

// TestRoamSessionsFollowsChanges: the list roam walks is renewed after a
// session starts or ends.
func TestRoamSessionsFollowsChanges(t *testing.T) {
	s, _ := roamServer(t, 4)
	if n := len(s.roamSessions()); n != 4 {
		t.Fatalf("%d sessions listed, want 4", n)
	}
	var pub Key
	pub[0] = 2
	s.remove(s.byKey[pub])
	if n := len(s.roamSessions()); n != 3 {
		t.Fatalf("after remove: %d sessions listed, want 3", n)
	}
}

// TestRoamToTakenAddress: a client that turns up at an address another
// session was registered at takes it over, and the other session stops
// sending there (to a device that is not its client) until its own
// client turns up again, which it then answers at once.
func TestRoamToTakenAddress(t *testing.T) {
	s, sends := roamServer(t, 4)
	s.ep = &tunnel.Endpoint{}
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	sock := newSock(srvConn, false, false)
	for _, ss := range s.byKey {
		ss.sock.Store(sock)
	}
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	key := func(i int) *serverSession {
		var pub Key
		pub[0] = byte(i)
		return s.byKey[pub]
	}
	a, b := key(0), key(1)
	taken := a.addr()
	if !s.roam(sock, sends[1].cur.seal(nil, curTop(1)+1, pt), taken, local{}, nil) {
		t.Fatal("packet not taken")
	}
	if s.byAddr[taken] != b || b.addr() != taken {
		t.Fatal("the moved session does not own the address")
	}
	if !a.lost.Load() {
		t.Fatal("the session that had the address still sends there")
	}
	// a's client turns up somewhere else, and hears back from there.
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	elsewhere := cli.LocalAddr().(*net.UDPAddr).AddrPort()
	a.lastSend.Store(time.Now().UnixNano()) // as if it had just sent
	if !s.roam(sock, sends[0].cur.seal(nil, curTop(0)+1, pt), elsewhere, local{}, nil) {
		t.Fatal("packet not taken")
	}
	if a.lost.Load() || a.addr() != elsewhere || s.byAddr[elsewhere] != a {
		t.Fatal("the session did not take its new address")
	}
	if s.byAddr[taken] != b {
		t.Fatal("moving a took b's address away")
	}
	cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cli.Read(make([]byte, 2048)); err != nil {
		t.Fatalf("no answer at the session's new address: %v", err)
	}
	drain(s)
}

// TestMoveToMarksPreviousOwner: moveTo, which roam and the handshake
// both use, marks only the session that had the address.
func TestMoveToMarksPreviousOwner(t *testing.T) {
	s, _ := roamServer(t, 3)
	key := func(i int) *serverSession {
		var pub Key
		pub[0] = byte(i)
		return s.byKey[pub]
	}
	a, b, c := key(0), key(1), key(2)
	if s.moveTo(b, a.addr()) {
		t.Fatal("b was not lost")
	}
	if !a.lost.Load() || b.lost.Load() || c.lost.Load() {
		t.Fatal("only a should be lost")
	}
	// b moves on again: a stays lost (its client has not turned up).
	if s.moveTo(b, netip.MustParseAddrPort("198.51.100.50:1")) || !a.lost.Load() {
		t.Fatal("b moving on changed a")
	}
	if !s.moveTo(a, netip.MustParseAddrPort("198.51.100.51:1")) || a.lost.Load() {
		t.Fatal("a turning up did not clear its mark")
	}
}

// TestRoamOlderTryFromOtherAddress: the client sent its two tries from
// two addresses and took the answer to the first; its packets under those
// keys come from the second try's address and are still tried first.
func TestRoamOlderTryFromOtherAddress(t *testing.T) {
	s, _ := roamServer(t, 64)
	for _, ss := range s.byKey {
		if ss.pend.Load() == nil {
			_, next := rawKeys(t)
			_, alt := rawKeys(t)
			ss.pend.Store(&pendingKeys{next: next, alt: alt})
		}
	}
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	for i := 0; i < 64; i += 7 {
		var pub Key
		pub[0] = byte(i)
		ss := s.byKey[pub]
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 7000)
		b := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 7000)
		send, alt := rawKeys(t)
		alt.from = a
		_, next := rawKeys(t)
		next.from = b
		ss.pend.Store(&pendingKeys{next: next, alt: alt})
		for c := uint64(0); c < 3; c++ {
			if !s.roam(nil, send.seal(nil, c, pt), b, local{}, nil) {
				t.Fatalf("session %d: packet %d under the older try's keys not found", i, c)
			}
			if ss.addr() != b {
				t.Fatalf("session %d did not move", i)
			}
		}
	}
	drain(s)
}

// TestRoamNotCrowdedBySessionsJustAhead: keys restart at counter 0 at
// each rekey, so many sessions' newest counters lie just above a roaming
// client's. Their windows hold the client's counter as late (or seen),
// which must not rank before the client's own keys, for which it is
// ahead.
func TestRoamNotCrowdedBySessionsJustAhead(t *testing.T) {
	s, sends := roamServer(t, 64)
	for _, ss := range s.byKey {
		k := ss.cur.Load()
		k.win.Lock()
		k.window = window{}
		k.seen.Store(0)
		for n := uint64(0); n <= 500+10*uint64(ss.key[0]); n++ {
			k.acceptLocked(n)
		}
		k.win.Unlock()
	}
	pt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	from := netip.MustParseAddrPort("198.51.100.60:9000")
	// Session 0's newest is 500; two packets were lost on the way.
	if !s.roam(nil, sends[0].cur.seal(nil, 503, pt), from, local{}, nil) {
		t.Fatal("the roaming client was crowded out by sessions just ahead of it")
	}
	drain(s)
}
