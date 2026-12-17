package mamba

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// holdRelay is delayRelay that can also hold datagrams from the client
// until the test lets them go: the second one the client sends (its second
// try of message 1) from the start, and every one while holdAll is set.
type holdRelay struct {
	addr *net.UDPAddr
	out  *net.UDPConn

	mu      sync.Mutex
	n       int
	holdAll bool
	held    [][]byte
}

func newHoldRelay(t *testing.T, server net.Addr, delay time.Duration) *holdRelay {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	out, err := net.DialUDP("udp", nil, server.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); out.Close() })
	r := &holdRelay{addr: c.LocalAddr().(*net.UDPAddr), out: out}
	clients := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			r.mu.Lock()
			if r.n == 0 {
				clients <- from
			}
			r.n++
			hold := r.n == 2 || r.holdAll
			if hold {
				r.held = append(r.held, p)
			}
			r.mu.Unlock()
			if !hold {
				time.AfterFunc(delay, func() { out.Write(p) })
			}
		}
	}()
	go func() {
		to := <-clients
		buf := make([]byte, 65536)
		for {
			n, err := out.Read(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			time.AfterFunc(delay, func() { c.WriteToUDP(p, to) })
		}
	}()
	return r
}

func (r *holdRelay) setHoldAll(on bool) {
	r.mu.Lock()
	r.holdAll = on
	r.mu.Unlock()
}

// release sends the first held datagram now, or all of them.
func (r *holdRelay) release(all bool) {
	r.mu.Lock()
	var ps [][]byte
	if all {
		ps, r.held = r.held, nil
	} else if len(r.held) > 0 {
		ps, r.held = r.held[:1], r.held[1:]
	}
	r.mu.Unlock()
	for _, p := range ps {
		r.out.Write(p)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// The second try of message 1 arrives only after the client finished with
// the first, confirmed its keys and said what it understands. The client
// ignores the answer to that try and says nothing again, so the server
// must not forget what the client said, must not count an update the
// client has not confirmed as done, and must not pass on the IP packet
// that rode in message 1 a second time.
func TestLateSupersededTryChangesNothing(t *testing.T) {
	const oneWay = 700 * time.Millisecond
	w := newWorld(t, shape.Off)
	w.passthrough = true
	w.srv.Close()
	srv, err := w.listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	relay := newHoldRelay(t, w.srv.Addr(), oneWay)

	tgt := w.target()
	tgt.Addr = relay.addr.String()
	tgt.Passthrough = true
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	early := testkit.UDP4(clientAddr, lanHost, 100, 5)
	s, err := Dial(ctx, tgt, &tunnel.Dialer{Shape: w.policy, Early: func() []byte { return early }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()

	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 5 {
		t.Fatalf("early packet: tag %d", testkit.Tag(got))
	}
	var ss *serverSession
	waitFor(t, "the client's notices", func() bool {
		w.srv.mu.Lock()
		ss = w.srv.byKey[w.cliPub]
		w.srv.mu.Unlock()
		return ss != nil && ss.cur.Load() != nil && ss.rxNoticed() && ss.peerUpdates.Load()
	})

	// An update whose confirmation is still on its way when the late try
	// arrives.
	relay.setHoldAll(true)
	p := ss.Params()
	p.DNS = []netip.Addr{netip.MustParseAddr("10.99.0.53")}
	if !ss.Update(p) {
		t.Fatal("update refused")
	}
	cs := s.(*clientSession)
	waitFor(t, "the client to take the update", func() bool { return cs.lastRev.Load() == 1 })

	ts := w.srv.lastTSFor(w.cliPub)
	relay.release(false) // the late second try
	waitFor(t, "the late try to be handled", func() bool { return w.srv.lastTSFor(w.cliPub) != ts })
	time.Sleep(50 * time.Millisecond) // the early packet goes out after the handshake

	if !ss.rxNoticed() {
		t.Error("server forgot that the client understands passthrough")
	}
	if !ss.peerUpdates.Load() {
		t.Error("server forgot that the client takes updates")
	}
	if got := ss.acked.Load(); got != 0 {
		t.Errorf("update counted as confirmed (acked %d) before the client confirmed it", got)
	}
	select {
	case got := <-w.srvDev.Out:
		t.Errorf("packet from message 1 passed on again (tag %d)", testkit.Tag(got))
	default:
	}

	relay.setHoldAll(false)
	relay.release(true)
	waitFor(t, "the client's confirmation", func() bool { return ss.acked.Load() == 1 })
}

func (s *Server) lastTSFor(k Key) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastTS[k]
}

// rxNoticed reports whether the client said under the confirmed keys that
// it understands passthrough packets.
func (ss *serverSession) rxNoticed() bool {
	k := ss.cur.Load()
	return k != nil && k.peerRx.Load()
}

// A later dial that sends the same packet again (an app retransmitting
// it) has it passed on; only a retry of the same dial is a copy.
func TestRedialPassesSamePacketAgain(t *testing.T) {
	w := newWorld(t, shape.Off)
	early := testkit.UDP4(clientAddr, lanHost, 100, 5)
	w.dial(t, early)
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 5 {
		t.Fatalf("tag %d", testkit.Tag(got))
	}
	// As if the first dial was two retries ago (one try lost between):
	// still the same dial, so a copy.
	w.srv.mu.Lock()
	ss := w.srv.byKey[w.cliPub]
	ss.lastEarlyTS -= uint64(2*retryAfter + time.Millisecond)
	w.srv.mu.Unlock()
	w.dial(t, early)
	select {
	case got := <-w.srvDev.Out:
		t.Fatalf("retry's copy passed on (tag %d)", testkit.Tag(got))
	case <-time.After(200 * time.Millisecond):
	}
	// As if the last try was three retries ago: a new dial.
	w.srv.mu.Lock()
	ss.lastEarlyTS -= uint64(3 * retryAfter)
	w.srv.mu.Unlock()
	w.dial(t, early)
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 5 {
		t.Fatalf("tag %d", testkit.Tag(got))
	}
}

// The late try arrives from another address (one the client has left):
// the session keeps sending to the address the client uses.
func TestLateTryFromOldAddressMovesNothing(t *testing.T) {
	const oneWay = 700 * time.Millisecond
	w := newWorld(t, shape.Off)
	relay := newHoldRelay(t, w.srv.Addr(), oneWay)
	tgt := w.target()
	tgt.Addr = relay.addr.String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Dial(ctx, tgt, &tunnel.Dialer{Shape: w.policy})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	var ss *serverSession
	waitFor(t, "the client's confirmation", func() bool {
		w.srv.mu.Lock()
		ss = w.srv.byKey[w.cliPub]
		w.srv.mu.Unlock()
		return ss != nil && ss.cur.Load() != nil
	})
	addr := ss.addr()

	relay.mu.Lock()
	late := relay.held[0]
	relay.held = relay.held[1:]
	relay.mu.Unlock()
	other, err := net.DialUDP("udp", nil, w.srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ts := w.srv.lastTSFor(w.cliPub)
	other.Write(late)
	waitFor(t, "the late try to be handled", func() bool { return w.srv.lastTSFor(w.cliPub) != ts })
	if got := ss.addr(); got != addr {
		t.Fatalf("session moved to %v (client is at %v)", got, addr)
	}
	w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, 11)
	select {
	case got := <-cliDev.Out:
		if testkit.Tag(got) != 11 {
			t.Fatalf("tag %d", testkit.Tag(got))
		}
	case <-time.After(2*oneWay + 500*time.Millisecond):
		t.Fatal("packet after the late try did not reach the client")
	}
}
