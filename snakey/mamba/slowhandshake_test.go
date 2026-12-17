package mamba

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// delayRelay forwards UDP between one client and a server, holding every
// datagram for delay each way.
func delayRelay(t *testing.T, server net.Addr, delay time.Duration) *net.UDPAddr {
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
	clients := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, 65536)
		var seen bool
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !seen {
				seen = true
				clients <- from
			}
			p := append([]byte(nil), buf[:n]...)
			time.AfterFunc(delay, func() { out.Write(p) })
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
	return c.LocalAddr().(*net.UDPAddr)
}

// A round trip longer than the client's 1 s retry: the server answers
// both tries of message 1 and the client finishes with the first answer.
// The server must still take the keys of that first try, at once, not
// only after the client gives up and runs a new handshake.
func TestSlowHandshakeKeepsFirstKeys(t *testing.T) {
	const oneWay = 700 * time.Millisecond // round trip 1.4 s > retryAfter
	w := newWorld(t, shape.Off)
	relay := delayRelay(t, w.srv.Addr(), oneWay)

	tgt := w.target()
	tgt.Addr = relay.String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Dial(ctx, tgt, &tunnel.Dialer{Shape: w.policy})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cs := s.(*clientSession)
	first := cs.cur.Load()

	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()

	// One packet each way must make it in about one round trip. Before
	// the fix the server had dropped the first try's keys and nothing got
	// through until the client re-handshook after UnansweredAfter.
	within := 2*oneWay + time.Second // the bug cost UnansweredAfter (3 s) + a handshake
	cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, 7)
	select {
	case got := <-w.srvDev.Out:
		if testkit.Tag(got) != 7 {
			t.Fatalf("up: tag %d", testkit.Tag(got))
		}
	case <-time.After(within):
		t.Fatalf("up packet did not arrive within %v", within)
	}
	w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, 8)
	select {
	case got := <-cliDev.Out:
		if testkit.Tag(got) != 8 {
			t.Fatalf("down: tag %d", testkit.Tag(got))
		}
	case <-time.After(within):
		t.Fatalf("down packet did not arrive within %v", within)
	}
	if cs.cur.Load() != first {
		t.Fatal("the client needed a new handshake")
	}
}

// The same slow round trip, and the server sends to the client after it
// answered the second try but before the client's first packet shows which
// answer it took. The client took the first: what the server sends then
// must still reach it, not be sealed only under the second try's keys.
func TestSlowHandshakeServerSendsBeforeConfirm(t *testing.T) {
	const oneWay = 700 * time.Millisecond
	w := newWorld(t, shape.Off)
	relay := delayRelay(t, w.srv.Addr(), oneWay)

	tgt := w.target()
	tgt.Addr = relay.String()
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

	// Wait until the server holds both tries' keys and the client has not
	// confirmed either yet (its confirmation is still in the relay).
	var ss *serverSession
	deadline := time.Now().Add(3 * time.Second)
	for {
		w.srv.mu.Lock()
		ss = w.srv.byKey[w.cliPub]
		w.srv.mu.Unlock()
		if ss != nil {
			if p := ss.pend.Load(); p != nil && p.alt != nil && ss.cur.Load() == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Skip("timing: the server never held two unconfirmed tries")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if s.(*clientSession).cur.Load() == nil {
		t.Fatal("client has no keys")
	}
	w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, 9)
	select {
	case got := <-cliDev.Out:
		if testkit.Tag(got) != 9 {
			t.Fatalf("down: tag %d", testkit.Tag(got))
		}
	case <-time.After(2*oneWay + 500*time.Millisecond):
		t.Fatal("packet sent before the client confirmed its keys was lost")
	}
}
