package mamba

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// restartWorld is a server that can be restarted with other parameters
// for the one device, the way a server whose config changed restarts.
type restartWorld struct {
	srv          *Server
	listen       func(addr string) *Server
	addr, routes atomic.Value
	cliTarget    Target
	srvDev       *testkit.Device
}

func newRestartWorld(t *testing.T) *restartWorld {
	srvKey, srvPub, _ := GenerateKey()
	cliKey, cliPub, _ := GenerateKey()
	w := &restartWorld{srvDev: testkit.NewDevice(4096)}
	w.addr.Store(clientAddr)
	w.routes.Store([]netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")})
	router := tunnel.NewRouter(w.srvDev, nil)
	go router.Run()
	ep := &tunnel.Endpoint{
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(w.addr.Load().(netip.Addr), 32)},
				Routes: w.routes.Load().([]netip.Prefix)}, true
		},
		Gateways: []netip.Addr{gateway},
		Serve:    router.Serve,
	}
	w.listen = func(addr string) *Server {
		s, err := Listen(addr, Config{Key: srvKey, Device: func(pub Key) (auth.Device, bool) {
			return auth.Device{Name: "phone"}, pub == cliPub
		}}, ep)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	w.srv = w.listen("127.0.0.1:0")
	w.cliTarget = Target{Addr: w.srv.Addr().String(), ServerKey: srvPub, Key: cliKey}
	t.Cleanup(func() { w.srv.Close(); w.srvDev.Close() })
	return w
}

// restart stops the server without a word to its clients (a killed
// process) and starts it again on the same port.
func (w *restartWorld) restart() {
	addr := w.srv.Addr().String()
	w.srv.mu.Lock()
	for _, ss := range w.srv.byKey {
		ss.noBye.Store(true) // no goodbye: the process just stopped
	}
	w.srv.mu.Unlock()
	w.srv.Close()
	w.srv = w.listen(addr)
}

func (w *restartWorld) dial(t *testing.T) (*clientSession, *testkit.Device, <-chan error) {
	t.Helper()
	unansweredAfter = 500 * time.Millisecond
	defer func() { unansweredAfter = UnansweredAfter }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := Dial(ctx, w.cliTarget, &tunnel.Dialer{Shape: shape.Off})
	if err != nil {
		t.Fatal(err)
	}
	cliDev := testkit.NewDevice(4096)
	ended := make(chan error, 1)
	go func() { ended <- tunnel.Pump(context.Background(), cliDev, s) }()
	t.Cleanup(func() { s.Close(); cliDev.Close() })
	cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, 1)
	recv(t, w.srvDev.Out)
	return s.(*clientSession), cliDev, ended
}

// A server that restarts with another tunnel address for the device used
// to leave the client on its old address, its packets dropped, while the
// session looked up. Now the new handshake's parameters end the session.
func TestRestartWithNewAddressEndsSession(t *testing.T) {
	w := newRestartWorld(t)
	_, cliDev, ended := w.dial(t)
	w.addr.Store(netip.MustParseAddr("10.99.0.3"))
	w.restart()
	deadline := time.After(10 * time.Second)
	for tag := uint32(2); ; tag++ {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, tag)
		select {
		case err := <-ended:
			if !errors.Is(err, tunnel.ErrParamsChanged) {
				t.Fatalf("session ended with %v, want ErrParamsChanged", err)
			}
			return
		case <-time.After(200 * time.Millisecond):
		case <-deadline:
			t.Fatal("the session stayed up on the old address")
		}
	}
}

// A restart that changes only the routes keeps the session, with the new
// routes.
func TestRestartWithNewRoutesKeepsSession(t *testing.T) {
	w := newRestartWorld(t)
	s, cliDev, ended := w.dial(t)
	changed := s.Changed()
	newRoutes := []netip.Prefix{netip.MustParsePrefix("192.168.60.0/24")}
	w.routes.Store(newRoutes)
	w.restart()
	deadline := time.After(10 * time.Second)
	for tag := uint32(2); ; tag++ {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, tag)
		select {
		case <-changed:
			if got := s.Params().Routes; !slices.Equal(got, newRoutes) {
				t.Fatalf("routes %v, want %v", got, newRoutes)
			}
			return
		case err := <-ended:
			t.Fatalf("session ended: %v", err)
		case <-time.After(200 * time.Millisecond):
		case <-deadline:
			t.Fatal("the new routes never arrived")
		}
	}
}

// An update reaches only a client that said it takes updates; for any
// other (once its notice can no longer be on its way), Update refuses, so
// the caller cuts the session.
func TestUpdateNeedsTheClientsNotice(t *testing.T) {
	w := newRestartWorld(t)
	w.dial(t)
	ss := w.serverSessionOf(t)
	p := ss.Params()
	p.Routes = []netip.Prefix{netip.MustParsePrefix("192.168.70.0/24")}
	ss.peerUpdates.Store(false)
	ss.hsAt.Store(monoNow() - int64(noticeWait))
	if ss.Update(p) {
		t.Fatal("Update went to a client that never said it takes updates")
	}
	ss.peerUpdates.Store(true)
	p.Addresses = []netip.Prefix{netip.MustParsePrefix("10.99.0.9/32")}
	if ss.Update(p) {
		t.Fatal("Update took an address change in place")
	}
}

// serverSessionOf returns the server's one session.
func (w *restartWorld) serverSessionOf(t *testing.T) *serverSession {
	t.Helper()
	w.srv.mu.Lock()
	defer w.srv.mu.Unlock()
	for _, ss := range w.srv.byKey {
		return ss
	}
	t.Fatal("no server session")
	return nil
}

func holdUpdatesNotice(t *testing.T) {
	dropUpdatesNotice.Store(true)
	t.Cleanup(func() { dropUpdatesNotice.Store(false) })
}

// A rekey used to make the server forget that the client takes updates
// until the client's notice came back, so a change in that round trip cut
// the session. Now the session keeps it, even if the notice is lost.
func TestRekeyKeepsUpdates(t *testing.T) {
	w := newRestartWorld(t)
	rekeyAfter = 700 * time.Millisecond
	s, _, ended := w.dial(t)
	rekeyAfter = RekeyAfter
	ss := w.serverSessionOf(t)
	if !ss.peerUpdates.Load() {
		t.Fatal("the client never said it takes updates")
	}
	holdUpdatesNotice(t) // the rekey's notice is lost
	first := ss.hsAt.Load()
	deadline := time.Now().Add(5 * time.Second)
	for ss.hsAt.Load() == first && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ss.hsAt.Load() == first {
		t.Fatal("no rekey")
	}
	if !ss.peerUpdates.Load() {
		t.Fatal("the rekey made the server forget that the client takes updates")
	}
	changed := s.Changed()
	newRoutes := []netip.Prefix{netip.MustParsePrefix("192.168.61.0/24")}
	w.routes.Store(newRoutes)
	if up, cut := w.srv.ep.Refresh(); up != 1 || cut != 0 {
		t.Fatalf("Refresh updated %d, cut %d; want 1, 0", up, cut)
	}
	select {
	case <-changed:
		if got := s.Params().Routes; !slices.Equal(got, newRoutes) {
			t.Fatalf("routes %v, want %v", got, newRoutes)
		}
	case err := <-ended:
		t.Fatalf("session ended: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the new routes never arrived")
	}
}

// A change that lands between message 2 and the client's notice waits
// for the notice instead of cutting the session.
func TestUpdateWaitsForTheNotice(t *testing.T) {
	w := newRestartWorld(t)
	holdUpdatesNotice(t)
	s, _, ended := w.dial(t)
	ss := w.serverSessionOf(t)
	if ss.peerUpdates.Load() {
		t.Fatal("the notice arrived although it was held back")
	}
	changed := s.Changed()
	newRoutes := []netip.Prefix{netip.MustParsePrefix("192.168.62.0/24")}
	w.routes.Store(newRoutes)
	if up, cut := w.srv.ep.Refresh(); up != 1 || cut != 0 {
		t.Fatalf("Refresh updated %d, cut %d; want 1, 0", up, cut)
	}
	select {
	case <-changed:
		t.Fatal("the update went out before the client said it takes updates")
	case <-time.After(300 * time.Millisecond):
	}
	s.control(updatesNotice) // the notice arrives late
	select {
	case <-changed:
		if got := s.Params().Routes; !slices.Equal(got, newRoutes) {
			t.Fatalf("routes %v, want %v", got, newRoutes)
		}
	case err := <-ended:
		t.Fatalf("session ended: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("the new routes never arrived")
	}
}

// A client whose notice never comes is cut once noticeWait is over, and,
// like any client the server cuts, is told at once, so it connects again
// without waiting for unanswered packets.
func TestNoNoticeCutsWithGoodbye(t *testing.T) {
	noticeWait = 300 * time.Millisecond
	t.Cleanup(func() { noticeWait = 5 * time.Second })
	for _, late := range []bool{false, true} {
		w := newRestartWorld(t)
		holdUpdatesNotice(t)
		_, _, ended := w.dial(t)
		if late {
			time.Sleep(noticeWait) // the change comes after the wait
		}
		w.routes.Store([]netip.Prefix{netip.MustParsePrefix("192.168.63.0/24")})
		start := time.Now()
		if up, cut := w.srv.ep.Refresh(); late && cut != 1 || !late && up != 1 {
			t.Fatalf("late %v: Refresh updated %d, cut %d", late, up, cut)
		}
		select {
		case err := <-ended:
			if !errors.Is(err, ErrServerEnded) {
				t.Fatalf("late %v: session ended with %v, want ErrServerEnded", late, err)
			}
			if d := time.Since(start); d > noticeWait+time.Second {
				t.Fatalf("late %v: cut took %v", late, d)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("late %v: the client never heard it was cut", late)
		}
	}
}

// A session that ended itself over a params change reports that reason
// on every path, so a caller that first sees the end on the write side
// (tunnel.Pump takes whichever side fails first) still learns it must
// fetch the new parameters instead of seeing only a closed pipe.
func TestEndedSessionGivesReasonOnWrites(t *testing.T) {
	w := newRestartWorld(t)
	s, _, _ := w.dial(t)
	s.fail(tunnel.ErrParamsChanged)
	s.Close() // a later Close keeps the first reason
	pkt := testkit.UDP4(clientAddr, lanHost, 100, 9)
	if _, err := s.WritePacket(pkt); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePacket: %v, want ErrParamsChanged", err)
	}
	if err := s.WritePackets([][]byte{pkt}); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePackets: %v, want ErrParamsChanged", err)
	}
	// A send that fails because the session ended meanwhile gives the
	// reason, not the socket's error.
	if err := s.writeErr(net.ErrClosed); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("writeErr after the end: %v, want ErrParamsChanged", err)
	}
}
