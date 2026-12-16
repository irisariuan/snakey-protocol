package mamba

import (
	"context"
	"errors"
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
	for _, ss := range w.srv.byKey {
		ss.peerUpdates.Store(false) // no goodbye: the process just stopped
	}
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
// other, Update refuses, so the caller cuts the session.
func TestUpdateNeedsTheClientsNotice(t *testing.T) {
	w := newRestartWorld(t)
	w.dial(t)
	var ss *serverSession
	for _, v := range w.srv.byKey {
		ss = v
	}
	p := ss.Params()
	p.Routes = []netip.Prefix{netip.MustParsePrefix("192.168.70.0/24")}
	ss.peerUpdates.Store(false)
	if ss.Update(p) {
		t.Fatal("Update went to a client that never said it takes updates")
	}
	ss.peerUpdates.Store(true)
	p.Addresses = []netip.Prefix{netip.MustParsePrefix("10.99.0.9/32")}
	if ss.Update(p) {
		t.Fatal("Update took an address change in place")
	}
}
