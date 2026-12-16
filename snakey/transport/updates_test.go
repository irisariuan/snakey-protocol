package transport

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// settings is what the test server tells its one device; tests change it
// and call Refresh.
type settings struct {
	mu     sync.Mutex
	addrs  map[string]netip.Addr // by device name
	routes []netip.Prefix
	dns    []netip.Addr
	invite string
}

func (s *settings) set(fn func(*settings)) {
	s.mu.Lock()
	fn(s)
	s.mu.Unlock()
}

type updWorld struct {
	ep      *tunnel.Endpoint
	st      *settings
	d       map[string]*tunnel.Dialer // by protocol: one device each, as
	targets map[string]Target         // one device has one session at a time
}

var protocols = []string{"mamba", "cobra", "ws", "quic"}

func newUpdWorld(t *testing.T) *updWorld {
	serverID, serverPin := testkit.Identity(t, "server")
	knock, _ := auth.NewKnockKey()
	srvKey, srvPub, _ := mamba.GenerateKey()
	st := &settings{addrs: map[string]netip.Addr{}, routes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		dns: []netip.Addr{gateway}, invite: "invite-1"}
	w := &updWorld{st: st, d: map[string]*tunnel.Dialer{}, targets: map[string]Target{}}
	var devs []auth.Device
	byKey := map[mamba.Key]auth.Device{}
	cliKeys := map[string]mamba.Key{}
	for i, n := range protocols {
		id, pin := testkit.Identity(t, n)
		d := auth.Device{Name: n, Pin: pin}
		devs = append(devs, d)
		k, pub, _ := mamba.GenerateKey()
		byKey[pub] = d
		cliKeys[n] = k
		st.addrs[n] = netip.AddrFrom4([4]byte{10, 99, 0, byte(2 + i)})
		w.d[n] = &tunnel.Dialer{Identity: id, ServerPin: serverPin, Shape: shape.Off}
	}
	allow, _ := auth.NewAllowList(devs)
	dev := testkit.NewDevice(256)
	router := tunnel.NewRouter(dev, nil)
	go router.Run()
	w.ep = &tunnel.Endpoint{
		Identity: serverID,
		Allow:    allow,
		Lookup: func(d auth.Device) (tunnel.Params, bool) {
			st.mu.Lock()
			defer st.mu.Unlock()
			return tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(st.addrs[d.Name], 32)},
				Routes: slices.Clone(st.routes), DNS: slices.Clone(st.dns)}, true
		},
		Invite: func(auth.Device) string {
			st.mu.Lock()
			defer st.mu.Unlock()
			return st.invite
		},
		Gateways: []netip.Addr{gateway},
		Shape:    shape.Off,
		Serve:    router.Serve,
	}
	devByKey := func(pub mamba.Key) (auth.Device, bool) {
		d, ok := byKey[pub]
		return d, ok
	}
	fast, err := ListenFast("127.0.0.1:0", knock, w.ep, CongestionNone)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := mamba.Listen("127.0.0.1:0", mamba.Config{Key: srvKey, Device: devByKey}, w.ep)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := cobra.Listen("127.0.0.1:0", cobra.Config{Key: srvKey, Device: devByKey}, w.ep)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(cdn.Handler("/p", w.ep))
	t.Cleanup(func() { fast.Close(); ms.Close(); cs.Close(); hs.Close(); dev.Close() })
	w.targets["quic"] = Target{Fast: &FastTarget{Addr: fast.Addr().String(), Knock: knock}}
	w.targets["mamba"] = Target{Mamba: &mamba.Target{Addr: ms.Addr().String(), ServerKey: srvPub, Key: cliKeys["mamba"]}}
	w.targets["cobra"] = Target{Cobra: &cobra.Target{Addr: cs.Addr().String(), ServerKey: srvPub, Key: cliKeys["cobra"]}}
	w.targets["ws"] = Target{WS: &cdn.Target{URL: "ws" + strings.TrimPrefix(hs.URL, "http") + "/p"}}
	return w
}

func (w *updWorld) dial(t *testing.T, name string) tunnel.Session {
	t.Helper()
	s, err := Dial(context.Background(), []Target{w.targets[name]}, w.d[name], 5*time.Second)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(func() { s.Close() })
	// Read in the background, as a pump would: Boa handles updates in
	// its reader. ended gets the read error.
	ended := make(chan error, 1)
	go func() {
		buf := make([]byte, 2000)
		for {
			if _, err := s.ReadPacket(buf); err != nil {
				ended <- err
				return
			}
		}
	}()
	readers.Store(s, ended)
	return s
}

var readers sync.Map // tunnel.Session -> chan error

// waitFor waits until cond holds for s's parameters.
func waitFor(t *testing.T, name string, s tunnel.Session, cond func(tunnel.Params) bool) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for !cond(s.Params()) {
		select {
		case <-s.(tunnel.Watchable).Changed():
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("%s: parameters did not change: %+v", name, s.Params())
		}
	}
}

func waitEnded(t *testing.T, name string, s tunnel.Session, within time.Duration) error {
	t.Helper()
	ch, _ := readers.Load(s)
	select {
	case err := <-ch.(chan error):
		return err
	case <-time.After(within):
		t.Fatalf("%s: session did not end", name)
		return nil
	}
}

// Route, DNS and invite changes reach connected clients of every protocol
// without a new session, except the invite on Viper (no capsule for it),
// which ends the session; the next one carries the new invite.
func TestServerChangesReachClients(t *testing.T) {
	w := newUpdWorld(t)
	names := protocols
	sess := map[string]tunnel.Session{}
	for _, n := range names {
		s := w.dial(t, n)
		sess[n] = s
		p := s.Params()
		if !p.Updates || p.Invite != "invite-1" || !slices.Equal(p.Routes, w.st.routes) {
			t.Fatalf("%s: first parameters %+v", n, p)
		}
	}
	// Let every client's notice reach the server.
	time.Sleep(300 * time.Millisecond)
	newRoutes := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("192.168.60.0/24")}
	newDNS := []netip.Addr{netip.MustParseAddr("192.168.50.1")}
	w.st.set(func(s *settings) { s.routes, s.dns = newRoutes, newDNS })
	if up, cut := w.ep.Refresh(); up != 4 || cut != 0 {
		t.Fatalf("Refresh: %d updated, %d closed; want 4, 0", up, cut)
	}
	for _, n := range names {
		waitFor(t, n, sess[n], func(p tunnel.Params) bool {
			return slices.Equal(p.Routes, newRoutes) && slices.Equal(p.DNS, newDNS)
		})
	}
	if up, cut := w.ep.Refresh(); up+cut != 0 {
		t.Fatalf("second Refresh with nothing changed: %d updated, %d closed", up, cut)
	}

	w.st.set(func(s *settings) { s.invite = "invite-2" })
	if up, cut := w.ep.Refresh(); up != 3 || cut != 1 {
		t.Fatalf("Refresh after an invite change: %d updated, %d closed; want 3, 1 (Viper)", up, cut)
	}
	for _, n := range []string{"mamba", "cobra", "ws"} {
		waitFor(t, n, sess[n], func(p tunnel.Params) bool { return p.Invite == "invite-2" })
	}
	waitEnded(t, "quic", sess["quic"], 5*time.Second)
	if p := w.dial(t, "quic").Params(); p.Invite != "invite-2" || !slices.Equal(p.Routes, newRoutes) {
		t.Fatalf("quic after reconnecting: %+v", p)
	}
}

// A changed tunnel address cannot be applied in place: every session ends,
// and Mamba's client, which would otherwise recover with a new handshake
// on the same socket and keep its old address, ends too.
func TestAddressChangeEndsSessions(t *testing.T) {
	w := newUpdWorld(t)
	names := protocols
	sess := map[string]tunnel.Session{}
	for _, n := range names {
		sess[n] = w.dial(t, n)
	}
	time.Sleep(300 * time.Millisecond)
	w.st.set(func(s *settings) {
		for n, a := range s.addrs {
			s.addrs[n] = a.Next().Next().Next().Next()
		}
	})
	if up, cut := w.ep.Refresh(); up != 0 || cut != 4 {
		t.Fatalf("Refresh: %d updated, %d closed; want 0, 4", up, cut)
	}
	// The server says so to clients that take updates.
	err := waitEnded(t, "mamba", sess["mamba"], 2*time.Second)
	if !errors.Is(err, mamba.ErrServerEnded) {
		t.Errorf("mamba ended with %v, want ErrServerEnded", err)
	}
	for _, n := range []string{"ws", "cobra", "quic"} {
		waitEnded(t, n, sess[n], 50*time.Second)
	}
	for _, n := range names {
		if p := w.dial(t, n).Params(); p.Addresses[0].Addr() != w.st.addrs[n] {
			t.Fatalf("%s after reconnecting: %+v", n, p)
		}
	}
}
