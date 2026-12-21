package transport

import (
	"context"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// ListenFastWith runs Control for the server's socket before it is
// bound, and the server works on it.
func TestListenFastWithCallsControl(t *testing.T) {
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, _ := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	knock, _ := auth.NewKnockKey()
	dev := testkit.NewDevice(64)
	router := tunnel.NewRouter(dev, nil)
	go router.Run()
	ep := &tunnel.Endpoint{
		Identity: serverID,
		Allow:    allow,
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)}, Routes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    shape.Off,
		Serve:    router.Serve,
	}
	var mu sync.Mutex
	var seen []string
	fast, err := ListenFastWith("127.0.0.1:0", knock, ep, CongestionNone, FastOptions{
		Control: func(network, _ string, _ syscall.RawConn) error {
			mu.Lock()
			seen = append(seen, network)
			mu.Unlock()
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fast.Close(); dev.Close() })
	mu.Lock()
	if len(seen) != 1 || seen[0] != "udp4" {
		t.Errorf("Control saw %v, want the one udp4 socket", seen)
	}
	mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := &tunnel.Dialer{Identity: clientID, ServerPin: serverPin, Shape: shape.Off}
	s, err := Dial(ctx, []Target{{Fast: &FastTarget{Addr: fast.Addr().String(), Knock: knock}}}, d, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, 3))
	if got := recv(t, dev.Out); testkit.Tag(got) != 3 {
		t.Fatal("no traffic through the server")
	}

	// A failing Control stops the server from starting.
	if f, err := ListenFastWith("127.0.0.1:0", knock, ep, CongestionNone, FastOptions{
		Control: func(string, string, syscall.RawConn) error { return syscall.EPERM }}); err == nil {
		f.Close()
		t.Fatal("ListenFastWith succeeded although Control failed")
	}
}
