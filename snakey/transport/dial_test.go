package transport

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A device on a network that drops UDP must end up on the WebSocket
// transport, and a device that connects again must replace its old session.
func TestDialFallsBackAndReplacesSession(t *testing.T) {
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
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
				Routes:    []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
			}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    shape.Default,
		Serve:    router.Serve,
	}
	fast, err := ListenFast("127.0.0.1:0", knock, ep, CongestionNone)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(cdn.Handler("/p", ep))
	t.Cleanup(func() { fast.Close(); hs.Close(); dev.Close() })

	// A UDP port where nothing answers stands in for blocked UDP.
	dead, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer dead.Close()

	var mu sync.Mutex
	controlled := map[string]int{}
	d := &tunnel.Dialer{Identity: clientID, ServerPin: serverPin, Shape: shape.Default,
		Control: func(network, _ string, _ syscall.RawConn) error {
			mu.Lock()
			controlled[network[:3]]++
			mu.Unlock()
			return nil
		}}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		if controlled["udp"] == 0 || controlled["tcp"] == 0 {
			t.Errorf("Control saw %v, want both the fast path's UDP and the WebSocket's TCP sockets", controlled)
		}
	}()
	ws := Target{WS: &cdn.Target{URL: "ws" + strings.TrimPrefix(hs.URL, "http") + "/p"}}
	blocked := Target{Fast: &FastTarget{Addr: dead.LocalAddr().String(), Knock: knock}}
	open := Target{Fast: &FastTarget{Addr: fast.Addr().String(), Knock: knock}}

	ctx := context.Background()
	s1, err := Dial(ctx, []Target{blocked, ws}, d, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	if s1.Transport() != "ws" {
		t.Fatalf("got transport %q, want the WebSocket fallback", s1.Transport())
	}
	s1.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, 1))
	if got := recv(t, dev.Out); testkit.Tag(got) != 1 {
		t.Fatal("no traffic on the fallback")
	}

	// The same device now reaches the fast path: the server moves it over.
	s2, err := Dial(ctx, []Target{open, ws}, d, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.Transport() != "quic" {
		t.Fatalf("got transport %q, want quic", s2.Transport())
	}
	// The old session is closed by the server.
	closed := make(chan struct{})
	go func() {
		buf := make([]byte, 2000)
		for {
			if _, err := s1.ReadPacket(buf); err != nil {
				close(closed)
				return
			}
		}
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced session stayed open")
	}
	// Traffic to the device now arrives on the new session.
	deadline := time.Now().Add(5 * time.Second)
	got := make(chan uint32, 1)
	go func() {
		buf := make([]byte, 2000)
		n, err := s2.ReadPacket(buf)
		if err == nil {
			got <- testkit.Tag(buf[:n])
		}
	}()
	for {
		dev.In <- testkit.UDP4(lanHost, clientAddr, 100, 7)
		select {
		case tag := <-got:
			if tag != 7 {
				t.Fatalf("wrong packet on the new session: %d", tag)
			}
			return
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("traffic did not move to the new session")
			}
		}
	}
}

func TestDialWithNoTargets(t *testing.T) {
	if _, err := Dial(context.Background(), nil, &tunnel.Dialer{}, 0); err == nil {
		t.Fatal("Dial with no targets succeeded")
	}
}
