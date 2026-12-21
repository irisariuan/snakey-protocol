package mamba

import (
	"net"
	"sync"
	"syscall"
	"testing"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// Control runs for every socket the server opens, before it is bound,
// and the server works on those sockets.
func TestListenCallsControlForEachSocket(t *testing.T) {
	w := newWorld(t, shape.Off)
	var mu sync.Mutex
	seen := map[string]int{}
	w.control = func(network, _ string, _ syscall.RawConn) error {
		mu.Lock()
		seen[network]++
		mu.Unlock()
		return nil
	}
	w.srv.Close()
	srv, err := w.listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	s := w.dial(t, nil)
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, 7))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 7 {
		t.Fatal("no traffic through the server")
	}
	mu.Lock()
	if seen["udp4"] != 1 || len(seen) != 1 {
		t.Errorf("Control saw %v, want one udp4 socket", seen)
	}
	mu.Unlock()

	// A bare port opens one socket per IP version: each is controlled.
	clear(seen)
	both, err := w.listen(":0")
	if err != nil {
		t.Fatal(err)
	}
	defer both.Close()
	mu.Lock()
	defer mu.Unlock()
	if seen["udp4"] != 1 || seen["udp6"] > 1 || len(both.socks) != 1+seen["udp6"] {
		t.Errorf("Control saw %v for %d sockets, want each socket once", seen, len(both.socks))
	}
}

// A failing Control stops Listen.
func TestListenStopsWhenControlFails(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.control = func(string, string, syscall.RawConn) error { return syscall.EPERM }
	if srv, err := w.listen("127.0.0.1:0"); err == nil {
		srv.Close()
		t.Fatal("Listen succeeded although Control failed")
	}
}

// Control refusing only the IPv6 socket of a bare port stops Listen,
// instead of leaving a server that quietly serves IPv4 only.
func TestListenReportsControlFailingForIPv6(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Skip("no IPv6 here:", err)
	}
	probe.Close()
	w := newWorld(t, shape.Off)
	w.control = func(network, _ string, _ syscall.RawConn) error {
		if network == "udp6" {
			return syscall.EPERM
		}
		return nil
	}
	srv, err := w.listen(":0")
	if err == nil {
		srv.Close()
		t.Fatal("Listen succeeded although Control refused the IPv6 socket")
	}
}
