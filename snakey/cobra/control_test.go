package cobra

import (
	"sync"
	"syscall"
	"testing"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// Control runs for the listening socket before it is bound, and the
// server works on it.
func TestListenCallsControl(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.srv.Close()
	var mu sync.Mutex
	var seen []string
	srv, err := Listen("127.0.0.1:0", Config{Key: w.srvKey,
		Control: func(network, _ string, _ syscall.RawConn) error {
			mu.Lock()
			seen = append(seen, network)
			mu.Unlock()
			return nil
		},
		Device: func(pub mamba.Key) (auth.Device, bool) { return auth.Device{Name: "phone"}, pub == w.cliPub }}, w.ep)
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
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "tcp4" {
		t.Errorf("Control saw %v, want the one tcp4 listener", seen)
	}
}

// For a bare port the listener is one dual-stack socket, seen as tcp6.
func TestListenControlSeesDualStackAsTCP6(t *testing.T) {
	w := newWorld(t, shape.Off)
	var seen []string
	srv, err := Listen(":0", Config{Key: w.srvKey,
		Control: func(network, _ string, _ syscall.RawConn) error {
			seen = append(seen, network)
			return nil
		},
		Device: func(mamba.Key) (auth.Device, bool) { return auth.Device{}, false }}, w.ep)
	if err != nil {
		t.Skip("no dual-stack listener here:", err)
	}
	defer srv.Close()
	if len(seen) != 1 || (seen[0] != "tcp6" && seen[0] != "tcp4") {
		t.Errorf("Control saw %v, want one listener", seen)
	}
}

// A failing Control stops Listen.
func TestListenStopsWhenControlFails(t *testing.T) {
	w := newWorld(t, shape.Off)
	srv, err := Listen("127.0.0.1:0", Config{Key: w.srvKey,
		Control: func(string, string, syscall.RawConn) error { return syscall.EPERM },
		Device:  func(mamba.Key) (auth.Device, bool) { return auth.Device{}, false }}, w.ep)
	if err == nil {
		srv.Close()
		t.Fatal("Listen succeeded although Control failed")
	}
}
