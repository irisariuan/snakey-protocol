package mamba

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// An update made while a handshake of the same session is between reading
// the device's parameters and answering: the session must keep the
// update's parameters, not go back to the ones the handshake read.
func TestHandshakeKeepsNewerUpdate(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.dial(t, nil)
	var ss *serverSession
	waitFor(t, "the client's updates notice", func() bool {
		w.srv.mu.Lock()
		ss = w.srv.byKey[w.cliPub]
		w.srv.mu.Unlock()
		return ss != nil && ss.peerUpdates.Load()
	})
	newer := ss.Params()
	newer.DNS = []netip.Addr{netip.MustParseAddr("10.99.0.53")}
	var once sync.Once
	hook := func() {
		once.Do(func() {
			if !ss.Update(newer) {
				t.Error("update refused")
			}
		})
	}
	w.lookupHook.Store(&hook)
	// A second dial with the same key is a handshake of the running
	// session; its lookup (the hook) runs the update in between.
	w.dial(t, testkit.UDP4(clientAddr, lanHost, 100, 3))
	recv(t, w.srvDev.Out)
	w.srv.mu.Lock()
	same := w.srv.byKey[w.cliPub] == ss
	w.srv.mu.Unlock()
	if !same {
		t.Fatal("the second dial started a new session")
	}
	if got := ss.Params().DNS; len(got) != 1 || got[0] != newer.DNS[0] {
		t.Fatalf("session parameters went back to the older ones: DNS %v", got)
	}
}
