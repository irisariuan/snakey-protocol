package mamba

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func serverSessionOf(t *testing.T, w *world) *serverSession {
	t.Helper()
	var ss *serverSession
	waitFor(t, "the client's updates notice", func() bool {
		w.srv.mu.Lock()
		ss = w.srv.byKey[w.cliPub]
		w.srv.mu.Unlock()
		return ss != nil && ss.peerUpdates.Load()
	})
	return ss
}

func withDNS(p tunnel.Params, dns string) tunnel.Params {
	p.DNS = []netip.Addr{netip.MustParseAddr(dns)}
	return p
}

func dnsOf(p tunnel.Params) string {
	if len(p.DNS) != 1 {
		return ""
	}
	return p.DNS[0].String()
}

// An update reaches the client while a rekey's message 2 is being built
// from the parameters read before it: the client keeps the update.
func TestRekeyKeepsNewerUpdate(t *testing.T) {
	w := newWorld(t, shape.Off)
	cs := w.dial(t, nil).(*clientSession)
	ss := serverSessionOf(t, w)
	first := cs.cur.Load()

	newer := withDNS(ss.Params(), "10.99.0.53")
	var once sync.Once
	hook := func() {
		once.Do(func() {
			if !ss.Update(newer) {
				t.Error("update refused")
				return
			}
			// The client takes it before message 2 is built.
			deadline := time.Now().Add(3 * time.Second)
			for cs.lastRev.Load() < 1 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
		})
	}
	w.lookupHook.Store(&hook)
	cs.mu.Lock()
	cs.rekey = 0 // rekey at the next tick
	cs.mu.Unlock()
	waitFor(t, "the rekey", func() bool { return cs.cur.Load() != first })
	if got := dnsOf(cs.Params()); got != "10.99.0.53" {
		t.Fatalf("client went back to older parameters: DNS %s", got)
	}
}

// After the server restarts, its new session numbers updates from 1
// again; a client that took updates before still takes them.
func TestUpdatesAfterServerRestart(t *testing.T) {
	w := newWorld(t, shape.Off)
	unansweredAfter = 500 * time.Millisecond
	cs := w.dial(t, nil).(*clientSession)
	unansweredAfter = UnansweredAfter
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, cs)
	defer cliDev.Close()

	ss := serverSessionOf(t, w)
	if !ss.Update(withDNS(ss.Params(), "10.99.0.53")) {
		t.Fatal("update refused")
	}
	waitFor(t, "the first update", func() bool { return dnsOf(cs.Params()) == "10.99.0.53" })

	addr := w.srv.Addr().String()
	ss.noBye.Store(true) // as if killed
	w.srv.Close()
	srv, err := w.listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	first := cs.cur.Load()
	// Packets go unanswered until the client handshakes with the new
	// server on the same session.
	deadline := time.Now().Add(10 * time.Second)
	for cs.cur.Load() == first {
		if time.Now().After(deadline) {
			t.Fatal("no recovery")
		}
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, 2)
		time.Sleep(100 * time.Millisecond)
	}
	ss2 := serverSessionOf(t, w)
	if !ss2.Update(withDNS(ss2.Params(), "10.99.0.54")) {
		t.Fatal("update refused")
	}
	waitFor(t, "the new server's update", func() bool { return dnsOf(cs.Params()) == "10.99.0.54" })
}

// Message 2's new fields are invisible to clients from before them, and
// a server from before them sends none (the client then behaves as it
// always did).
func TestMsg2FieldsCompatible(t *testing.T) {
	p := tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)}, MTU: 1400, Passthrough: true}
	rev := uint64(7)
	b, err := json.Marshal(msg2Params{Params: p, MambaSession: "00112233", MambaRev: &rev})
	if err != nil {
		t.Fatal(err)
	}
	var old tunnel.Params
	if err := json.Unmarshal(b, &old); err != nil || !tunnel.Equal(old, p) || !old.Passthrough {
		t.Fatalf("old client reads %+v, %v", old, err)
	}
	b, _ = json.Marshal(p)
	var m msg2Params
	if err := json.Unmarshal(b, &m); err != nil || m.MambaSession != "" || m.MambaRev != nil {
		t.Fatalf("from an old server: %+v, %v", m, err)
	}
}

// A rekey's message 2 carries update 1's parameters (the server read them
// after update 1); a copy of update 1 that arrives after it must not undo
// them.
func TestLateUpdateCopyAfterRekey(t *testing.T) {
	w := newWorld(t, shape.Off)
	cs := w.dial(t, nil).(*clientSession)
	ss := serverSessionOf(t, w)
	first := cs.cur.Load()
	current := ss.Params()
	old := withDNS(current, "10.99.0.53")
	// As if update 1 (old) was made and the parameters changed again
	// before any copy of it reached the client.
	ss.rev.Store(1)
	cs.mu.Lock()
	cs.rekey = 0
	cs.mu.Unlock()
	waitFor(t, "the rekey", func() bool { return cs.cur.Load() != first })
	if got := cs.lastRev.Load(); got != 1 {
		t.Fatalf("client's last update %d after a message 2 that carries update 1", got)
	}
	old.Passthrough, old.Updates = true, true
	body, _ := json.Marshal(old)
	cs.fromServer(updateMessage(1, body))
	if got := dnsOf(cs.Params()); got != dnsOf(current) {
		t.Fatalf("late copy of update 1 undid message 2: DNS %s", got)
	}
}

// A server that named its updates is replaced by an older build, which
// sends no name and numbers from 1 again: the client takes its updates.
func TestUpdatesAfterRestartOnOlderBuild(t *testing.T) {
	w := newWorld(t, shape.Off)
	unansweredAfter = 500 * time.Millisecond
	cs := w.dial(t, nil).(*clientSession)
	unansweredAfter = UnansweredAfter
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, cs)
	defer cliDev.Close()

	ss := serverSessionOf(t, w)
	if !ss.Update(withDNS(ss.Params(), "10.99.0.53")) {
		t.Fatal("update refused")
	}
	waitFor(t, "the first update", func() bool { return dnsOf(cs.Params()) == "10.99.0.53" })

	legacyMsg2.Store(true)
	defer legacyMsg2.Store(false)
	addr := w.srv.Addr().String()
	ss.noBye.Store(true)
	w.srv.Close()
	srv, err := w.listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	first := cs.cur.Load()
	deadline := time.Now().Add(10 * time.Second)
	for cs.cur.Load() == first {
		if time.Now().After(deadline) {
			t.Fatal("no recovery")
		}
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, 2)
		time.Sleep(100 * time.Millisecond)
	}
	if cs.prev.Load() != nil {
		t.Error("client kept the old server session's keys")
	}
	ss2 := serverSessionOf(t, w)
	if !ss2.Update(withDNS(ss2.Params(), "10.99.0.54")) {
		t.Fatal("update refused")
	}
	waitFor(t, "the older build's update", func() bool { return dnsOf(cs.Params()) == "10.99.0.54" })
}

// The session ends (and made one more update) while a handshake of the
// same device is between reading it and answering: the session that
// replaces it numbers its updates above that one.
func TestReplacingSessionNumbersAbove(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.dial(t, nil)
	old := serverSessionOf(t, w)
	var once sync.Once
	hook := func() {
		once.Do(func() {
			old.rev.Add(1)
			w.srv.remove(old)
		})
	}
	w.lookupHook.Store(&hook)
	w.dial(t, nil)
	w.srv.mu.Lock()
	ss := w.srv.byKey[w.cliPub]
	w.srv.mu.Unlock()
	if ss == nil || ss == old {
		t.Fatal("no replacing session")
	}
	if ss.sid != old.sid {
		t.Fatalf("replacing session has another numbering")
	}
	if got, want := ss.rev.Load(), old.rev.Load(); got < want {
		t.Fatalf("replacing session numbers from %d, the old one reached %d", got, want)
	}
}

// A closed session numbers no more updates.
func TestClosedSessionNumbersNoUpdate(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.dial(t, nil)
	ss := serverSessionOf(t, w)
	rev := ss.rev.Load()
	ss.Close()
	if ss.Update(withDNS(ss.Params(), "10.99.0.53")) || ss.rev.Load() != rev {
		t.Fatal("closed session took an update")
	}
}
