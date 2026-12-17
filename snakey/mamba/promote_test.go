package mamba

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// TestPromoteNeverLeavesNoSendKeys: while the client's first packet
// switches a new session to its keys, a sender on another goroutine must
// always find keys to send with. Before the fix, accepted cleared pend
// before it stored cur, and a sender in between sent nothing.
func TestPromoteNeverLeavesNoSendKeys(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("needs two cores to race")
	}
	next, alt := testKeys(t)
	const rounds = 20000
	var misses atomic.Int64
	for i := 0; i < rounds; i++ {
		ss := &serverSession{}
		ss.pend.Store(&pendingKeys{next: next, alt: alt})
		var start, wg sync.WaitGroup
		start.Add(1)
		wg.Add(2)
		go func() {
			defer wg.Done()
			start.Wait()
			ss.accepted(next, 1)
		}()
		go func() {
			defer wg.Done()
			start.Wait()
			for j := 0; j < 64; j++ {
				if k, _ := ss.sendKeys(); k == nil {
					misses.Add(1)
					return
				}
			}
		}()
		start.Done()
		wg.Wait()
		if k, a := ss.sendKeys(); k != next || a != nil {
			t.Fatalf("round %d: after the switch sendKeys = %p, %p; want next, nil", i, k, a)
		}
	}
	if n := misses.Load(); n > 0 {
		t.Fatalf("%d of %d rounds: a sender found no keys while the session switched", n, rounds)
	}
}

// TestPromoteKeepsNewerHandshake: a handshake that replaced pend after k
// became current (so k is the new pend's alt) must not be wiped out by
// the next packet under k, or the client's switch to the newest keys
// would find them gone.
func TestPromoteKeepsNewerHandshake(t *testing.T) {
	k, k3 := testKeys(t)
	ss := &serverSession{}
	ss.cur.Store(k)
	p := &pendingKeys{next: k3, alt: k}
	ss.pend.Store(p)
	ss.accepted(k, 1)
	if ss.pend.Load() != p {
		t.Fatal("a packet under the current keys cleared the newer handshake's keys")
	}
	if ss.cur.Load() != k || ss.old.Load() != nil {
		t.Fatal("a packet under the current keys changed cur or old")
	}
	ss.accepted(k3, 2)
	if ss.cur.Load() != k3 || ss.old.Load() != k || ss.pend.Load() != nil {
		t.Fatal("the client's switch to the newest keys did not promote them")
	}
}

// Promoting keys counts the update their message 2 carried as confirmed;
// a packet under the keys already in use confirms nothing.
func TestPromoteAcksCarriedUpdate(t *testing.T) {
	k1, k2 := testKeys(t)
	k1.rev, k2.rev = 2, 3
	ss := &serverSession{}
	ss.pend.Store(&pendingKeys{next: k2, alt: k1})
	ss.accepted(k1, 1) // the client took the older try
	if ss.cur.Load() != k1 || ss.acked.Load() != 2 {
		t.Fatalf("alt promotion: acked %d, want 2", ss.acked.Load())
	}
	k3, _ := testKeys(t)
	k3.rev = 5
	p := &pendingKeys{next: k3, alt: k1}
	ss.pend.Store(p)
	ss.accepted(k1, 2) // a packet under cur
	ss.promote(p, k1)
	if ss.acked.Load() != 2 || ss.pend.Load() != p {
		t.Fatal("a packet under the current keys acked or cleared pend")
	}
	ss.accepted(k3, 3)
	if ss.acked.Load() != 5 {
		t.Fatalf("next promotion: acked %d, want 5", ss.acked.Load())
	}
}
