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
