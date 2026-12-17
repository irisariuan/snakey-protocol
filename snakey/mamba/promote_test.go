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
