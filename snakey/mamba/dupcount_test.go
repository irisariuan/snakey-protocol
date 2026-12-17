package mamba

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// A datagram that arrives twice is taken once, and the copy shows in the
// server's count of dropped packets: also when both copies come out of
// the socket in one read, where the copy opens fine and only the mark in
// the replay window tells it from the first.
func TestDuplicateDatagramsAreCounted(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil).(*clientSession)
	k := s.cur.Load()
	// The copies come from a socket of their own, which holds the
	// client's keys: to the server the client has moved to a new port
	// (its first datagram roams the session), which changes nothing in
	// what is counted.
	c, err := net.DialUDP("udp4", nil, w.srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	const n = 512
	before := w.srv.Dropped()
	taken := make(map[uint32]int)
	for i := range n {
		ctr := atomic.AddUint64(&k.sendCtr, 1) - 1
		pkt := k.seal(nil, ctr, testkit.UDP4(clientAddr, lanHost, 64, uint32(i+1)))
		// Back to back, so that most pairs are read together.
		for range 2 {
			if _, err := c.Write(pkt); err != nil {
				t.Fatal(err)
			}
		}
		if i%32 == 31 {
			// Stay inside the socket buffer and the session's queue.
			for len(taken) < i+1 {
				select {
				case p := <-w.srvDev.Out:
					taken[testkit.Tag(p)]++
				case <-time.After(5 * time.Second):
					t.Fatalf("%d of %d packets arrived", len(taken), i+1)
				}
			}
		}
	}
	// Every datagram is read by now or soon: wait for the count, not a
	// fixed time.
	deadline := time.Now().Add(5 * time.Second)
	for w.srv.Dropped()-before < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := w.srv.Dropped() - before; got != n {
		t.Errorf("dropped = %d, want %d: one for each copy", got, n)
	}
	select {
	case p := <-w.srvDev.Out:
		t.Errorf("packet %d arrived a second time", testkit.Tag(p))
	case <-time.After(50 * time.Millisecond):
	}
	for tag, times := range taken {
		if times != 1 {
			t.Errorf("packet %d taken %d times", tag, times)
		}
	}
}
