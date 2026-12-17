package mamba

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// A datagram from the server that arrives twice is taken once, and the
// copy shows in the client's count of dropped datagrams. Copies come
// back to back (so many pairs come out of one read, where the copy opens
// fine and only the mark in the replay window tells it from the first)
// and again after the first was taken (the window refuses the copy
// before it is opened, and it falls to the slow path).
func TestClientCountsDuplicateDatagrams(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil).(*clientSession)
	k, write := fromServer(t, w, s)
	taken := make(map[uint32]int)
	buf := make([]byte, 2048)
	take := func(want int) {
		t.Helper()
		for len(taken) < want {
			got := make(chan int, 1)
			go func() {
				n, _ := s.ReadPacket(buf)
				got <- n
			}()
			select {
			case n := <-got:
				if n > 0 {
					taken[testkit.Tag(buf[:n])]++
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%d of %d packets arrived", len(taken), want)
			}
		}
	}

	const n = 512
	before := s.Dropped()
	var late [][]byte
	for i := range n {
		ctr := atomic.AddUint64(&k.sendCtr, 1) - 1
		pkt := k.seal(nil, ctr, testkit.UDP4(lanHost, clientAddr, 64, uint32(i+1)))
		if i%2 == 0 {
			write(pkt)
			write(pkt)
		} else {
			write(pkt)
			late = append(late, pkt)
		}
		if i%32 == 31 {
			// Stay inside the socket buffer, then send the late copies
			// of packets the client has taken by now.
			take(i + 1)
			for _, p := range late {
				write(p)
			}
			late = late[:0]
		}
	}
	// Every copy is read by now or soon: wait for the count, not a fixed
	// time.
	if got := waitDropped(s, before+n) - before; got != n {
		t.Errorf("dropped = %d, want %d: one for each copy", got, n)
	}
	select {
	case p := <-s.in:
		t.Errorf("packet %d arrived a second time", testkit.Tag(*p))
	case <-time.After(50 * time.Millisecond):
	}
	for tag, times := range taken {
		if times != 1 {
			t.Errorf("packet %d taken %d times", tag, times)
		}
	}
}

// A copy that comes while the client waits for the answer to a rekey is
// tried as that answer too: it is still counted once it fails as one.
func TestClientCountsCopiesDuringRekey(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil).(*clientSession)
	k, write := fromServer(t, w, s)
	const n = 16
	var pkts [][]byte
	for i := range n {
		ctr := atomic.AddUint64(&k.sendCtr, 1) - 1
		p := k.seal(nil, ctr, testkit.UDP4(lanHost, clientAddr, 64, uint32(i+1)))
		pkts = append(pkts, p)
		write(p)
		select {
		case bp := <-s.in:
			if got := testkit.Tag(*bp); got != uint32(i+1) {
				t.Fatalf("got packet %d, want %d", got, i+1)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("packet %d never arrived", i+1)
		}
	}
	// A rekey that waits for its answer (message 1 is never sent, so
	// none comes; the client's timers leave a fresh one alone).
	hs, _, _, err := s.newInit(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.pending, s.pendAt = hs, time.Now()
	s.mu.Unlock()
	before := s.Dropped()
	for _, p := range pkts {
		write(p)
	}
	if got := waitDropped(s, before+n) - before; got != n {
		t.Errorf("dropped = %d, want %d: one for each copy", got, n)
	}
	s.mu.Lock()
	still := s.pending == hs
	s.mu.Unlock()
	if !still {
		t.Error("a copy ended the rekey")
	}
}

// fromServer returns the server's keys for session s, once the client
// confirmed them, and a function that sends a datagram to the client from
// the server's socket.
func fromServer(t *testing.T, w *world, s *clientSession) (*keys, func([]byte)) {
	t.Helper()
	var k *keys
	deadline := time.Now().Add(5 * time.Second)
	for k == nil {
		w.srv.mu.Lock()
		if ss := w.srv.byKey[w.cliPub]; ss != nil && ss.pend.Load() == nil {
			k = ss.cur.Load()
		}
		w.srv.mu.Unlock()
		if k == nil {
			if time.Now().After(deadline) {
				t.Fatal("the server never took the client's keys")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	srvConn := w.srv.socks[0].conn
	to := s.conn.LocalAddr().(*net.UDPAddr)
	return k, func(pkt []byte) {
		t.Helper()
		if _, err := srvConn.WriteToUDP(pkt, to); err != nil {
			t.Fatal(err)
		}
	}
}

// waitDropped waits until s counts want dropped datagrams, or 5 s, and
// returns the count: the copies are read soon, but not at a fixed time.
func waitDropped(s *clientSession, want uint64) uint64 {
	deadline := time.Now().Add(5 * time.Second)
	for s.Dropped() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return s.Dropped()
}

// Two copies of a datagram in one read: the copy opens fine and only the
// mark in the replay window tells it from the first. Built by hand, so the
// pair always reaches the client in one batch.
func TestClientCountsCopyInOneRead(t *testing.T) {
	send, recv := rawKeys(t)
	s := &clientSession{
		slots: make([]rxSlot, 2),
		in:    make(chan *[]byte, 4),
		done:  make(chan struct{}),
	}
	s.cur.Store(recv)
	p := send.seal(nil, 0, testkit.UDP4(lanHost, clientAddr, 64, 7))
	s.receiveBatch([][]byte{p, append([]byte(nil), p...)})
	if got := s.Dropped(); got != 1 {
		t.Errorf("dropped = %d, want 1", got)
	}
	if got := len(s.in); got != 1 {
		t.Errorf("%d packets taken, want 1", got)
	}
}
