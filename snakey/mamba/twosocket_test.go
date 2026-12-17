package mamba

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// A server on a bare port reads two sockets (udp4 and udp6), each on its
// own goroutine, and one session's packets can arrive on either: a client
// that moves between IPv4 and IPv6, or someone who replays its packets to
// the other socket. Both goroutines then check and move the same replay
// window. Every packet must still be taken at most once (go test -race
// also flags the unguarded window).
func TestReplayWindowAcrossSockets(t *testing.T) {
	w := newWorld(t, shape.Off)
	srv := w.srv
	// A second socket read by its own goroutine, as Listen makes for a
	// bare port (udp4 + udp6). Both are IPv4 here so the test runs on
	// machines without IPv6; the server code is the same.
	c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sock2 := newSock(c2, false, true)
	srv.socks = append(srv.socks, sock2)
	go srv.readLoop(sock2)
	s := w.dial(t, nil).(*clientSession)
	k := s.cur.Load()

	// Two senders, both "the client" (they hold its keys), one per
	// server socket: the session's packets arrive on both at once.
	var conns []*net.UDPConn
	for _, sock := range srv.socks {
		c, err := net.DialUDP("udp4", nil, sock.conn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}

	const n = 2000
	pkts := make([][]byte, n)
	for i := range pkts {
		ctr := atomic.AddUint64(&k.sendCtr, 1) - 1
		pkts[i] = k.seal(nil, ctr, testkit.UDP4(clientAddr, lanHost, 64, uint32(i+1)))
	}

	seen := make(map[uint32]int)
	var mu sync.Mutex
	stop := make(chan struct{})
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for {
			select {
			case p := <-w.srvDev.Out:
				mu.Lock()
				seen[testkit.Tag(p)]++
				mu.Unlock()
			case <-stop:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i, p := range pkts {
				c.Write(p)
				if i%64 == 63 {
					time.Sleep(time.Millisecond) // stay inside the socket buffers
				}
			}
		}()
	}
	wg.Wait()
	time.Sleep(300 * time.Millisecond)
	close(stop)
	<-collected

	mu.Lock()
	defer mu.Unlock()
	if len(seen) < n/2 {
		t.Fatalf("only %d of %d packets arrived", len(seen), n)
	}
	for tag, c := range seen {
		if c > 1 {
			t.Errorf("packet %d taken %d times", tag, c)
		}
	}
}

// The window's check-and-mark is one step: of two goroutines that both
// opened the same packet, exactly one keeps it.
func TestWindowKeepIsAtomic(t *testing.T) {
	var k keys
	const n = 20000
	var taken [n]atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range uint64(n) {
				if k.keep(i) {
					taken[i].Add(1)
				}
			}
		}()
	}
	wg.Wait()
	for i := range taken {
		if c := taken[i].Load(); c > 1 {
			t.Fatalf("counter %d kept %d times", i, c)
		}
	}
}
