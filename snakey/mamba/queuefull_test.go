package mamba

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// noRoom is the error of a send that found the system's queue full, as
// the net package reports it.
func noRoom() error {
	return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", syscall.ENOBUFS)}
}

// refusingRW stands in for the system's send calls. It takes messages
// and refuses those that refuse names.
type refusingRW struct {
	next batchRW // the real calls, if any
	// asBatch reports a refused message the way sendmmsg does: a call
	// that got some messages out returns their count and no error, and
	// the error comes from the next call, with a count of -1. Otherwise
	// it reports the way plainRW does: the count and the error at once.
	asBatch bool
	refuse  func(msg []byte) error

	mu      sync.Mutex
	took    [][]byte
	refused int
}

func (r *refusingRW) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return r.next.ReadBatch(ms, flags)
}

func (r *refusingRW) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range ms {
		if err := r.refuse(ms[i].Buffers[0]); err != nil {
			if r.asBatch && i > 0 {
				return i, nil
			}
			r.refused++
			if r.asBatch {
				return -1, err
			}
			return i, err
		}
		if r.next != nil {
			if n, err := r.next.WriteBatch(ms[i:i+1], flags); err != nil || n != 1 {
				return i, err
			}
		}
		r.took = append(r.took, bytes.Clone(ms[i].Buffers[0]))
	}
	return len(ms), nil
}

// writeAll is udpSock.write with a limit on its time: a write that
// loses count of what it skipped would go round for ever.
func writeAll(t *testing.T, s *udpSock, pkts [][]byte) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.write(pkts, s.conn.RemoteAddr().(*net.UDPAddr).AddrPort(), local{}) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the write did not return")
		return nil
	}
}

// shortQueueFullFor makes a full queue count as stopped after d.
func shortQueueFullFor(t *testing.T, d time.Duration) {
	old := queueFullFor
	queueFullFor = d
	t.Cleanup(func() { queueFullFor = old })
}

// A datagram that the system has no room for is lost alone: the ones
// before it and after it in the same write go out, in order, and the
// write reports no error. Any other error still ends the write.
func TestSocketDropsWhatTheSystemHasNoRoomFor(t *testing.T) {
	// Ten datagrams, told apart by their first byte. With joined sends
	// they make three messages: 0-4 (the short one ends the run), 5-8
	// and 9.
	sizes := []int{1200, 1200, 1200, 1200, 600, 1200, 1200, 1200, 300, 1200}
	datagrams := func() [][]byte {
		out := make([][]byte, len(sizes))
		for i, n := range sizes {
			out[i] = bytes.Repeat([]byte{byte(i)}, n)
		}
		return out
	}
	join := func(pkts [][]byte, keep func(i int) bool) []byte {
		var b []byte
		for i, p := range pkts {
			if keep(i) {
				b = append(b, p...)
			}
		}
		return b
	}
	for _, c := range []struct {
		name            string
		joined, asBatch bool
		refuse          []int // the datagrams that start a refused message
		lost            []int // the datagrams that must not go out
	}{
		{"one each, plain calls", false, false, []int{3, 7}, []int{3, 7}},
		{"one each, batch calls", false, true, []int{3, 7}, []int{3, 7}},
		{"one each, the first and the last", false, true, []int{0, 9}, []int{0, 9}},
		{"one each, two in a row", false, false, []int{4, 5}, []int{4, 5}},
		{"joined, the middle message", true, true, []int{5}, []int{5, 6, 7, 8}},
		{"joined, the first message", true, true, []int{0}, []int{0, 1, 2, 3, 4}},
		{"joined, the last message", true, false, []int{9}, []int{9}},
		{"joined, every message", true, true, []int{0, 5, 9}, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			rw := &refusingRW{asBatch: c.asBatch, refuse: func(msg []byte) error {
				for _, i := range c.refuse {
					if msg[0] == byte(i) {
						return noRoom()
					}
				}
				return nil
			}}
			s := newSock(conn, true, false)
			s.rw = rw
			s.txOff.Store(c.joined)
			pkts := datagrams()
			if err := writeAll(t, s, pkts); err != nil {
				t.Fatalf("the write reports %v", err)
			}
			want := join(datagrams(), func(i int) bool {
				for _, l := range c.lost {
					if l == i {
						return false
					}
				}
				return true
			})
			if got := bytes.Join(rw.took, nil); !bytes.Equal(got, want) {
				t.Fatalf("%d bytes went out in %d messages, want %d bytes", len(got), len(rw.took), len(want))
			}
			if got := s.refused.Load(); got != uint64(len(c.refuse)) || rw.refused != len(c.refuse) {
				t.Fatalf("%d sends counted as refused, %d refused, want %d", got, rw.refused, len(c.refuse))
			}
		})
	}

	t.Run("another error", func(t *testing.T) {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		gone := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", syscall.ECONNREFUSED)}
		rw := &refusingRW{refuse: func(msg []byte) error {
			if msg[0] == 2 {
				return gone
			}
			return nil
		}}
		s := newSock(conn, true, false)
		s.rw = rw
		if err := writeAll(t, s, datagrams()); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("the write reports %v, want the socket's error", err)
		}
		if len(rw.took) != 2 || s.refused.Load() != 0 {
			t.Fatalf("%d messages went out, %d counted as refused", len(rw.took), s.refused.Load())
		}
	})

	// A queue that stays full is an interface that has stopped: when
	// sends were refused for longer than queueFullFor, never further
	// apart than that, and not one datagram got out, the error is
	// reported, so that the session ends and the client dials again.
	// The clock is the test's own.
	type step struct {
		at   time.Duration // the time of the write
		full bool          // the system has no room
		fail bool          // the write must report the system's error
	}
	sec := time.Second
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{"refused for longer than the limit", []step{
			{0, true, false}, {1 * sec, true, false}, {2 * sec, true, false}, {3 * sec, true, false},
			{3*sec + 1, true, true}, {4 * sec, true, true},
		}},
		{"a datagram got out in between", []step{
			{0, true, false}, {2 * sec, true, false}, {2500 * time.Millisecond, false, false},
			{3500 * time.Millisecond, true, false}, {6 * sec, true, false}, {6*sec + 600*time.Millisecond, true, true},
		}},
		{"two refused keepalives far apart", []step{
			{0, true, false}, {10 * sec, true, false}, {20 * sec, true, false}, {30 * sec, true, false},
		}},
		{"a new run after a quiet time", []step{
			{0, true, false}, {10 * sec, true, false}, {12 * sec, true, false}, {13 * sec, true, false},
			{13*sec + 1, true, true},
		}},
		{"a single flow that tries again more and more slowly", []step{
			{0, true, false}, {200 * time.Millisecond, true, false}, {600 * time.Millisecond, true, false},
			{1400 * time.Millisecond, true, false}, {3 * sec, true, false}, {6200 * time.Millisecond, true, false},
			{12600 * time.Millisecond, true, false},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			full := false
			rw := &refusingRW{refuse: func([]byte) error {
				if full {
					return noRoom()
				}
				return nil
			}}
			s := newSock(conn, true, false)
			s.rw = rw
			var now time.Duration
			s.clock = func() time.Duration { return now }
			for i, st := range c.steps {
				now, full = st.at, st.full
				// A whole batch at once: ten refused sends at one time
				// are no longer than one.
				err := writeAll(t, s, datagrams())
				if st.fail && !errors.Is(err, syscall.ENOBUFS) {
					t.Fatalf("step %d at %v: the write reports %v, want the system's error", i, st.at, err)
				}
				if !st.fail && err != nil {
					t.Fatalf("step %d at %v: the write reports %v", i, st.at, err)
				}
			}
		})
	}
}

// A session lives on when the device's own send queue is full for some
// of its packets: those are lost and the rest arrives. Before, the first
// such packet ended the session.
func TestSessionOutlivesAFullSendQueue(t *testing.T) {
	w := newWorld(t, shape.Off)
	var mu sync.Mutex
	full := false
	sends := 0
	var stuck atomic.Bool // every send is refused
	var rw *refusingRW
	wrapSocket = func(next batchRW) batchRW {
		// Every third send finds no room while full is set.
		rw = &refusingRW{next: next, refuse: func([]byte) error {
			mu.Lock()
			defer mu.Unlock()
			if !full {
				return nil
			}
			if sends++; sends%3 == 0 || stuck.Load() {
				return noRoom()
			}
			return nil
		}}
		return rw
	}
	// A queue that stays full ends the session soon (the last part of
	// the test). The socket copies the limit when it is made.
	shortQueueFullFor(t, 200*time.Millisecond)
	// One datagram per send, so that the test knows what is refused.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	target := w.target()
	target.NoOffload = true
	t.Cleanup(func() { wrapSocket = nil })
	s, err := Dial(ctx, target, &tunnel.Dialer{Shape: w.policy})
	cancel()
	wrapSocket = nil
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	cliDev := testkit.NewDevice(4096)
	defer cliDev.Close()
	ended := make(chan error, 1)
	go func() { ended <- tunnel.Pump(context.Background(), cliDev, s) }()
	send := func(tag uint32) {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 600, tag)
	}
	send(1)
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 1 {
		t.Fatalf("got tag %d before the queue filled", testkit.Tag(got))
	}

	mu.Lock()
	full = true
	mu.Unlock()
	const n = 300
	for i := range n {
		send(uint32(100 + i))
	}
	// Once the session has tried them all, a last packet that is sure
	// to go out marks the end.
	for deadline := time.Now().Add(5 * time.Second); ; {
		mu.Lock()
		tried := sends
		mu.Unlock()
		if tried >= n {
			break
		}
		select {
		case err := <-ended:
			t.Fatalf("the session ended after %d of %d packets: %v", tried, n, err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the session tried to send %d of %d packets", tried, n)
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	full = false
	mu.Unlock()
	send(9999)
	arrived := 0
	for {
		got := recv(t, w.srvDev.Out)
		if testkit.Tag(got) == 9999 {
			break
		}
		arrived++
	}
	rw.mu.Lock()
	refused := rw.refused
	rw.mu.Unlock()
	if refused < n/4 {
		t.Fatalf("only %d of %d sends were refused: the test did not fill the queue", refused, n)
	}
	// Every third send was refused; the session's own keepalives are
	// sends too, so the count is not exact.
	if arrived < n/2 || arrived > n-n/4 {
		t.Fatalf("%d of %d packets arrived, %d sends were refused", arrived, n, refused)
	}
	select {
	case err := <-ended:
		t.Fatalf("the session ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	// And the other way still works.
	w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 200, 7)
	if got := recv(t, cliDev.Out); testkit.Tag(got) != 7 {
		t.Fatalf("got tag %d from the server", testkit.Tag(got))
	}

	// A queue that stays full ends the session, so that the device
	// dials again.
	mu.Lock()
	full = true
	mu.Unlock()
	stuck.Store(true)
	for deadline := time.Now().Add(5 * time.Second); ; {
		select {
		case err := <-ended:
			if !errors.Is(err, syscall.ENOBUFS) {
				t.Fatalf("the session ended with %v, want the system's error", err)
			}
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the session went on although the system took no datagram")
		}
		send(5)
		time.Sleep(5 * time.Millisecond)
	}
}
