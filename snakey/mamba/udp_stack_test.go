package mamba

import (
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// TestPlainReadsKeepStacksIntact reads through plainRW while the garbage
// collector moves goroutine stacks, and checks that nothing writes into a
// stack behind the program's back.
//
// Go 1.26.0 and 1.26.1 on Windows hand WSARecvFrom a stack variable as the
// address length (internal/poll ReadFrom, ReadFromInet4/6). Windows writes
// that length when a pending read completes, and the stack may have moved
// by then, so the write (16 for IPv4) lands in whatever now uses the old
// stack memory. Mamba crashed with 0xc0000005 or echoed wrong bytes. Go
// 1.26.2 moved the length to the heap. Microsoft's WSARecvFrom page says
// lpFrom and lpFromlen must not be on the stack for overlapped sockets.
func TestPlainReadsKeepStacksIntact(t *testing.T) {
	const readers = 16
	// The bug lived only in Windows; elsewhere a short run is enough.
	dur := 2 * time.Second
	if runtime.GOOS != "windows" || testing.Short() {
		dur = 300 * time.Millisecond
	}
	stop := make(chan struct{})
	var bad atomic.Int64
	var reads atomic.Int64
	var wg sync.WaitGroup
	// Stops every goroutine, also when setup fails half way.
	var once sync.Once
	shutdown := func() { once.Do(func() { close(stop); wg.Wait() }) }
	defer shutdown()

	// Moves stacks: a collection shrinks the stacks of parked goroutines
	// that use little of them, which copies them elsewhere.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			runtime.GC()
			time.Sleep(time.Millisecond)
		}
	}()

	// Victims sit in deep frames that hold known patterns, on stacks the
	// runtime takes from memory that moved stacks gave back.
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !guarded(16, func() { time.Sleep(time.Millisecond) }) {
					bad.Add(1)
				}
			}
		}()
	}

	for range readers {
		rc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		sc, err := net.DialUDP("udp4", nil, rc.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()

		// The sender waits a little before each datagram, so most reads
		// are pending (and their goroutine parked) when data arrives.
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := make([]byte, 64)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				for j := range msg {
					msg[j] = byte(i + j)
				}
				sc.Write(msg)
				time.Sleep(200 * time.Microsecond)
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			rw := plainRW{rc}
			ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 2048)}}}
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Grow the stack, then read from a shallow frame: the
				// collector finds the stack mostly unused while the
				// read is parked and moves it to a smaller one.
				if !guarded(32, nil) {
					bad.Add(1)
				}
				rc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, err := rw.ReadBatch(ms, 0)
				if err != nil || n != 1 {
					continue // a timeout; the collector still ran
				}
				if !wellFormed(ms[0].Buffers[0][:ms[0].N]) {
					bad.Add(1)
				}
				reads.Add(1)
			}
		}()
	}

	time.Sleep(dur)
	shutdown()
	if n := bad.Load(); n > 0 {
		t.Fatalf("%d of %d reads found a stack changed under them", n, reads.Load())
	}
	if n := reads.Load(); n < readers {
		t.Fatalf("only %d datagrams read; the test proved nothing", n)
	}
}

// guarded calls itself depth frames deep, each frame holding a known
// pattern, runs bottom (if set) in the deepest frame, and reports whether
// every pattern is still intact.
//
//go:noinline
func guarded(depth int, bottom func()) bool {
	var guard [32]uint64
	for i := range guard {
		guard[i] = 0x5a5a5a5a5a5a5a5a ^ uint64(i*depth)
	}
	ok := true
	if depth > 0 {
		ok = guarded(depth-1, bottom)
	} else if bottom != nil {
		bottom()
	}
	for i := range guard {
		if guard[i] != 0x5a5a5a5a5a5a5a5a^uint64(i*depth) {
			ok = false
		}
	}
	return ok
}

// wellFormed reports whether b is a datagram the sender wrote: 64 bytes
// counting up from the first.
func wellFormed(b []byte) bool {
	if len(b) != 64 {
		return false
	}
	for j := 1; j < len(b); j++ {
		if b[j] != b[0]+byte(j) {
			return false
		}
	}
	return true
}
