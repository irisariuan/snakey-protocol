package mamba

import (
	"crypto/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/flynn/noise"
)

// benchPair returns two ends of one session: what a seals, b opens, and
// the other way round.
func benchPair(tb testing.TB) (a, b *keys) {
	var k1, k2 [32]byte
	rand.Read(k1[:])
	rand.Read(k2[:])
	c := noise.CipherChaChaPoly
	a = &keys{send: c.Cipher(k1), recv: c.Cipher(k2)}
	b = &keys{send: c.Cipher(k2), recv: c.Cipher(k1)}
	return a, b
}

func benchPlain(n, size int) [][]byte {
	pts := make([][]byte, n)
	for i := range pts {
		pts[i] = make([]byte, size)
		rand.Read(pts[i])
		pts[i][0] = 0x45
		pts[i][2], pts[i][3] = byte(size>>8), byte(size)
	}
	return pts
}

// BenchmarkBothWays measures one end of a session that sends and
// receives at once on two threads, packet by packet, as sessions do that
// are driven without batches or with batches of one: the sender takes a
// counter from the keys for each packet, the receiver locks and moves the
// keys' replay window for each packet. ns/op is one received packet;
// Msent/s is what the sender managed meanwhile.
func BenchmarkBothWays(b *testing.B) {
	for _, size := range []int{100, 1400} {
		b.Run(map[int]string{100: "small", 1400: "full"}[size], func(b *testing.B) {
			a, peer := benchPair(b)
			const ring = 1024
			pts := benchPlain(ring, size)
			in := make([][]byte, ring)
			for x := range in {
				in[x] = peer.seal(nil, uint64(x), pts[x])
			}
			stop := make(chan struct{})
			var sent atomic.Uint64
			done := make(chan struct{})
			go func() {
				runtime.LockOSThread()
				defer close(done)
				out := make([]byte, 0, 2048)
				for i := 0; ; i++ {
					if i&63 == 0 {
						select {
						case <-stop:
							sent.Store(uint64(i))
							return
						default:
						}
					}
					out = a.seal(out[:0], atomic.AddUint64(&a.sendCtr, 1)-1, pts[i&(ring-1)])
				}
			}()
			// Stops the sender also when b.Fatal ends the benchmark early.
			finish := sync.OnceFunc(func() { close(stop); <-done })
			defer finish()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			out := make([]byte, 0, 2048)
			for i := 0; b.Loop(); i++ {
				j := i & (ring - 1)
				if j == 0 {
					// The same 1024 packets again.
					a.win.Lock()
					a.window = window{}
					a.seen.Store(0)
					a.win.Unlock()
				}
				_, n, ok := a.open(out[:0], in[j])
				if !ok || !a.keep(n) {
					b.Fatal("not opened")
				}
			}
			b.StopTimer()
			finish()
			b.ReportMetric(float64(sent.Load())/b.Elapsed().Seconds()/1e6, "Msent/s")
		})
	}
}

// BenchmarkBothWaysBatch is the same end of a session on the batch path,
// through sealBatch and openBatch themselves: one counter step per 64
// sent packets, and the window locked once per pass over 64 received
// ones. ns/pkt is one received packet.
func BenchmarkBothWaysBatch(b *testing.B) {
	for _, size := range []int{100, 1400} {
		b.Run(map[int]string{100: "small", 1400: "full"}[size], func(b *testing.B) {
			a, peer := benchPair(b)
			const ring, batch = 1024, 64
			pts := benchPlain(ring, size)
			in := make([][]byte, ring)
			for x := range in {
				in[x] = peer.seal(nil, uint64(x), pts[x])
			}
			stop := make(chan struct{})
			var sent atomic.Uint64
			done := make(chan struct{})
			go func() {
				defer close(done)
				outs := make([]*[]byte, batch)
				for i := 0; ; i += batch {
					select {
					case <-stop:
						sent.Store(uint64(i))
						return
					default:
					}
					j := i & (ring - 1)
					sealBatch(a, pts[j:j+batch], outs, nil)
					for _, bp := range outs {
						bufs.Put(bp)
					}
				}
			}()
			// Stops the sender also when b.Fatal ends the benchmark early.
			finish := sync.OnceFunc(func() { close(stop); <-done })
			defer finish()
			slots := make([]rxSlot, batch)
			for i := 0; b.Loop(); i++ {
				j := (i * batch) & (ring - 1)
				if j == 0 {
					a.win.Lock()
					a.window = window{}
					a.seen.Store(0)
					a.win.Unlock()
				}
				for x := range slots {
					slots[x].k = a
				}
				openBatch(in[j:j+batch], slots)
				for x := range slots {
					if !slots[x].ok {
						b.Fatal("not opened")
					}
					bufs.Put(slots[x].bp)
				}
			}
			b.StopTimer()
			finish()
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/batch, "ns/pkt")
			b.ReportMetric(float64(sent.Load())/b.Elapsed().Seconds()/1e6, "Msent/s")
		})
	}
}
