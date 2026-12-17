package mamba

import (
	"testing"

	"github.com/flynn/noise"
)

// BenchmarkReceiveBatch is the server's and client's hot receive path for
// one read batch: counters checked, datagrams opened, each one kept.
func BenchmarkReceiveBatch(b *testing.B) {
	var key [32]byte
	c := noise.CipherChaChaPoly.Cipher(key)
	k := &keys{send: c, recv: c}
	const batch = 64
	pt := make([]byte, 1280)
	pkts := make([][]byte, batch)
	slots := make([]rxSlot, batch)
	var ctr uint64
	b.SetBytes(batch * int64(len(pt)))
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		for i := range pkts {
			pkts[i] = k.seal(pkts[i][:0], ctr, pt)
			ctr++
		}
		for i := range slots {
			slots[i].k = k
		}
		b.StartTimer()
		openBatch(pkts, slots)
		for i := range slots {
			if slots[i].ok {
				bufs.Put(slots[i].bp)
			}
		}
	}
}
