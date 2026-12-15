package mamba

import (
	"sync/atomic"
)

// rxSlot is one received datagram on its way through openBatch.
type rxSlot struct {
	k  *keys // keys to try; nil skips the datagram
	n  uint64
	bp *[]byte
	pt []byte
	ok bool
}

// openBatch decrypts each datagram with its slot's keys. Counters are
// rebuilt and checked against the replay window first, in order; the
// decryption itself runs on several cores. Nothing is marked as seen: the
// caller does that, in order, for the packets it keeps.
func openBatch(pkts [][]byte, slots []rxSlot) {
	for i, p := range pkts {
		sl := &slots[i]
		sl.ok, sl.bp, sl.pt = false, nil, nil
		if sl.k == nil || len(p) < Overhead {
			sl.k = nil
			continue
		}
		sl.n = decodeCounter(sl.k.window.top, sl.k.window.any, counterOf(p))
		if !sl.k.window.fresh(sl.n) {
			sl.k = nil
		}
	}
	parallel(len(pkts), func(i int) {
		sl := &slots[i]
		if sl.k == nil {
			return
		}
		bp := bufs.Get().(*[]byte)
		p := pkts[i]
		pt, err := sl.k.decrypt((*bp)[:0], sl.n, p)
		if err != nil {
			bufs.Put(bp)
			return
		}
		sl.bp, sl.pt, sl.ok = bp, pt, true
	})
}

// sealBatch encrypts each plaintext into a pooled buffer, with counters
// taken in order, on several cores. splits, if not nil, gives each
// packet's header length for passthrough (0 = encrypt it whole).
func sealBatch(k *keys, pts [][]byte, outs []*[]byte, splits []int) {
	n := uint64(len(pts))
	base := atomic.AddUint64(&k.sendCtr, n) - n
	parallel(len(pts), func(i int) {
		bp := bufs.Get().(*[]byte)
		if splits != nil {
			*bp = k.sealSplit((*bp)[:0], base+uint64(i), pts[i], splits[i])
		} else {
			*bp = k.seal((*bp)[:0], base+uint64(i), pts[i])
		}
		outs[i] = bp
	})
}

// keep marks a decrypted datagram as seen. It reports false for a
// duplicate inside the same batch.
func (sl *rxSlot) keep() bool {
	if !sl.k.window.fresh(sl.n) {
		bufs.Put(sl.bp)
		return false
	}
	sl.k.window.accept(sl.n)
	return true
}

// queueLen is how many decrypted packets wait for a session's reader. One
// read with GRO can bring 4 x 64 datagrams, so this leaves room for a few.
const queueLen = 1024

// queueWait is queue for a reader that should rather wait than drop: a
// client's socket has nobody else to serve, and while it waits the
// kernel's socket buffer holds what arrives.
func queueWait(in chan *[]byte, done chan struct{}, bp *[]byte, pt []byte) {
	l := ipLen(pt)
	if l == 0 {
		bufs.Put(bp)
		return
	}
	*bp = pt[:l]
	select {
	case in <- bp:
	case <-done:
		bufs.Put(bp)
	}
}

// queue hands a decrypted packet to a session's reader, cutting off any
// padding. It never blocks: a full queue drops the packet.
func queue(in chan *[]byte, bp *[]byte, pt []byte) {
	l := ipLen(pt)
	if l == 0 {
		bufs.Put(bp)
		return
	}
	*bp = pt[:l]
	select {
	case in <- bp:
	default:
		bufs.Put(bp)
	}
}

// readQueued fills bufs from a session's queue: it waits for one packet,
// then takes what else is waiting.
func readQueued(in chan *[]byte, done chan struct{}, bufs_ [][]byte, sizes []int) (int, bool) {
	select {
	case bp := <-in:
		sizes[0] = copy(bufs_[0], *bp)
		bufs.Put(bp)
	case <-done:
		return 0, false
	}
	k := 1
	for k < len(bufs_) {
		select {
		case bp := <-in:
			sizes[k] = copy(bufs_[k], *bp)
			bufs.Put(bp)
			k++
		default:
			return k, true
		}
	}
	return k, true
}
