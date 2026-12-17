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
	ok bool // opened and kept: the caller owns bp
	// dup: opened, but its counter was taken already (by an earlier
	// datagram of the batch, or by another socket's goroutine). Drop it:
	// the slow path would only fail on it again.
	dup bool
}

// openBatch decrypts each datagram with its slot's keys. Counters are
// rebuilt and checked against the replay window first, in order; the
// decryption itself runs on several cores; then, in order again, each
// datagram that opened is marked as seen (ok), or found to be a duplicate
// (dup). Each pass over the window takes its lock once per run of
// datagrams under the same keys (usually once per batch), not once per
// datagram.
func openBatch(pkts [][]byte, slots []rxSlot) {
	var held *keys
	for i, p := range pkts {
		sl := &slots[i]
		sl.ok, sl.dup, sl.bp, sl.pt = false, false, nil, nil
		if sl.k == nil || len(p) < Overhead {
			sl.k = nil
			continue
		}
		if sl.k != held {
			if held != nil {
				held.win.Unlock()
			}
			held = sl.k
			held.win.Lock()
		}
		var fresh bool
		sl.n, fresh = held.window.check(counterOf(p))
		if !fresh {
			sl.k = nil
		}
	}
	if held != nil {
		held.win.Unlock()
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
	// Another goroutine may have kept some of these counters since the
	// check above, and a batch may hold the same datagram twice: the
	// check and the mark are one step only here.
	held = nil
	for i := range slots {
		sl := &slots[i]
		if !sl.ok {
			continue
		}
		if sl.k != held {
			if held != nil {
				held.win.Unlock()
			}
			held = sl.k
			held.win.Lock()
		}
		if held.window.fresh(sl.n) {
			held.window.accept(sl.n)
			continue
		}
		bufs.Put(sl.bp)
		sl.ok, sl.dup, sl.bp, sl.pt = false, true, nil, nil
	}
	if held != nil {
		held.win.Unlock()
	}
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
// padding. It never blocks: a full queue drops the packet. It reports
// whether the packet was dropped (queue full, or not an IP packet, which
// callers rule out first), so the caller can count it.
func queue(in chan *[]byte, bp *[]byte, pt []byte) (dropped bool) {
	l := ipLen(pt)
	if l == 0 {
		bufs.Put(bp)
		return true
	}
	*bp = pt[:l]
	select {
	case in <- bp:
		return false
	default:
		bufs.Put(bp)
		return true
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
