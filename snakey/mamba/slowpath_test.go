package mamba

import (
	"encoding/binary"
	"testing"
	"time"
)

func testIPv4() []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 20)
	return p
}

// TestSlowPathSkipsKeysTheBatchTried: the slow path does not open a
// packet again with the keys the batch already failed with, and still
// opens it with the others.
func TestSlowPathSkipsKeysTheBatchTried(t *testing.T) {
	send, recv := testKeys(t)
	other := &keys{recv: recv.recv}
	pkt := send.seal(nil, 0, testIPv4())

	cs := &clientSession{in: make(chan *[]byte, 4), done: make(chan struct{})}
	cs.cur.Store(recv)
	if cs.receive(pkt, recv) {
		t.Fatal("client: opened the packet with the skipped keys")
	}
	cs.prev.Store(other)
	if !cs.receive(pkt, recv) {
		t.Fatal("client: did not open the packet with the previous keys")
	}
	if len(cs.in) != 1 {
		t.Fatalf("client: %d packets queued, want 1", len(cs.in))
	}

	ss := &serverSession{in: make(chan *[]byte, 4), done: make(chan struct{})}
	ss.cur.Store(recv)
	ss.lastSend.Store(time.Now().UnixNano()) // no keepalive answer
	if ss.receive(pkt, recv) {
		t.Fatal("server: opened the packet with the skipped keys")
	}
	ss.old.Store(&keys{recv: recv.recv})
	if !ss.receive(pkt, recv) {
		t.Fatal("server: did not open the packet with the old keys")
	}
}

// A packet under the client's previous keys waits for room in a full
// queue, as one under the current keys does, instead of being dropped.
func TestClientPreviousKeysWaitForFullQueue(t *testing.T) {
	send, recv := testKeys(t)
	cs := &clientSession{in: make(chan *[]byte, 1), done: make(chan struct{})}
	defer close(cs.done)
	_, cur := rawKeys(t)
	cs.cur.Store(cur)
	cs.prev.Store(recv)
	filler := new([]byte)
	cs.in <- filler
	pkt := send.seal(nil, 0, testIPv4())
	took := make(chan bool, 1)
	go func() { took <- cs.receive(pkt, nil) }()
	select {
	case <-took:
		t.Fatal("receive returned while the queue was full: the packet was dropped")
	case <-time.After(50 * time.Millisecond):
	}
	if bp := <-cs.in; bp != filler {
		t.Fatal("the queue did not hold the filler first")
	}
	select {
	case ok := <-took:
		if !ok {
			t.Fatal("receive did not take the packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("receive still waits with room in the queue")
	}
	select {
	case bp := <-cs.in:
		if len(*bp) != 20 || (*bp)[0] != 0x45 {
			t.Fatalf("queued % x, want the sent IPv4 header", *bp)
		}
	default:
		t.Fatal("the packet never reached the queue")
	}
}
