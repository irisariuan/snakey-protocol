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
