package mamba

import (
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// The keepalives are rare, but one that is lost must be noticed, and a new
// handshake run, before the client or the server gives the session up.
func TestKeepaliveFitsTheLimits(t *testing.T) {
	const tick = time.Second // timers looks this often
	if noticed := KeepaliveAfter + UnansweredAfter + 2*tick; noticed >= DeadAfter {
		t.Errorf("a lost keepalive is noticed after %v, the client gives up after %v", noticed, DeadAfter)
	}
	if two := 2 * (KeepaliveAfter + tick); two >= IdleAfter {
		t.Errorf("two keepalives take %v, the server gives up after %v", two, IdleAfter)
	}
}

// An idle client stays silent until the keepalive is due, then sends one,
// which the server answers.
func TestIdleClientSendsKeepalive(t *testing.T) {
	w := newWorld(t, shape.Off)
	keepaliveAfter = 2 * time.Second
	s := w.dial(t, nil).(*clientSession)
	keepaliveAfter = KeepaliveAfter
	defer s.Close()
	time.Sleep(200 * time.Millisecond) // what the handshake still brings
	sent, heard := s.lastSend.Load(), s.lastRecv.Load()
	time.Sleep(time.Second)
	if s.lastSend.Load() != sent {
		t.Fatal("an idle client sent before its keepalive was due")
	}
	for end := time.Now().Add(5 * time.Second); s.lastSend.Load() == sent || s.lastRecv.Load() == heard; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("keepalive sent: %v, answered: %v", s.lastSend.Load() != sent, s.lastRecv.Load() != heard)
		}
	}
}
