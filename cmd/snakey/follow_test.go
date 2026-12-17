package main

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// gatedSession is a session whose Params, once armed, waits until the
// test lets it go on, and then reports new routes.
type gatedSession struct {
	*fakeSession
	mu      sync.Mutex
	armed   bool
	waiting chan struct{} // closed when an armed Params is waiting
	release chan struct{}
	later   []netip.Prefix
}

func (s *gatedSession) Params() tunnel.Params {
	s.mu.Lock()
	armed := s.armed
	s.armed = false
	s.mu.Unlock()
	p := s.params
	if armed {
		close(s.waiting)
		<-s.release
		p.Routes = s.later
	}
	return p
}

// With the kill switch off the interface goes away with the session. A
// route change the server announced just as the session ended used to
// reach follow after that, and follow then made a new interface with the
// old session's routes, left behind with no session (and, on the way
// out, the server's DNS put back after the system's was restored). serve
// must not return, nor close the interface, before follow has stopped.
func TestServeStopsFollowBeforeClosing(t *testing.T) {
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler),
		cfg: clientConfig{NoKillSwitch: true}}
	defer r.close()
	s := &gatedSession{fakeSession: newFakeSession(), waiting: make(chan struct{}), release: make(chan struct{}),
		later: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	done := make(chan error, 1)
	go func() {
		_, err := r.serve(context.Background(), s, r.up)
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); len(o.opened()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the session never brought the interface up")
		}
		time.Sleep(time.Millisecond)
	}
	s.mu.Lock()
	s.armed = true // follow's next look at the session waits
	s.mu.Unlock()
	select {
	case <-s.waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("follow never looked at the session again")
	}
	s.Close() // the session ends while follow is busy
	var ended bool
	select {
	case <-done: // the old order: serve is gone while follow still runs
		ended = true
	case <-time.After(300 * time.Millisecond):
	}
	close(s.release) // follow now sees the server's new routes
	if !ended {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("serve did not end after its session did")
		}
	}
	time.Sleep(300 * time.Millisecond) // time for a leftover follow to act
	devs := o.opened()
	if len(devs) != 1 {
		t.Fatalf("%d interfaces were opened, want 1: follow brought one back after the session ended", len(devs))
	}
	if !devs[0].isClosed() {
		t.Fatal("the session's interface was not closed")
	}
	r.mu.Lock()
	cur := r.dev
	r.mu.Unlock()
	if cur != nil {
		t.Fatal("an interface is left with no session")
	}
}

// With the kill switch on the interface outlives the session. A route
// change follow read just as the client stopped the session must not be
// put in place: the client is done with that session.
func TestFollowIgnoresAnEndedSession(t *testing.T) {
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dialer: &tunnel.Dialer{},
		statePath: filepath.Join(t.TempDir(), "state.json")}
	defer r.close()
	s := &gatedSession{fakeSession: newFakeSession(), waiting: make(chan struct{}), release: make(chan struct{}),
		later: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := r.serve(ctx, s, r.up)
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); len(o.opened()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the session never brought the interface up")
		}
		time.Sleep(time.Millisecond)
	}
	s.mu.Lock()
	s.armed = true
	s.mu.Unlock()
	select {
	case <-s.waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("follow never looked at the session again")
	}
	dev := o.opened()[0]
	before := dev.configured()
	// The client stops this session (shutdown, or a move to another
	// server). Cancelling serve's parent cancels follow's context at once.
	stop()
	s.Close()
	close(s.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not end after its session did")
	}
	if n := dev.configured(); n != before {
		t.Fatalf("Configure ran %d more times after the session ended", n-before)
	}
}
