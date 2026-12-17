package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// pipeDev is an interface whose packets come from in.
type pipeDev struct {
	in chan []byte
	// reads counts the calls of Read. The holder queues a packet before
	// it reads the next one, so after n packets were sent to in, reads
	// reaching n+1 says all of them are queued.
	reads atomic.Int32
}

func (d *pipeDev) Read(b []byte) (int, error) {
	d.reads.Add(1)
	p, ok := <-d.in
	if !ok {
		return 0, io.EOF
	}
	return copy(b, p), nil
}
func (d *pipeDev) Write(b []byte) (int, error) { return len(b), nil }
func (d *pipeDev) Close() error                { return nil }

// send puts a packet into the interface and waits until the holder has
// queued it. It reports whether it did; it may be called from any
// goroutine.
func (d *pipeDev) send(p []byte, n int32) bool {
	d.in <- p
	for deadline := time.Now().Add(5 * time.Second); d.reads.Load() < n+1; {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// fakeSession records the packets written to it. Nothing arrives from
// its peer.
type fakeSession struct {
	params tunnel.Params
	sent   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeSession() *fakeSession {
	return &fakeSession{
		params: tunnel.Params{MTU: 1280, Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}},
		sent:   make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (s *fakeSession) ReadPacket([]byte) (int, error) {
	<-s.closed
	return 0, io.EOF
}
func (s *fakeSession) WritePacket(b []byte) ([]byte, error) {
	s.sent <- append([]byte(nil), b...)
	return nil, nil
}
func (s *fakeSession) Params() tunnel.Params { return s.params }
func (s *fakeSession) Transport() string     { return "mamba" }
func (s *fakeSession) Peer() string          { return "server.test:443" }
func (s *fakeSession) Underlay() netip.Addr  { return netip.Addr{} }
func (s *fakeSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// onMessage is a log handler that calls fn when msg is logged, in the
// goroutine that logs it.
type onMessage struct {
	msg string
	fn  func()
}

func (h onMessage) Enabled(context.Context, slog.Level) bool { return true }
func (h onMessage) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.fn()
	}
	return nil
}
func (h onMessage) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h onMessage) WithGroup(string) slog.Handler      { return h }

// runServe runs r.serve with up until the session has handed over want
// packets, checks them, and ends the session.
func runServe(t *testing.T, r *clientRunner, up func(tunnel.Session, tunnel.Params) (string, *heldDevice, error), want ...byte) {
	t.Helper()
	s := newFakeSession()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := r.serve(ctx, s, up)
		done <- err
	}()
	for _, w := range want {
		select {
		case p := <-s.sent:
			if p[1] != w {
				t.Fatalf("the session got packet %d, want %d (packets from before the session must be discarded, later ones kept)", p[1], w)
			}
		case err := <-done:
			t.Fatalf("serve ended early: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatalf("packet %d never reached the session", w)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after its context ended: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not end with its context")
	}
	select {
	case p := <-s.sent:
		t.Fatalf("the session also got packet %d", p[1])
	default:
	}
}

// A packet sent once a reconnecting client puts its routes and DNS in
// place, or once it logs "tunnel up", must be carried. The session's view
// of the interface used to be taken after both, and taking it discards
// what is queued: a connection opened at that moment lost its first
// packet. A packet from the time without a session is still discarded.
func TestServeCarriesPacketsSentAtConnect(t *testing.T) {
	d := &pipeDev{in: make(chan []byte, 8)}
	defer close(d.in)
	r := &clientRunner{held: hold(d)}
	if !d.send([]byte{0x45, 1}, 1) { // no session yet: to be discarded
		t.Fatal("the holder did not take the first packet")
	}
	r.log = slog.New(onMessage{msg: "tunnel up", fn: func() {
		if !d.send([]byte{0x45, 3}, 3) { // not the test's goroutine: no Fatal
			t.Error("the holder did not take the packet sent at the log line")
		}
	}})
	up := func(tunnel.Session, tunnel.Params) (string, *heldDevice, error) {
		if !d.send([]byte{0x45, 2}, 2) {
			return "", nil, errors.New("the holder did not take the packet sent while the routes went up")
		}
		return "tun-test", nil, nil
	}
	runServe(t, r, up, 2, 3)
}

// An interface created for the session (the first connection, or every
// connection with the kill switch off) holds nothing from before it: a
// packet sent as soon as its routes are in place is carried.
func TestServeCarriesPacketsOnANewInterface(t *testing.T) {
	d := &pipeDev{in: make(chan []byte, 8)}
	defer close(d.in)
	r := &clientRunner{}
	r.log = slog.New(onMessage{msg: "tunnel up", fn: func() {
		if !d.send([]byte{0x45, 2}, 2) {
			t.Error("the holder did not take the packet sent at the log line")
		}
	}})
	up := func(tunnel.Session, tunnel.Params) (string, *heldDevice, error) {
		h := hold(d)
		r.mu.Lock()
		r.held = h
		r.mu.Unlock()
		if !d.send([]byte{0x45, 1}, 1) {
			return "", nil, errors.New("the holder did not take the packet sent while the routes went up")
		}
		return "tun-test", h, nil
	}
	runServe(t, r, up, 1, 2)
}
