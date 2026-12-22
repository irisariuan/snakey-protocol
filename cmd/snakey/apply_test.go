package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// fakeTUN is a tunnel interface that only records what is done to it.
type fakeTUN struct {
	mu        sync.Mutex
	failNext  bool           // the next Configure fails
	failAll   bool           // every Configure fails
	set       []tun.Settings // settings that were put in place
	tries     int            // calls of Configure
	dropped   []netip.Addr   // DropPinsExcept calls
	closed    bool
	closeOnce sync.Once
	done      chan struct{}
}

func newFakeTUN() *fakeTUN { return &fakeTUN{done: make(chan struct{})} }

func (d *fakeTUN) Read([]byte) (int, error) {
	<-d.done
	return 0, io.EOF
}
func (d *fakeTUN) Write(b []byte) (int, error) { return len(b), nil }
func (d *fakeTUN) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		close(d.done)
	})
	return nil
}
func (d *fakeTUN) Name() string             { return "tun-fake" }
func (d *fakeTUN) Protect(netip.Addr) error { return nil }
func (d *fakeTUN) DropPinsExcept(keep netip.Addr) {
	d.mu.Lock()
	d.dropped = append(d.dropped, keep)
	d.mu.Unlock()
}
func (d *fakeTUN) Configure(s tun.Settings) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tries++
	if d.closed {
		return errors.New("configured after close")
	}
	if d.failNext || d.failAll {
		d.failNext = false
		return errors.New("route add failed")
	}
	d.set = append(d.set, s)
	return nil
}

func (d *fakeTUN) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

func (d *fakeTUN) configured() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tries
}

func (d *fakeTUN) last() tun.Settings {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.set[len(d.set)-1]
}

// fakeOpener hands out fake interfaces and remembers them.
type fakeOpener struct {
	mu   sync.Mutex
	devs []*fakeTUN
	next func(*fakeTUN) // prepares each new interface
}

func (o *fakeOpener) open(string, int) (tunDevice, error) {
	d := newFakeTUN()
	if o.next != nil {
		o.next(d)
	}
	o.mu.Lock()
	o.devs = append(o.devs, d)
	o.mu.Unlock()
	return d, nil
}

func (o *fakeOpener) opened() []*fakeTUN {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.devs)
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func killSwitchSettings(routes ...netip.Prefix) tun.Settings {
	return tun.Settings{MTU: 1280, Addresses: []netip.Prefix{pfx("10.99.0.2/32")}, Routes: routes}
}

// A change to an interface that is already up (new routes from a new
// session or from the server during one) that fails must leave the
// interface, and the kill switch with it, in place. It used to close the
// interface, so nothing was blocked for the whole retry backoff.
func TestApplyFailureKeepsTheInterface(t *testing.T) {
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler)}
	defer r.close()
	first := killSwitchSettings(pfx("0.0.0.0/0"))
	if _, err := r.apply(first); err != nil {
		t.Fatal(err)
	}
	dev := o.opened()[0]
	dev.mu.Lock()
	dev.failNext = true
	dev.mu.Unlock()
	if _, err := r.apply(killSwitchSettings(pfx("0.0.0.0/0"), pfx("192.168.50.0/24"))); err == nil {
		t.Fatal("apply reported no error for a change that failed")
	}
	if dev.isClosed() {
		t.Fatal("a failed change closed the interface: the kill switch is gone")
	}
	r.mu.Lock()
	cur, held, applied := r.dev, r.held, r.applied
	r.mu.Unlock()
	if cur != tunDevice(dev) || held == nil {
		t.Fatal("a failed change dropped the interface")
	}
	if !sameSettings(applied, first) {
		t.Fatalf("after a failed change the client thinks %v is in place, want %v", applied, first)
	}
	// The failed change may have left part of itself on the interface:
	// going back to the old settings is not skipped as already done.
	tries := dev.configured()
	if _, err := r.apply(first); err != nil {
		t.Fatal(err)
	}
	if dev.configured() != tries+1 {
		t.Fatal("after a failed change, the old settings were not put back")
	}
	// The same change is tried again, not skipped as done.
	second := killSwitchSettings(pfx("0.0.0.0/0"), pfx("192.168.50.0/24"))
	if _, err := r.apply(second); err != nil {
		t.Fatal(err)
	}
	if !sameSettings(dev.last(), second) {
		t.Fatalf("the retried change was not put in place: %v", dev.last())
	}
	if len(o.opened()) != 1 {
		t.Fatalf("%d interfaces were opened, want 1", len(o.opened()))
	}
}

// An interface that apply has only just created and cannot configure is
// closed again: it was never a working kill switch, and keeping it would
// leave an interface with no settings behind.
func TestApplyFailureClosesANewInterface(t *testing.T) {
	o := &fakeOpener{next: func(d *fakeTUN) { d.failNext = true }}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler)}
	defer r.close()
	if _, err := r.apply(killSwitchSettings(pfx("0.0.0.0/0"))); err == nil {
		t.Fatal("apply reported no error for a change that failed")
	}
	if !o.opened()[0].isClosed() {
		t.Fatal("the interface that could not be configured was left open")
	}
	r.mu.Lock()
	cur, held := r.dev, r.held
	r.mu.Unlock()
	if cur != nil || held != nil {
		t.Fatal("the client still holds an interface it closed")
	}
}

// routeSession is a session whose routes the test changes.
type routeSession struct {
	*fakeSession
	mu     sync.Mutex
	routes []netip.Prefix
	dns    []netip.Addr
}

func (s *routeSession) Params() tunnel.Params {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.params
	p.Routes, p.DNS = s.routes, s.dns
	return p
}

// countWarns is a log handler that counts warnings.
type countWarns struct{ n *atomic.Int32 }

func (h countWarns) Enabled(context.Context, slog.Level) bool { return true }
func (h countWarns) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.n.Add(1)
	}
	return nil
}
func (h countWarns) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h countWarns) WithGroup(string) slog.Handler      { return h }

// startFollow runs follow on a session whose routes change at once to
// routes an interface that fails every change cannot take.
func startFollow(t *testing.T, warns *atomic.Int32, dns *systemDNS) (*clientRunner, *routeSession, *fakeTUN, func()) {
	t.Helper()
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(countWarns{warns}),
		dialer: &tunnel.Dialer{}, statePath: filepath.Join(t.TempDir(), "client.state.json"), dns: dns}
	s := &routeSession{fakeSession: newFakeSession(), routes: []netip.Prefix{pfx("10.0.0.0/8")}}
	start := s.Params()
	if _, err := r.apply(r.settings(start, netip.Addr{})); err != nil {
		t.Fatal(err)
	}
	dev := o.opened()[0]
	dev.mu.Lock()
	dev.failAll = true
	dev.mu.Unlock()
	s.mu.Lock()
	s.routes = []netip.Prefix{pfx("10.0.0.0/8"), pfx("172.16.0.0/12")}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.follow(ctx, s, start)
	}()
	return r, s, dev, func() { cancel(); <-done; r.close() }
}

// When the server's new routes cannot be put in place during a session,
// the old ones stay and the new ones are tried again, rather than given up
// until the server changes them once more. The failure is logged once.
func TestFollowRetriesRoutesThatFailed(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = 10 * time.Millisecond
	var warns atomic.Int32
	r, s, dev, stop := startFollow(t, &warns, nil)
	defer stop()
	for deadline := time.Now().Add(5 * time.Second); dev.configured() < 4; { // 1 at the start + 3 failed
		if time.Now().After(deadline) {
			t.Fatalf("the routes were tried %d times, want them tried again after failing", dev.configured()-1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if dev.isClosed() {
		t.Fatal("routes that could not be applied closed the interface")
	}
	if n := warns.Load(); n != 1 {
		t.Fatalf("%d warnings for one route set that keeps failing, want 1", n)
	}
	dev.mu.Lock()
	dev.failAll = false
	dev.mu.Unlock()
	want := r.settings(s.Params(), netip.Addr{})
	for deadline := time.Now().Add(5 * time.Second); !sameSettings(dev.last(), want); {
		if time.Now().After(deadline) {
			t.Fatalf("the new routes were never put in place once that worked again: %v", dev.last())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Each try runs a command per route, so a failure that does not go away
// is not tried at every tick.
func TestFollowBacksOffFailedRoutes(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = 2 * time.Second
	var warns atomic.Int32
	_, _, dev, stop := startFollow(t, &warns, nil)
	defer stop()
	time.Sleep(900 * time.Millisecond) // 4 ticks
	if n := dev.configured() - 1; n != 1 {
		t.Fatalf("the failed routes were tried %d times in 900 ms, want 1 (the next try waits 2 s)", n)
	}
}

// A failed change may leave part of itself on the interface. When the
// server goes back to the routes the interface had, they are put in place
// again, so the leftovers go.
func TestFollowCleansUpWhenRoutesGoBack(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = 10 * time.Millisecond
	var warns atomic.Int32
	r, s, dev, stop := startFollow(t, &warns, nil)
	defer stop()
	for deadline := time.Now().Add(5 * time.Second); dev.configured() < 2; {
		if time.Now().After(deadline) {
			t.Fatal("the new routes were never tried")
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.mu.Lock()
	s.routes = []netip.Prefix{pfx("10.0.0.0/8")}
	s.mu.Unlock()
	dev.mu.Lock()
	dev.failAll = false
	before := len(dev.set)
	dev.mu.Unlock()
	want := r.settings(s.Params(), netip.Addr{})
	for deadline := time.Now().Add(5 * time.Second); ; {
		dev.mu.Lock()
		n := len(dev.set)
		dev.mu.Unlock()
		if n > before && sameSettings(dev.last(), want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the old routes were not put in place again after a failed change")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A session whose settings cannot be put on the interface ends; the
// interface stays as the kill switch, but the routes its dial kept outside
// the tunnel go, as closing the interface used to remove them.
func TestUpFailureDropsPins(t *testing.T) {
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dialer: &tunnel.Dialer{}}
	defer r.close()
	if _, err := r.apply(killSwitchSettings(pfx("0.0.0.0/0"))); err != nil {
		t.Fatal(err)
	}
	dev := o.opened()[0]
	dev.mu.Lock()
	dev.failNext = true
	dev.mu.Unlock()
	s := newFakeSession()
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("10.0.0.0/8")}
	if _, _, err := r.up(s, p); err == nil {
		t.Fatal("up reported no error")
	}
	dev.mu.Lock()
	dropped := slices.Clone(dev.dropped)
	dev.mu.Unlock()
	if dev.isClosed() || len(dropped) != 1 || dropped[0].IsValid() {
		t.Fatalf("closed %v, pins dropped %v: want the interface kept and every pin dropped", dev.isClosed(), dropped)
	}
}

// A new session over another server address with the same routes still
// configures the interface, so that the new address is pinned outside the
// tunnel.
func TestApplyNewUnderlaySameRoutes(t *testing.T) {
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler)}
	defer r.close()
	first := killSwitchSettings(pfx("0.0.0.0/0"))
	first.Keep = netip.MustParseAddr("203.0.113.7")
	if _, err := r.apply(first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Keep = netip.MustParseAddr("198.51.100.9")
	if _, err := r.apply(second); err != nil {
		t.Fatal(err)
	}
	dev := o.opened()[0]
	if dev.configured() != 2 || dev.last().Keep != second.Keep {
		t.Fatalf("the new server address was not put in place: %d configures, last keep %v", dev.configured(), dev.last().Keep)
	}
	if _, err := r.apply(second); err != nil {
		t.Fatal(err)
	}
	if dev.configured() != 2 {
		t.Fatal("the same settings were applied again")
	}
}

// IPv6 may not go around a tunnel that carries all IPv4, with the kill
// switch or without it: what the server does not route is blocked.
func TestFullTunnelTakesIPv6(t *testing.T) {
	v6 := []netip.Prefix{all6}
	for _, c := range []struct{ routes, block []netip.Prefix }{
		{[]netip.Prefix{pfx("0.0.0.0/0")}, v6},
		{[]netip.Prefix{pfx("0.0.0.0/1"), pfx("128.0.0.0/1")}, v6},
		{[]netip.Prefix{pfx("0.0.0.0/0"), pfx("fd00::/64"), pfx("fd00:1::53/128")}, v6},
		{[]netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")}, nil},
		{[]netip.Prefix{pfx("0.0.0.0/0"), pfx("::/1"), pfx("8000::/1")}, nil},
		{[]netip.Prefix{pfx("0.0.0.0/0"), pfx("::/1")}, []netip.Prefix{pfx("8000::/1")}},
		{[]netip.Prefix{pfx("0.0.0.0/0"), pfx("8000::/1")}, []netip.Prefix{pfx("::/1")}},
		{[]netip.Prefix{pfx("10.0.0.0/8")}, nil},
		{[]netip.Prefix{pfx("0.0.0.0/1")}, nil},
	} {
		for _, off := range []bool{false, true} {
			r := &clientRunner{cfg: clientConfig{NoKillSwitch: off}}
			if set := r.settings(tunnel.Params{Routes: c.routes}, netip.Addr{}); !slices.Equal(set.Block, c.block) {
				t.Errorf("routes %v, no_kill_switch %v: blocks %v, want %v", c.routes, off, set.Block, c.block)
			}
			r.cfg.NoRoutes = true
			if set := r.settings(tunnel.Params{Routes: c.routes}, netip.Addr{}); len(set.Block) > 0 {
				t.Errorf("no_routes blocks %v", set.Block)
			}
		}
	}
}
