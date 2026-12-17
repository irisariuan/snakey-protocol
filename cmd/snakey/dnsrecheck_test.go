package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// recordDNS is a systemDNS that changes nothing on the system and
// remembers what it was set to.
func recordDNS(t *testing.T) (*systemDNS, func() [][]netip.Addr) {
	var mu sync.Mutex
	var sets [][]netip.Addr
	d := &systemDNS{backup: filepath.Join(t.TempDir(), "dns.json"), change: func(_ *systemDNS, servers []netip.Addr) error {
		mu.Lock()
		sets = append(sets, slices.Clone(servers))
		mu.Unlock()
		return nil
	}}
	return d, func() [][]netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(sets)
	}
}

var dns1111 = []netip.Addr{netip.MustParseAddr("1.1.1.1")}

// The server stops routing its DNS server (and stops sending DNS): the
// system must not stay on it, as its lookups now go over the normal
// network.
func TestFollowDropsDNSNoLongerRouted(t *testing.T) {
	dns, _ := recordDNS(t)
	if err := dns.set(dns1111); err != nil {
		t.Fatal(err)
	}
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	s := &routeSession{fakeSession: newFakeSession(), routes: []netip.Prefix{pfx("10.0.0.0/8"), pfx("1.1.1.1/32")}, dns: dns1111}
	start := s.Params()
	if _, err := r.apply(r.settings(start, netip.Addr{})); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.follow(ctx, s, start)
	}()
	defer func() { cancel(); <-done }()
	time.Sleep(300 * time.Millisecond)
	if dns.nowOrNil() == nil {
		t.Fatal("the server's DNS was dropped while its route was in place")
	}
	s.mu.Lock()
	s.routes, s.dns = []netip.Prefix{pfx("10.0.0.0/8")}, nil
	s.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); dns.nowOrNil() != nil; {
		if time.Now().After(deadline) {
			t.Fatal("the system stayed on the server's DNS after its route was gone")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The DNS put in place from last run is dropped when the new session's
// routes do not take it into the tunnel and the session sends no DNS of
// its own (or not yet).
func TestUpDropsDNSFromLastRun(t *testing.T) {
	dns, _ := recordDNS(t)
	if err := dns.set(dns1111); err != nil {
		t.Fatal(err)
	}
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	s := newFakeSession()
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("10.0.0.0/8")}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if dns.nowOrNil() != nil {
		t.Fatal("the system stayed on last run's DNS, which the new routes do not take into the tunnel")
	}
}

// At start, last run's DNS is put in place only if last run's routes,
// now blocking, cover it.
func TestBlockSetsDNSOnlyIfRouted(t *testing.T) {
	for _, c := range []struct {
		routes []netip.Prefix
		want   bool
	}{
		{[]netip.Prefix{pfx("10.0.0.0/8"), pfx("1.1.1.1/32")}, true},
		{[]netip.Prefix{pfx("10.0.0.0/8")}, false},
	} {
		dns, sets := recordDNS(t)
		state := filepath.Join(t.TempDir(), "client.state.json")
		if err := writeJSON(state, clientState{Addresses: []netip.Prefix{pfx("10.99.0.2/32")}, Routes: c.routes, MTU: 1280, DNS: dns1111}, 0o600); err != nil {
			t.Fatal(err)
		}
		o := &fakeOpener{}
		r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
			dialer: &tunnel.Dialer{}, statePath: state}
		if err := r.block(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := len(sets()) == 1; got != c.want {
			t.Errorf("routes %v: DNS set = %v, want %v", c.routes, got, c.want)
		}
		r.close()
	}
}

// A restore of the system's DNS that fails is not run again at every
// tick, and is logged once.
func TestDropDNSBacksOff(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = time.Second
	dns, _ := recordDNS(t)
	if err := dns.set(dns1111); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dns.backup, 0o700); err != nil { // unreadable as a file: restore fails
		t.Fatal(err)
	}
	var warns atomic.Int32
	r := &clientRunner{log: slog.New(countWarns{&warns}), dns: dns}
	p := tunnel.Params{Addresses: []netip.Prefix{pfx("10.99.0.2/32")}, Routes: []netip.Prefix{pfx("10.0.0.0/8")}}
	r.dropUnroutedDNS(p, p.Routes, nil)
	if r.dropWait != time.Second || dns.nowOrNil() == nil {
		t.Fatalf("after a failed restore: wait %v, DNS %v", r.dropWait, dns.nowOrNil())
	}
	next := r.dropNext
	for range 5 {
		r.dropUnroutedDNS(p, p.Routes, nil)
	}
	if r.dropNext != next || r.dropWait != time.Second {
		t.Fatal("a failed restore was tried again before its wait was over")
	}
	if n := warns.Load(); n != 1 {
		t.Fatalf("%d warnings for one failing restore, want 1", n)
	}
	r.dropNext = time.Now() // the wait is over
	r.dropUnroutedDNS(p, p.Routes, nil)
	if r.dropWait != 2*time.Second {
		t.Fatalf("wait after the second failure = %v, want 2s", r.dropWait)
	}
	os.Remove(dns.backup) // restoring works again
	r.dropNext = time.Now()
	r.dropUnroutedDNS(p, p.Routes, nil)
	if dns.nowOrNil() != nil || r.dropWait != 0 {
		t.Fatalf("after a restore that worked: DNS %v, wait %v", dns.nowOrNil(), r.dropWait)
	}
}

// A wait left by a failed restore ends once nothing needs dropping: a
// later DNS server that loses its route is dropped at once.
func TestDropDNSWaitEndsWhenCovered(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = 30 * time.Second
	dns, _ := recordDNS(t)
	if err := dns.set(dns1111); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dns.backup, 0o700); err != nil {
		t.Fatal(err)
	}
	var warns atomic.Int32
	r := &clientRunner{log: slog.New(countWarns{&warns}), dns: dns}
	uncovered := tunnel.Params{Addresses: []netip.Prefix{pfx("10.99.0.2/32")}, Routes: []netip.Prefix{pfx("10.0.0.0/8")}}
	covered := uncovered
	covered.Routes = []netip.Prefix{pfx("10.0.0.0/8"), pfx("1.1.1.1/32")}
	r.dropUnroutedDNS(uncovered, uncovered.Routes, nil) // fails: waits 30 s
	r.dropUnroutedDNS(covered, covered.Routes, nil)     // covered again
	os.Remove(dns.backup)
	r.dropUnroutedDNS(uncovered, uncovered.Routes, nil) // lost its route again
	if dns.nowOrNil() != nil {
		t.Fatal("the DNS was not dropped: a wait from an earlier failure still held")
	}
}

// Prefixes the kill switch blocks count as covered: a DNS server there
// gets no lookups out, and dropping it would send them to the system's
// own resolver over the normal network. Of last run's servers, the ones
// still covered stay; the rest go.
func TestDNSKeptWhereBlockedOrRouted(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	lan := netip.MustParseAddr("192.168.1.1")
	both := []netip.Addr{dns1111[0], v6}

	// At start: all IPv4 through the tunnel, IPv6 blocked.
	dns, sets := recordDNS(t)
	state := filepath.Join(t.TempDir(), "client.state.json")
	if err := writeJSON(state, clientState{Addresses: []netip.Prefix{pfx("10.99.0.2/32")},
		Routes: []netip.Prefix{pfx("0.0.0.0/0")}, MTU: 1280, DNS: both}, 0o600); err != nil {
		t.Fatal(err)
	}
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: state}
	if err := r.block(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := sets(); len(got) != 1 || !slices.Equal(got[0], both) {
		t.Fatalf("DNS set at start: %v, want %v", got, both)
	}
	// A session with the same routes and no DNS keeps both.
	s := newFakeSession()
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("0.0.0.0/0")}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if now := dns.nowOrNil(); !slices.Equal(now, both) {
		t.Fatalf("DNS after the session came up: %v, want %v", now, both)
	}
	r.close()

	// Last run's DNS: one server still routed, one not.
	dns, _ = recordDNS(t)
	if err := dns.set([]netip.Addr{dns1111[0], lan}); err != nil {
		t.Fatal(err)
	}
	r = &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	p.Routes = []netip.Prefix{pfx("10.0.0.0/8"), pfx("1.1.1.1/32")}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if now := dns.nowOrNil(); !slices.Equal(now, dns1111) {
		t.Fatalf("DNS after the session came up: %v, want %v", now, dns1111)
	}
}
