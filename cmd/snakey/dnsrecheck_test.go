package main

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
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
