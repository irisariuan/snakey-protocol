package main

import (
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func TestDNSRouted(t *testing.T) {
	a := netip.MustParseAddr
	p := tunnel.Params{
		Addresses: []netip.Prefix{pfx("10.99.0.2/24")},
		Routes:    []netip.Prefix{pfx("10.0.0.0/8"), pfx("1.1.1.1/32")},
	}
	for _, c := range []struct {
		dns     []netip.Addr
		inPlace []netip.Prefix
		want    bool
	}{
		{[]netip.Addr{a("1.1.1.1")}, p.Routes, true},
		{[]netip.Addr{a("1.1.1.1")}, []netip.Prefix{pfx("10.0.0.0/8")}, false}, // its route is not in place
		{[]netip.Addr{a("10.99.0.1")}, nil, true},                              // on the interface's own network
		{[]netip.Addr{a("9.9.9.9")}, nil, true},                                // the session does not route it at all
		{[]netip.Addr{a("10.1.0.1"), a("1.1.1.1")}, []netip.Prefix{pfx("10.0.0.0/8")}, false},
		{[]netip.Addr{a("::ffff:1.1.1.1")}, []netip.Prefix{pfx("1.1.1.1/32")}, true},
	} {
		if got := dnsRouted(c.dns, p, c.inPlace, nil); got != c.want {
			t.Errorf("dnsRouted(%v, in place %v) = %v, want %v", c.dns, c.inPlace, got, c.want)
		}
	}

	// The server may write the route for a mapped DNS address as an IPv6
	// host route, and a DNS address may carry a zone: neither may slip by.
	q := tunnel.Params{Routes: []netip.Prefix{pfx("::ffff:1.1.1.1/128"), pfx("fd00::/64")}}
	for _, c := range []struct {
		dns     []netip.Addr
		inPlace []netip.Prefix
		want    bool
	}{
		{[]netip.Addr{a("::ffff:1.1.1.1")}, nil, false},
		{[]netip.Addr{a("::ffff:1.1.1.1")}, q.Routes[:1], true},
		{[]netip.Addr{a("fd00::53%eth0")}, nil, false},
		{[]netip.Addr{a("fd00::53%eth0")}, q.Routes[1:], true},
	} {
		if got := dnsRouted(c.dns, q, c.inPlace, nil); got != c.want {
			t.Errorf("dnsRouted(%v, in place %v) = %v, want %v", c.dns, c.inPlace, got, c.want)
		}
	}
}

// When the server moves to a new DNS server and the route that takes it
// through the tunnel cannot be put in place, the system must not switch to
// it: its lookups would go to the server's DNS over the normal network.
// It switches once the route is in place.
func TestFollowWaitsForTheDNSRoute(t *testing.T) {
	defer func(d time.Duration) { followRetry = d }(followRetry)
	followRetry = 10 * time.Millisecond
	var warns atomic.Int32
	var mu sync.Mutex
	var switched [][]netip.Addr
	dns := &systemDNS{backup: filepath.Join(t.TempDir(), "dns.json"), change: func(_ *systemDNS, servers []netip.Addr) error {
		mu.Lock()
		switched = append(switched, servers)
		mu.Unlock()
		return nil
	}}
	_, s, dev, stop := startFollow(t, &warns, dns)
	defer stop()
	s.mu.Lock()
	s.routes = append(s.routes, pfx("1.1.1.1/32"))
	s.dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	s.mu.Unlock()
	tries := dev.configured()
	for deadline := time.Now().Add(5 * time.Second); dev.configured() < tries+3; {
		if time.Now().After(deadline) {
			t.Fatal("the new routes were not tried")
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	n := len(switched)
	mu.Unlock()
	if n != 0 {
		t.Fatal("the system was switched to the server's DNS before the route to it was in place")
	}
	dev.mu.Lock()
	dev.failAll = false
	dev.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); ; {
		mu.Lock()
		n = len(switched)
		mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the system was never switched to the server's DNS once its route was in place")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
