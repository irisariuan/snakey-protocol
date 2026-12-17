package main

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func TestWithoutKeep(t *testing.T) {
	routes := []netip.Prefix{pfx("10.0.0.0/8"), pfx("203.0.113.7/32"), pfx("0.0.0.0/0")}
	got := withoutKeep(routes, netip.MustParseAddr("203.0.113.7"))
	if want := []netip.Prefix{pfx("10.0.0.0/8"), pfx("0.0.0.0/0")}; !slices.Equal(got, want) {
		t.Fatalf("withoutKeep = %v, want %v", got, want)
	}
	if len(routes) != 3 || routes[1] != pfx("203.0.113.7/32") {
		t.Fatal("withoutKeep changed the server's route list")
	}
	if got := withoutKeep(routes, netip.MustParseAddr("::ffff:203.0.113.7")); len(got) != 2 {
		t.Fatalf("an IPv4-mapped server address kept its host route: %v", got)
	}
	if got := withoutKeep(routes, netip.Addr{}); !slices.Equal(got, routes) {
		t.Fatal("routes changed with no server address")
	}
}

// underlaySession is a session that runs to a known server address.
type underlaySession struct {
	*fakeSession
	underlay netip.Addr
}

func (s *underlaySession) Underlay() netip.Addr { return s.underlay }

// A server that names its own address as DNS (and so routes that address
// into the tunnel) must not get the host route the tunnel itself runs over
// (the tunnel would run into itself, and once a reconnect pinned the
// address outside again, lookups to it went over the normal network in
// plain text), and the system must not be pointed at that DNS server.
// Confirmed in network namespaces before this fix: the session died after
// 10 s and the reconnected one sent DNS to 172.31.0.1 outside the tunnel.
func TestServerOwnAddressAsDNS(t *testing.T) {
	dns, sets := recordDNS(t)
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	server := netip.MustParseAddr("203.0.113.7")
	s := &underlaySession{fakeSession: newFakeSession(), underlay: server}
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("10.99.0.0/24"), pfx("203.0.113.7/32")}
	p.DNS = []netip.Addr{server}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	set := o.opened()[0].last()
	if slices.Contains(set.Routes, pfx("203.0.113.7/32")) {
		t.Fatalf("the server's own address was routed into the tunnel: %v", set.Routes)
	}
	if !slices.Contains(set.Routes, pfx("10.99.0.0/24")) {
		t.Fatalf("the server's other routes are missing: %v", set.Routes)
	}
	if len(sets()) != 0 {
		t.Fatal("the system was pointed at a DNS server on the address the tunnel runs to")
	}
	var st clientState
	b, err := os.ReadFile(r.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(st.Routes, pfx("203.0.113.7/32")) {
		t.Fatal("the next start would block the server's own address")
	}
}
