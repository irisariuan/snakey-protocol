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

// With a full tunnel the server's own address needs no host route of its
// own (0.0.0.0/0 covers it), but lookups to it still go over the pin,
// outside the tunnel: that DNS server must not be used. Another address
// of the server goes through the tunnel until a dial pins it; then a DNS
// server on it is dropped at once.
func TestServerAddressDNSFullTunnel(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.7")
	other := netip.MustParseAddr("198.51.100.9") // the server's second address
	dns, sets := recordDNS(t)
	o := &fakeOpener{}
	d := &tunnel.Dialer{}
	d.Prime("server.test", []netip.Addr{server, other})
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: d, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	s := &underlaySession{fakeSession: newFakeSession(), underlay: server}
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("0.0.0.0/0")}
	p.DNS = []netip.Addr{server}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if len(sets()) != 0 {
		t.Fatal("the system was pointed at a DNS server on the address the session runs to, outside the tunnel")
	}
	// Already in use (from last run): dropped.
	if err := dns.set([]netip.Addr{server}); err != nil {
		t.Fatal(err)
	}
	r.dropUnroutedDNS(p, p.Routes, r.pinned(server))
	if dns.nowOrNil() != nil {
		t.Fatal("a DNS server on the address the session runs to was left in use")
	}
	// The other address is not dialled: it goes through the tunnel.
	p.DNS = []netip.Addr{other}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if now := dns.nowOrNil(); !slices.Equal(now, p.DNS) {
		t.Fatalf("DNS on an address not pinned, inside the tunnel: %v, want %v", now, p.DNS)
	}
	// A dial to it (a reconnect) pins it: dropped.
	if err := r.protect(other); err != nil {
		t.Fatal(err)
	}
	if dns.nowOrNil() != nil {
		t.Fatal("a DNS server on an address just pinned was left in use")
	}
}

// At start, last run's DNS on an address of the server is put in place if
// last run's routes cover it (it is blocked there until a session is up);
// the dial that pins that address outside the tunnel drops it.
func TestDialDropsLastRunServerAddressDNS(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.7")
	dns, _ := recordDNS(t)
	state := filepath.Join(t.TempDir(), "client.state.json")
	st := clientState{Addresses: []netip.Prefix{pfx("10.99.0.2/32")}, Routes: []netip.Prefix{pfx("0.0.0.0/0")}, MTU: 1280,
		DNS: []netip.Addr{server}, Servers: map[string][]netip.Addr{"server.test": {server}}}
	if err := writeJSON(state, st, 0o600); err != nil {
		t.Fatal(err)
	}
	o := &fakeOpener{}
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: &tunnel.Dialer{}, statePath: state}
	defer r.close()
	if err := r.block(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := r.protect(server); err != nil {
		t.Fatal(err)
	}
	if dns.nowOrNil() != nil {
		t.Fatal("last run's DNS on the server's address stayed in use after the dial pinned it")
	}
}

// An address Protect pinned counts as outside the tunnel while its pin
// is there, also after a later lookup of the server gave other
// addresses; a DNS server in use on it is dropped at once. Once the
// session runs to another address, that pin goes and the address is
// reached through the tunnel again.
func TestProtectedAddressPinnedUntilDropped(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.7")
	b := netip.MustParseAddr("198.51.100.9")
	dns, sets := recordDNS(t)
	o := &fakeOpener{}
	d := &tunnel.Dialer{}
	d.Prime("server.test", []netip.Addr{b})
	r := &clientRunner{openTUN: o.open, log: slog.New(slog.DiscardHandler), dns: dns,
		dialer: d, statePath: filepath.Join(t.TempDir(), "client.state.json")}
	defer r.close()
	if _, err := r.apply(killSwitchSettings(pfx("0.0.0.0/0"))); err != nil {
		t.Fatal(err)
	}
	// The system is on a DNS server at a (from last run, routed then).
	if err := dns.set([]netip.Addr{a, netip.MustParseAddr("10.0.0.53")}); err != nil {
		t.Fatal(err)
	}
	// A reconnect dials a: its pin takes a out of the tunnel.
	if err := r.protect(a); err != nil {
		t.Fatal(err)
	}
	if now := dns.nowOrNil(); slices.Contains(now, a) {
		t.Fatalf("still on a DNS server at an address just pinned outside the tunnel: %v", now)
	}
	if !slices.Contains(r.pinned(netip.Addr{}), a) {
		t.Fatal("an address Protect pinned is not counted as pinned")
	}
	// The session runs to b: a's pin goes, and a DNS server at a is
	// reached through the tunnel.
	s := &underlaySession{fakeSession: newFakeSession(), underlay: b}
	p := s.Params()
	p.Routes = []netip.Prefix{pfx("0.0.0.0/0")}
	p.DNS = []netip.Addr{a}
	if _, _, err := r.up(s, p); err != nil {
		t.Fatal(err)
	}
	if dev := o.opened()[0]; !slices.Contains(dev.dropped, b) {
		t.Fatalf("pins not dropped down to the session's: %v", dev.dropped)
	}
	if got := r.pinned(b); slices.Contains(got, a) {
		t.Fatalf("a pin that was dropped is still counted: %v", got)
	}
	if got := sets(); !slices.Equal(got[len(got)-1], []netip.Addr{a}) {
		t.Fatalf("the server's DNS, now through the tunnel, was not used: %v", got)
	}
	// A new interface has no pins from the old one.
	r.close()
	if got := r.pinned(netip.Addr{}); slices.Contains(got, a) {
		t.Fatalf("pins of a closed interface still listed: %v", got)
	}
}
