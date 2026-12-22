package tun

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// hostRoute returns the main table's host route for a, or "".
func hostRoute(t *testing.T, a netip.Addr) string {
	t.Helper()
	flag := "-4"
	if a.Is6() {
		flag = "-6"
	}
	out, err := output("ip", flag, "route", "show", "exact", netip.PrefixFrom(a, a.BitLen()).String())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// TestLinuxDropPinsExcept checks that only the session's own address keeps
// its route outside the tunnel once DropPinsExcept runs, and that Close
// removes the rest. It uses documentation ranges only.
func TestLinuxDropPinsExcept(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	keep := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("203.0.113.9")
	err = d.Configure(Settings{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")},
		Keep:      keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{keep, other} {
		if r := hostRoute(t, a); r == "" || strings.Contains(r, "dev "+d.Name()) {
			t.Fatalf("%s not pinned outside the tunnel: %q", a, r)
		}
	}
	d.DropPinsExcept(keep)
	if r := hostRoute(t, other); r != "" {
		t.Fatalf("pin for %s left after DropPinsExcept: %q", other, r)
	}
	if _, dev, err := currentRoute(other); err != nil || dev != d.Name() {
		t.Fatalf("%s does not go into the tunnel after DropPinsExcept: %s, %v", other, dev, err)
	}
	// A route that replaced a pin is not the pin: neither DropPinsExcept
	// nor Close removes it.
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	host := netip.PrefixFrom(other, 32).String()
	if err := run("ip", "route", "replace", host, "dev", "lo"); err != nil {
		t.Fatal(err)
	}
	defer run("ip", "route", "del", host, "dev", "lo")
	d.DropPinsExcept(keep)
	if r := hostRoute(t, other); !strings.Contains(r, "dev lo") {
		t.Fatalf("someone else's route for %s removed: %q", other, r)
	}
	if err := run("ip", "route", "del", host, "dev", "lo"); err != nil {
		t.Fatal(err)
	}
	if r := hostRoute(t, keep); r == "" {
		t.Fatal("pin for the session's address dropped")
	}
	// Protect adds the dropped one again when it is needed.
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	if r := hostRoute(t, other); r == "" {
		t.Fatalf("%s not pinned again", other)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{keep, other} {
		if r := hostRoute(t, a); r != "" {
			t.Fatalf("pin for %s left after Close: %q", a, r)
		}
	}
}

// TestLinuxExactRouteKeepsServerOutside checks that a tunnel route for
// exactly a pinned address (a /32, or a /128 for IPv6) never replaces the
// pin, which would send the server's own packets into the tunnel. With
// "ip route replace" the two are one routing entry. Once the pin is
// dropped, the tunnel route goes in after all. Documentation ranges only.
func TestLinuxExactRouteKeepsServerOutside(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	keep := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("203.0.113.9")
	exact := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }
	nets := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	outside := func(a netip.Addr) {
		t.Helper()
		if r := hostRoute(t, a); r == "" || strings.Contains(r, "dev "+d.Name()) {
			t.Fatalf("%s not kept outside the tunnel: %q", a, r)
		}
		if _, dev, err := currentRoute(a); err != nil || dev == d.Name() {
			t.Fatalf("%s goes into the tunnel: %s, %v", a, dev, err)
		}
	}
	inside := func(a netip.Addr) {
		t.Helper()
		if r := hostRoute(t, a); !strings.Contains(r, "dev "+d.Name()) {
			t.Fatalf("exact tunnel route for %s missing: %q", a, r)
		}
	}
	settings := func(extra ...netip.Prefix) Settings {
		return Settings{
			MTU:       1400,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
			Routes:    append(append([]netip.Prefix(nil), nets...), extra...),
			Keep:      keep,
		}
	}

	// The server pushes a route for exactly its own address.
	if err := d.Configure(settings(exact(keep))); err != nil {
		t.Fatal(err)
	}
	outside(keep)

	// An address pinned later (Protect before a dial) keeps its pin when
	// a later Configure brings an exact route for it.
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	outside(other)
	if err := d.Configure(settings(exact(keep), exact(other))); err != nil {
		t.Fatal(err)
	}
	outside(keep)
	outside(other)

	// Dropping the pin brings the tunnel route in.
	d.DropPinsExcept(keep)
	inside(other)
	outside(keep)

	// Protect for an address whose exact tunnel route is in place pins
	// it, and the next Configure does not put the tunnel route back.
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	outside(other)
	if err := d.Configure(settings(exact(keep), exact(other))); err != nil {
		t.Fatal(err)
	}
	outside(other)
	d.DropPinsExcept(keep)
	inside(other)

	// Without the exact route the address follows its network's route.
	if err := d.Configure(settings(exact(keep))); err != nil {
		t.Fatal(err)
	}
	if r := hostRoute(t, other); r != "" {
		t.Fatalf("exact route for %s left after Configure: %q", other, r)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{keep, other} {
		if r := hostRoute(t, a); r != "" {
			t.Fatalf("route for %s left after Close: %q", a, r)
		}
	}
}

// TestLinuxUnpinnedServerExactRoute: a route for exactly the server with
// no network around it leaves the server on the system's own route, with
// no pin. Dropping the other pins once the session is up must not put that
// tunnel route in.
func TestLinuxUnpinnedServerExactRoute(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	keep := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("203.0.113.9")
	err = d.Configure(Settings{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		Routes:    []netip.Prefix{netip.PrefixFrom(keep, 32), netip.MustParsePrefix("203.0.113.0/24")},
		Keep:      keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	d.DropPinsExcept(keep)
	if r := hostRoute(t, keep); r != "" {
		t.Fatalf("DropPinsExcept put in a route for the server: %q", r)
	}
	if _, dev, err := currentRoute(keep); err != nil || dev == d.Name() {
		t.Fatalf("server goes into the tunnel: %s, %v", dev, err)
	}
	if r := hostRoute(t, other); r != "" {
		t.Fatalf("pin for %s not dropped: %q", other, r)
	}
	// After a failed dial every pin goes (no address in use), and the
	// server's exact route may go in: nothing is up to leak through.
	// The next dial's Protect takes it out again.
	d.DropPinsExcept(netip.Addr{})
	if err := d.Protect(keep); err != nil {
		t.Fatal(err)
	}
	if _, dev, err := currentRoute(keep); err != nil || dev == d.Name() {
		t.Fatalf("server not taken out of the tunnel by Protect: %s, %v", dev, err)
	}
}

// TestLinuxBlockWithoutIPv6 checks that on an interface that cannot take
// IPv6 a blocked prefix gets a blackhole route, and that it goes when it
// is no longer blocked, not only at Close. Documentation ranges only.
func TestLinuxBlockWithoutIPv6(t *testing.T) {
	rootTest(t)
	if !hasIPv6() {
		t.Skip("this system has no IPv6")
	}
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ipv6 := func(off string) {
		t.Helper()
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+d.Name()+"/disable_ipv6", []byte(off), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ipv6("1")
	set := Settings{MTU: 1400, Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}
	blocked := set
	blocked.Block = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	route := func() string {
		t.Helper()
		out, err := output("ip", "-6", "route", "show", "exact", "2001:db8::/32")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hole := func() bool { return strings.Contains(route(), "blackhole") }
	for i := range 2 { // the second time changes nothing
		if err := d.Configure(blocked); err != nil {
			t.Fatal(err)
		}
		if !hole() {
			t.Fatalf("not blocked after Configure %d", i+1)
		}
	}
	// The interface takes IPv6 after all: its own route comes in the
	// blackhole's place, and stays.
	ipv6("0")
	for range 2 {
		if err := d.Configure(blocked); err != nil {
			t.Fatal(err)
		}
		if r := route(); !strings.Contains(r, "dev "+d.Name()) || strings.Contains(r, "blackhole") {
			t.Fatalf("the route is %q, want the interface's", r)
		}
	}
	ipv6("1") // takes the interface's IPv6 routes away
	if err := d.Configure(blocked); err != nil {
		t.Fatal(err)
	}
	if !hole() {
		t.Fatal("not blocked once the interface takes no IPv6 again")
	}
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if hole() {
		t.Fatal("still blocked after a Configure that blocks nothing")
	}
	if err := d.Configure(blocked); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if hole() {
		t.Fatal("still blocked after Close")
	}
}
