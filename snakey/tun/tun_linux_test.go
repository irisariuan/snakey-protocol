package tun

import (
	"net/netip"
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
