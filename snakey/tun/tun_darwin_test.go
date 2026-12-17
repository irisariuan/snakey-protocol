package tun

import (
	"net/netip"
	"os"
	"testing"
)

func TestParseRouteGet(t *testing.T) {
	out := `   route to: default
destination: default
       mask: default
    gateway: 192.168.64.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
	r := parseRouteGet(out)
	if r != (routeInfo{dest: "default", gateway: "192.168.64.1", iface: "en0"}) {
		t.Fatalf("got %+v", r)
	}
	// An on-link host: no gateway line.
	r = parseRouteGet("   route to: 192.168.64.1\ndestination: 192.168.64.1\n  interface: en0\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n")
	if r.gateway != "" || r.iface != "en0" || !r.isHost(netip.MustParseAddr("192.168.64.1")) {
		t.Fatalf("got %+v", r)
	}
	r = parseRouteGet("destination: fe80::1%en0\n  interface: en0\n")
	if !r.isHost(netip.MustParseAddr("fe80::1")) {
		t.Fatalf("scoped address not read: %+v", r)
	}
}

// rootTest skips unless the test runs as root with SNAKEY_TUN_ROOT=1: it
// makes a real utun interface and changes the routing table (CI only).
func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("SNAKEY_TUN_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root and SNAKEY_TUN_ROOT=1")
	}
}

func mustRoute(t *testing.T, a netip.Addr, dst string) routeInfo {
	t.Helper()
	r, err := routeGet(a, dst)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestDarwinServerStaysOutside checks the server pin with the tunnel's
// routes in place, including one that covers 0.0.0.0 itself: a lookup of
// 0.0.0.0 by longest match then finds the tunnel, the default route must
// still be found.
func TestDarwinServerStaysOutside(t *testing.T) {
	rootTest(t)
	v4 := netip.IPv4Unspecified()
	def := mustRoute(t, v4, "default")
	if def.gateway == "" {
		t.Skipf("default route has no gateway: %+v", def)
	}
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	keep := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("203.0.113.9")
	set := Settings{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/8"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		},
		Keep: keep,
	}
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, v4, "0.0.0.0"); r.iface != d.Name() {
		t.Fatalf("0.0.0.0 should match the tunnel's 0.0.0.0/8 by longest match: %+v", r)
	}
	if r, err := d.defaultRoute(v4); err != nil || r.iface != def.iface || r.gateway != def.gateway {
		t.Fatalf("default route = %+v, %v; want %+v", r, err, def)
	}
	if r := mustRoute(t, keep, keep.String()); r.iface != def.iface || r.gateway != def.gateway || !r.isHost(keep) {
		t.Fatalf("server not pinned outside the tunnel: %+v", r)
	}
	if r := mustRoute(t, other, other.String()); r.iface != d.Name() {
		t.Fatalf("%s should go into the tunnel: %+v", other, r)
	}
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, other, other.String()); r.iface != def.iface || r.gateway != def.gateway || !r.isHost(other) {
		t.Fatalf("Protect did not pin %s outside: %+v", other, r)
	}
	// Protect again: nothing to do, no error.
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}

	// Configure again with the pin in place: the existing host route is
	// kept, not added a second time (which fails with "File exists").
	set.Routes = append(set.Routes, netip.MustParsePrefix("10.100.0.0/16"))
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, keep, keep.String()); r.iface != def.iface || !r.isHost(keep) {
		t.Fatalf("server pin lost on reconfigure: %+v", r)
	}

	// Close removes the pins.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{keep, other} {
		if r := mustRoute(t, a, a.String()); r.isHost(a) {
			t.Fatalf("pin for %s left after Close: %+v", a, r)
		}
	}
}
