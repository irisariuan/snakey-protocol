package tun

import (
	"net"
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
	// The IPv6 default route: the kernel's RTA_DST prints as "::".
	r = parseRouteGet("   route to: ::\ndestination: ::\n       mask: default\n    gateway: fe80::1%en0\n  interface: en0\n")
	if r != (routeInfo{dest: "::", gateway: "fe80::1%en0", iface: "en0"}) {
		t.Fatalf("got %+v", r)
	}
	r = parseRouteGet("destination: fe80::1%en0\n  interface: en0\n")
	if !r.isHost(netip.MustParseAddr("fe80::1")) {
		t.Fatalf("scoped address not read: %+v", r)
	}
}

// rootTest skips unless the test runs as root with SNAKEY_TUN_ROOT=1: it
// makes a real utun interface and changes the routing table (CI only).
// With the variable set the test fails instead of skipping, so a CI job
// cannot pass without running it.
func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("SNAKEY_TUN_ROOT") != "1" {
		t.Skip("needs root and SNAKEY_TUN_ROOT=1")
	}
	if os.Geteuid() != 0 {
		t.Fatal("SNAKEY_TUN_ROOT=1 but not running as root")
	}
}

// unusedNeighbour picks an address on the default interface's network
// whose /31 holds neither the gateway nor the runner's own address.
func unusedNeighbour(t *testing.T, def routeInfo) netip.Addr {
	t.Helper()
	gw := def.gatewayAddr(t)
	ifi, err := net.InterfaceByName(def.iface)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range addrs {
		p, err := netip.ParsePrefix(ad.String())
		if err != nil || !p.Addr().Is4() || !p.Contains(gw) || p.Bits() > 29 {
			continue
		}
		for c := p.Masked().Addr().Next().Next(); p.Contains(c); c = c.Next().Next() {
			pair := netip.PrefixFrom(c, 31).Masked()
			if !pair.Contains(gw) && !pair.Contains(p.Addr()) {
				return c
			}
		}
	}
	t.Fatalf("no network of %s holds the gateway %s", def.iface, gw)
	return netip.Addr{}
}

func (r routeInfo) gatewayAddr(t *testing.T) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(r.gateway)
	if err != nil {
		t.Fatal(err)
	}
	return a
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
// routes in place, including one over 0.0.0.0/8 (the default route must
// still be found), and a server on the local network behind a more
// specific tunnel route. It only uses documentation and benchmarking
// ranges and an unused address of the runner's own network, so the
// runner's traffic is not touched.
func TestDarwinServerStaysOutside(t *testing.T) {
	rootTest(t)
	v4 := netip.IPv4Unspecified()
	def := mustRoute(t, v4, "default")
	if def.gateway == "" {
		t.Fatalf("default route has no gateway: %+v", def)
	}
	onLink := unusedNeighbour(t, def)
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
			netip.PrefixFrom(onLink, 31).Masked(),
		},
		Keep: keep,
	}
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, v4, "0.1.2.3"); r.iface != d.Name() {
		t.Fatalf("0.1.2.3 should match the tunnel's 0.0.0.0/8: %+v", r)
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
	set.Routes = append(set.Routes, netip.MustParsePrefix("198.18.0.0/15"))
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, keep, keep.String()); r.iface != def.iface || !r.isHost(keep) {
		t.Fatalf("server pin lost on reconfigure: %+v", r)
	}

	// A neighbour on the runner's own network, covered by a tunnel
	// route more specific than the network's: pinned on-link, without
	// the gateway.
	if r := mustRoute(t, onLink, onLink.String()); r.iface != d.Name() {
		t.Fatalf("%s should go into the tunnel first: %+v", onLink, r)
	}
	if err := d.Protect(onLink); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, onLink, onLink.String()); r.iface != def.iface || r.gateway != "" {
		t.Fatalf("%s not pinned on-link: %+v", onLink, r)
	}

	// Close removes the pins.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{keep, other, onLink} {
		if r := mustRoute(t, a, a.String()); r.isHost(a) {
			t.Fatalf("pin for %s left after Close: %+v", a, r)
		}
	}
}
