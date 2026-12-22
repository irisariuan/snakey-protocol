package tun

import (
	"net"
	"net/netip"
	"slices"
	"strings"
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

// unusedNeighbours picks n addresses on the default interface's network,
// from the top down, each in its own /31 that holds neither the gateway,
// the runner's own address, nor any address in the ARP table.
func unusedNeighbours(t *testing.T, def routeInfo, n int) []netip.Addr {
	t.Helper()
	gw := def.gatewayAddr(t)
	arp, err := output("arp", "-an")
	if err != nil {
		t.Fatal(err)
	}
	ifi, err := net.InterfaceByName(def.iface)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, ad := range addrs {
		p, err := netip.ParsePrefix(ad.String())
		if err != nil || !p.Addr().Is4() || !p.Contains(gw) || p.Bits() > 28 {
			continue
		}
		top := netip.PrefixFrom(p.Masked().Addr(), p.Bits())
		// The last address of the network, then down in pairs.
		last := top.Addr()
		for c := last; top.Contains(c); c = c.Next() {
			last = c
		}
		for c := last.Prev().Prev(); top.Contains(c) && len(out) < n; c = c.Prev().Prev() {
			pair := netip.PrefixFrom(c, 31).Masked()
			used := pair.Contains(gw) || pair.Contains(p.Addr()) || pair.Addr() == top.Addr()
			for x := pair.Addr(); pair.Contains(x); x = x.Next() {
				used = used || strings.Contains(arp, "("+x.String()+")")
			}
			if !used {
				out = append(out, c)
			}
		}
	}
	if len(out) < n {
		t.Fatalf("no %d unused addresses next to the gateway %s on %s", n, gw, def.iface)
	}
	return out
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
	spare := unusedNeighbours(t, def, 2)
	onLink := spare[0]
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
	// A tunnel route for exactly the server's address is left out.
	set.Routes = append(set.Routes, netip.MustParsePrefix("198.18.0.0/15"), netip.PrefixFrom(keep, 32))
	if err := d.Configure(set); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, keep, keep.String()); r.iface != def.iface || !r.isHost(keep) {
		t.Fatalf("server pin lost on reconfigure: %+v", r)
	}

	// A network change: the pin still leads to the old network's
	// gateway (here an unused address on the same link, so the kernel
	// takes the route). Protect moves it to the current default route.
	if p := d.pins[other]; !p.viaDefault || p.gateway != def.gateway {
		t.Fatalf("pin record: %+v", p)
	}
	// The fake old gateway is outside every tunnel route, so the pin
	// stays on the real interface and the staleness check is what moves
	// it.
	old := spare[1]
	if err := run("route", "-n", "change", "-inet", "-host", other.String(), old.String()); err != nil {
		t.Fatal(err)
	}
	d.pins[other] = pinRoute{gateway: old.String(), iface: def.iface, viaDefault: true}
	if r := mustRoute(t, other, other.String()); r.gateway != old.String() || r.iface != def.iface {
		t.Fatalf("stale pin not in place: %+v", r)
	}
	if err := d.Protect(other); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, other, other.String()); r.gateway != def.gateway || !r.isHost(other) {
		t.Fatalf("stale pin not moved to the default route: %+v", r)
	}
	if p := d.pins[other]; p.gateway != def.gateway || !p.viaDefault {
		t.Fatalf("pin record not updated: %+v", p)
	}
	// A pin copied from a more specific route is stale once its
	// gateway is no longer a neighbour on that interface.
	if d.pinStaleLocked(other, pinRoute{gateway: old.String(), iface: def.iface}) {
		t.Fatal("pin through a neighbour on its interface taken as stale")
	}
	if !d.pinStaleLocked(other, pinRoute{gateway: old.String(), iface: "bogus0"}) {
		t.Fatal("pin through a gateway on another interface not taken as stale")
	}
	if !d.pinStaleLocked(other, pinRoute{gateway: "198.51.100.1", iface: def.iface}) {
		t.Fatal("pin through a gateway that is not a neighbour not taken as stale")
	}
	// An on-link pin is stale once the server is not on that interface's
	// network, but kept while the interface has no address at all.
	if d.pinStaleLocked(old, pinRoute{iface: def.iface, onLink: true}) {
		t.Fatal("on-link pin on the right interface taken as stale")
	}
	if !d.pinStaleLocked(other, pinRoute{iface: def.iface, onLink: true}) {
		t.Fatal("on-link pin for an address off that network not taken as stale")
	}
	if d.pinStaleLocked(other, pinRoute{iface: "bogus0", onLink: true}) {
		t.Fatal("on-link pin on an interface without addresses taken as stale")
	}

	// The pin Configure made for the server follows the default route
	// too.
	if p := d.pins[keep]; !p.viaDefault {
		t.Fatalf("server pin not marked as on the default route: %+v", p)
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

	// Once a session is up, only its own address keeps a route outside
	// the tunnel.
	d.DropPinsExcept(keep)
	for _, a := range []netip.Addr{other, onLink} {
		if r := mustRoute(t, a, a.String()); r.isHost(a) || r.iface != d.Name() {
			t.Fatalf("%s should go into the tunnel after DropPinsExcept: %+v", a, r)
		}
	}
	if r := mustRoute(t, keep, keep.String()); !r.isHost(keep) || r.iface != def.iface {
		t.Fatalf("pin for the session's address dropped: %+v", r)
	}

	// A tunnel route for exactly the server's address, left out while
	// it is pinned, goes in when every pin is dropped (a failed dial);
	// the next dial to the server must still be able to pin it.
	if !slices.Contains(d.excluded, netip.PrefixFrom(keep, 32)) {
		t.Fatalf("exact route for %s not left out: %v", keep, d.excluded)
	}
	d.DropPinsExcept(netip.Addr{})
	if r := mustRoute(t, keep, keep.String()); r.iface != d.Name() {
		t.Fatalf("%s/32 not in the tunnel after its pin was dropped: %+v", keep, r)
	}
	if err := d.Protect(keep); err != nil {
		t.Fatal(err)
	}
	if r := mustRoute(t, keep, keep.String()); r.iface != def.iface || !r.isHost(keep) {
		t.Fatalf("%s not pinned again: %+v", keep, r)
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

// addrsOf lists the interface's addresses, less IPv6 link-local ones.
func addrsOf(t *testing.T, name string) []netip.Addr {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, a := range list {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		if !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// TestDarwinAddressesChange checks that Configure keeps every address it
// is given and removes the ones a later call no longer has.
func TestDarwinAddressesChange(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	pp := netip.MustParsePrefix
	steps := []struct {
		addrs []netip.Prefix
		want  []string
	}{
		{[]netip.Prefix{pp("10.99.0.2/32"), pp("10.99.0.3/32"), pp("fd00:99::2/128")}, []string{"10.99.0.2", "10.99.0.3", "fd00:99::2"}},
		// Same again: nothing changes, no error.
		{[]netip.Prefix{pp("10.99.0.2/32"), pp("10.99.0.3/32"), pp("fd00:99::2/128")}, []string{"10.99.0.2", "10.99.0.3", "fd00:99::2"}},
		// One kept, one replaced, IPv6 replaced.
		{[]netip.Prefix{pp("10.99.0.3/32"), pp("10.99.0.4/32"), pp("fd00:99::3/128")}, []string{"10.99.0.3", "10.99.0.4", "fd00:99::3"}},
		{[]netip.Prefix{pp("10.99.0.5/32")}, []string{"10.99.0.5"}},
	}
	// A tunnel route (benchmarking range, unused) to check the source
	// address the system picks for it. A UDP connect sends nothing.
	route := netip.MustParsePrefix("198.18.0.0/15")
	// An address shorter than a host prefix adds its network to the
	// routes, but never into the caller's array.
	backing := make([]netip.Prefix, 1, 4)
	backing[0] = route
	given := Settings{MTU: 1400, Addresses: []netip.Prefix{pp("198.18.200.2/24")}, Routes: backing}
	if err := d.Configure(given); err != nil {
		t.Fatal(err)
	}
	if extra := backing[:2][1]; extra.IsValid() {
		t.Fatalf("Configure wrote %s into the caller's route array", extra)
	}
	onLinkNet := netip.MustParseAddr("198.18.200.9")
	if r := mustRoute(t, onLinkNet, onLinkNet.String()); r.iface != d.Name() || r.dest != "198.18.200.0" {
		t.Fatalf("on-link network of the address not routed into the tunnel: %+v", r)
	}
	for i, st := range steps {
		if err := d.Configure(Settings{MTU: 1400, Addresses: st.addrs, Routes: []netip.Prefix{route}}); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		var want []netip.Addr
		for _, w := range st.want {
			want = append(want, netip.MustParseAddr(w))
		}
		slices.SortFunc(want, netip.Addr.Compare)
		if got := addrsOf(t, d.Name()); !slices.Equal(got, want) {
			t.Fatalf("step %d: addresses %v, want %v", i, got, want)
		}
		c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 9})
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		src, _ := netip.AddrFromSlice(c.LocalAddr().(*net.UDPAddr).IP)
		c.Close()
		if !slices.Contains(want, src.Unmap()) {
			t.Fatalf("step %d: source address %s for the tunnel route, want one of %v", i, src, want)
		}
	}
}

// TestDarwinUnpinnedServerExactRoute: the server pushes a route for
// exactly the server's own address and nothing wider covers it, so
// Configure leaves it out without pinning. Dropping the other pins once
// the session is up must not send the server into the tunnel.
func TestDarwinUnpinnedServerExactRoute(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	server := netip.MustParseAddr("198.51.100.77")
	err = d.Configure(Settings{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		Routes:    []netip.Prefix{netip.PrefixFrom(server, 32), netip.MustParsePrefix("203.0.113.0/24")},
		Keep:      server,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.DropPinsExcept(server)
	if r := mustRoute(t, server, server.String()); r.iface == d.Name() {
		t.Fatalf("server sent into the tunnel: %+v", r)
	}
}

func TestRouteRefused(t *testing.T) {
	for out, want := range map[string]string{
		"add net 2001:db8::/32: gateway utun4\n": "",
		"add net 0.0.0.0: gateway utun4\n":       "",
		"route: writing to routing socket: Network is unreachable\nadd net 2001:db8::/32: gateway utun4: Network is unreachable\n": "Network is unreachable",
		"route: writing to routing socket: File exists\nadd net 10.0.0.0: gateway utun4: File exists\n":                            "File exists",
		"add host 2001:db8::1: gateway fe80::1%en0\n":                                                                              "",
	} {
		if got := routeRefused(out); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

// TestDarwinBlocksIPv6 checks that an interface with no IPv6 address, also
// one too small for IPv6 (MTU below 1280), takes a blocked IPv6 prefix.
// Documentation ranges only.
func TestDarwinBlocksIPv6(t *testing.T) {
	rootTest(t)
	for _, mtu := range []int{1400, 1200} {
		d, err := Open("", mtu)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if err := d.Configure(Settings{
			MTU:       mtu,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
			Block:     []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
		}); err != nil {
			t.Fatalf("MTU %d: %v", mtu, err)
		}
		out, err := output("route", "-n", "get", "-inet6", "2001:db8::1")
		if err != nil || !strings.Contains(out, "interface: "+d.Name()) {
			t.Fatalf("MTU %d: the blocked prefix goes elsewhere: %v\n%s", mtu, err, out)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDarwinBlocksBeforeAddresses checks the first run's block, which has
// no addresses yet, and that the session's address then takes the place of
// the stand-in. Documentation ranges only.
func TestDarwinBlocksBeforeAddresses(t *testing.T) {
	rootTest(t)
	d, err := Open("", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	blocks := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	goesIn := func(fam, a string) {
		t.Helper()
		out, err := output("route", "-n", "get", fam, a)
		if err != nil || !strings.Contains(out, "interface: "+d.Name()) {
			t.Fatalf("%s goes elsewhere: %v\n%s", a, err, out)
		}
	}
	check := func(want string) {
		t.Helper()
		goesIn("-inet", "198.51.100.9")
		goesIn("-inet6", "2001:db8::9")
		ifc, err := net.InterfaceByName(d.Name())
		if err != nil {
			t.Fatal(err)
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				got = append(got, p.Addr().String())
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("IPv4 addresses %v, want %s", got, want)
		}
	}
	for range 2 {
		if err := d.Configure(Settings{MTU: 1280, Block: blocks}); err != nil {
			t.Fatal(err)
		}
		check("192.0.0.8")
	}
	if err := d.Configure(Settings{MTU: 1280, Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}, Block: blocks}); err != nil {
		t.Fatal(err)
	}
	check("10.99.0.2")
}
