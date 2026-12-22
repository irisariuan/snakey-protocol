package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const defaultName = "utun"

// dummy4 is the IPv4 dummy address (RFC 7600, in IANA's registry of
// special addresses): no host has it.
var dummy4 = netip.MustParsePrefix("192.0.0.8/32")

// Configure applies the settings with ifconfig and route. It can be called
// again with new settings: what is new is added first, what is no longer
// wanted is removed after. The server pin and address changes are tested
// on a macOS runner (tun_darwin_test.go, CI job tun-macos).
func (d *Device) Configure(s Settings) error {
	if err := run("ifconfig", d.name, "mtu", strconv.Itoa(s.MTU), "up"); err != nil {
		return err
	}
	// The on-link routes of the addresses are appended below: never into
	// the caller's array (cmd/snakey passes the session's Params.Routes).
	s.Routes = slices.Clip(s.Routes)
	// macOS adds routes only to an interface that has an address of their
	// family ("Network is unreachable" otherwise). Where the settings
	// have none, as before the first connection, IPv4 gets a stand-in
	// that goes when a real address comes.
	lacks := func(v4 bool) bool {
		is := func(p netip.Prefix) bool { return p.Addr().Is4() == v4 }
		return (slices.ContainsFunc(s.Routes, is) || slices.ContainsFunc(s.Block, is)) && !slices.ContainsFunc(s.Addresses, is)
	}
	lacks6 := lacks(false)
	if lacks(true) {
		s.Addresses = append(slices.Clip(s.Addresses), dummy4)
	}
	var addedAddrs, addedRoutes []netip.Prefix
	// On a failure, what was added stays recorded: a retry must not add
	// it again ("route add" refuses a route that exists) and the next
	// Configure that works removes what is no longer wanted.
	fail := func(err error) error {
		d.addrs = keepTriedAddrs(d.addrs, addedAddrs)
		d.pmu.Lock() // Protect changes routes too
		d.routes = keepTried(d.routes, addedRoutes)
		d.pmu.Unlock()
		return err
	}
	for _, a := range s.Addresses {
		if a.Bits() < a.Addr().BitLen() {
			s.Routes = append(s.Routes, a.Masked())
		}
		if slices.Contains(d.addrs, a) {
			continue
		}
		// "alias" adds the address next to the others. Without it
		// ifconfig first deletes the interface's first address of the
		// family (network_cmds ifconfig.c setifaddr sets clearaddr; xnu
		// in.c SIOCDIFADDR falls back to the first IPv4 address), so a
		// second IPv4 address would replace the first.
		var err error
		if a.Addr().Is4() {
			// A utun interface is point-to-point: local and peer
			// address. The peer is set to the same address and real
			// reachability comes from the routes below.
			err = run("ifconfig", d.name, "inet", a.Addr().String(), a.Addr().String(), "netmask", "255.255.255.255", "alias")
		} else {
			err = run("ifconfig", d.name, "inet6", a.Addr().String(), "prefixlen", strconv.Itoa(a.Bits()), "alias")
		}
		if err != nil {
			return fail(err)
		}
		addedAddrs = append(addedAddrs, a)
	}
	routes := splitDefault(append(append([]netip.Prefix(nil), s.Routes...), s.Block...))
	// A tunnel route for exactly the server's address would be the same
	// routing entry as its pin (for IPv6 "-net a/128" and "-host a" are
	// one key and mask): leave it out, the server stays outside. Known
	// limit: an address pinned later whose exact route is already in
	// place cannot be pinned (the add fails, so the dial fails; nothing
	// leaves the tunnel).
	// DropPinsExcept adds such a route once the pin is gone.
	var excluded []netip.Prefix
	d.pmu.Lock()
	routes = slices.DeleteFunc(routes, func(r netip.Prefix) bool {
		if r.Bits() != r.Addr().BitLen() {
			return false
		}
		_, pinned := d.pins[r.Addr()]
		if pinned || r.Addr() == s.Keep.Unmap() {
			excluded = append(excluded, r)
			return true
		}
		return false
	})
	d.pmu.Unlock()
	if covers(routes, s.Keep) {
		// Pin the current route to the server before the tunnel's
		// routes take over, or the tunnel would try to run inside
		// itself.
		if err := d.pin(s.Keep); err != nil {
			return fail(err)
		}
	}
	if lacks6 && !d.linkLocal {
		// For IPv6 a link-local address does. It stays, as those macOS
		// makes next to a session's address do.
		if err := run("ifconfig", d.name, "inet6", "fe80::1%"+d.name, "prefixlen", "64", "alias"); err != nil {
			return fail(err)
		}
		d.linkLocal = true
	}
	for _, r := range routes {
		if slices.Contains(d.routes, r) {
			continue
		}
		if err := addRoute(family(r.Addr()), "-net", r.String(), "-interface", d.name); err != nil {
			return fail(err)
		}
		addedRoutes = append(addedRoutes, r)
	}
	for _, old := range d.routes {
		if !slices.Contains(routes, old) {
			run("route", "-n", "delete", family(old.Addr()), "-net", old.String(), "-interface", d.name)
		}
	}
	// Addresses the new settings no longer have go last, once the new
	// ones and their routes are in place. An address that only changed
	// its prefix length was updated in place above and stays.
	var gone []netip.Prefix
	for _, old := range d.addrs {
		if !slices.ContainsFunc(s.Addresses, func(a netip.Prefix) bool { return a.Addr() == old.Addr() }) {
			gone = append(gone, old)
		}
	}
	// A route keeps the interface address it was added with as its
	// source address (rt_ifa), and removing that address does not move
	// it. Point the tunnel's routes of that family at a new address
	// first: "route change" with -ifa updates the route in place, so
	// there is no moment without it (xnu rtsock.c RTM_CHANGE ->
	// rt_setif -> rtsetifa).
	for _, is4 := range []bool{true, false} {
		if !slices.ContainsFunc(gone, func(p netip.Prefix) bool { return p.Addr().Is4() == is4 }) {
			continue
		}
		i := slices.IndexFunc(s.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() == is4 })
		if i < 0 {
			// No address of this family is left. Its routes (say a
			// kill switch's block) keep the old source address but
			// still lead into the tunnel, so nothing leaks.
			continue
		}
		src := s.Addresses[i].Addr().String()
		for _, r := range routes {
			// An IPv6 /128 is sent without a mask (route.c
			// inet6_makenetandmask), so a change would hit the
			// longest match instead: leave those with the old
			// source address; they still lead into the tunnel.
			if r.Addr().Is4() == is4 && (is4 || r.Bits() < 128) {
				run("route", "-n", "change", family(r.Addr()), "-net", r.String(), "-interface", d.name, "-ifa", src)
			}
		}
	}
	addrs := append([]netip.Prefix(nil), s.Addresses...)
	for _, old := range gone {
		fam := "inet"
		if old.Addr().Is6() {
			fam = "inet6"
		}
		if err := run("ifconfig", d.name, fam, old.Addr().String(), "-alias"); err != nil {
			// Keep it on the list so that the next Configure tries
			// again. Not an error: the tunnel's routes are in place,
			// and failing here would tear them down.
			addrs = append(addrs, old)
		}
	}
	d.addrs = addrs
	d.pmu.Lock()
	d.routes, d.excluded = routes, excluded
	d.pmu.Unlock()
	if covers(routes, s.Keep) {
		// A network route the server was left on can be less specific
		// than one of the tunnel's routes; then it goes into the
		// tunnel now and needs a pin after all. Best effort: an error
		// here must not fail Configure once the routes are in place,
		// and Protect runs again before every dial.
		d.Protect(s.Keep)
	}
	return nil
}

// addRoute runs "route add" and says when the system refused the route:
// route itself ends with 0 all the same. One that is there already
// (another program's) is no error: the traffic goes where that one says.
func addRoute(args ...string) error {
	args = append([]string{"-n", "add"}, args...)
	cmd, cancel := Command("route", args...)
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err == nil {
		if why := routeRefused(string(out)); why != "" && why != "File exists" {
			err = errors.New(why)
		}
	}
	if err != nil {
		return fmt.Errorf("route %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// routeRefused is the reason in the output of a route command that was
// refused, else "". It prints "add net DEST: gateway GW" and, when
// refused, ": REASON" after that (Apple's network_cmds, route.c newroute).
func routeRefused(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "add ") {
			continue
		}
		if _, rest, ok := strings.Cut(line, ": gateway "); ok {
			if _, why, ok := strings.Cut(rest, ": "); ok {
				return strings.TrimSpace(why)
			}
		}
	}
	return ""
}

// pin adds a host route for a through the route the system uses for it
// right now. A route that goes into the tunnel is not used: the way out
// is found as in Protect. Nothing is added when a host route for a is
// already in place, or when a is on a directly connected network (more
// specific than the tunnel's split default routes; Configure checks again
// once the tunnel's routes are in place).
func (d *Device) pin(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	if d.closed {
		return nil
	}
	cur, err := routeGet(a, a.String())
	if err != nil {
		return err
	}
	if cur.iface == d.name {
		return d.pinOutsideLocked(a)
	}
	if cur.isHost(a) {
		return nil
	}
	if cur.gateway == "" {
		if def, err := d.defaultRoute(a); err != nil || def != cur {
			return nil // on-link network
		}
	}
	def, err := d.defaultRoute(a)
	return d.addPinLocked(a, cur, err == nil && def == cur)
}

// Protect makes sure a stays reachable outside the tunnel. If the routing
// table would send it into the tunnel, a route outside it is added: an
// on-link route when a is on a network one of the other interfaces is
// directly connected to, else a host route through the system's own
// default route. A pin it added earlier is checked against the network
// and moved when the network changed (a static route can outlive the
// network it was made on). It is safe to call often: it runs before
// every dial.
func (d *Device) Protect(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	if d.closed {
		return nil
	}
	cur, err := routeGet(a, a.String())
	if err != nil {
		return err
	}
	if cur.iface == d.name {
		return d.pinOutsideLocked(a)
	}
	p, ok := d.pins[a]
	if !ok || !cur.isHost(a) || time.Since(p.checked) < pinCheckEvery {
		// Someone else's route, the server's own network, or a pin
		// of ours checked a moment ago.
		return nil
	}
	p.checked = time.Now()
	d.pins[a] = p
	if !d.pinStaleLocked(a, p) {
		return nil
	}
	// The network changed under the pin (another Wi-Fi, a cable): it
	// still leads to the old network's gateway or interface.
	// Remove it and decide again: at home the server may now be on a
	// directly connected network and need no pin at all. Not moved with
	// "route change": without a mask the kernel changes whatever the
	// longest match finds (xnu rtsock.c RTM_CHANGE -> rt_lookup with no
	// netmask), and if the pin vanished meanwhile (in_ifadown on a link
	// going down) that is the tunnel's 0.0.0.0/1, which would then leave
	// the tunnel. Between delete and add the server's packets go into
	// the tunnel, which fails closed.
	d.deletePinRoutes(a)
	cur, err = routeGet(a, a.String())
	if err != nil || cur.iface == d.name {
		return d.pinOutsideLocked(a)
	}
	return nil
}

// pinCheckEvery limits how often Protect checks a pin against the network
// (each check runs the route program).
const pinCheckEvery = time.Second

// pinStaleLocked reports whether a pin of ours no longer fits the network.
// When it cannot be
// told (no default route, or the interface without an address for a
// moment while the Mac roams), the pin is kept. d.pmu is held.
func (d *Device) pinStaleLocked(a netip.Addr, p pinRoute) bool {
	switch {
	case p.onLink:
		now := d.onLinkIface(a)
		return now != p.iface && (now != "" || hasAddr(p.iface, a.Is4()))
	case p.viaDefault:
		def, err := d.defaultRoute(a)
		return err == nil && (def.gateway != p.gateway || def.iface != p.iface)
	case p.gateway != "":
		// Copied from a more specific route: stale once its gateway
		// is no longer a neighbour on the same interface.
		g, err := netip.ParseAddr(strings.Split(p.gateway, "%")[0])
		if err != nil {
			return false
		}
		r, err := routeGet(a, g.String())
		return err == nil && (r.iface != p.iface || r.gateway != "")
	default:
		return false
	}
}

// hasAddr reports whether the interface has an address of the family,
// other than an IPv6 link-local one.
func hasAddr(name string, is4 bool) bool {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, ad := range addrs {
		p, err := netip.ParsePrefix(ad.String())
		if err == nil && p.Addr().Is4() == is4 && !p.Addr().IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// DropPinsExcept must not run at the same time as Configure (the snakey
// client calls both from one flow).
//
// DropPinsExcept removes every route this device added to keep an address
// outside the tunnel, except the one for keep. A client calls it once its
// session is up with keep as the session's outer address: routes for
// addresses it tried and no longer uses (an old server address, a CDN
// address shared with other sites) would otherwise let traffic to them
// skip the tunnel until the device is closed.
func (d *Device) DropPinsExcept(keep netip.Addr) {
	keep = keep.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	for a := range d.pins {
		if a != keep {
			d.deletePinRoutes(a)
		}
	}
	// A tunnel route for exactly an address that was pinned was left
	// out by Configure; with the pin gone it goes in, or traffic to the
	// address would leave by the default route.
	d.excluded = slices.DeleteFunc(d.excluded, func(r netip.Prefix) bool {
		// keep stays outside even when it has no pin: Configure left
		// its exact route out because it is the server (Settings.Keep)
		// and nothing wider covered it.
		if _, pinned := d.pins[r.Addr()]; pinned || r.Addr() == keep {
			return false
		}
		if addRoute(family(r.Addr()), "-net", r.String(), "-interface", d.name) != nil {
			return false
		}
		d.routes = append(d.routes, r)
		return true
	})
}

// pinOutsideLocked pins a outside the tunnel. d.pmu is held.
func (d *Device) pinOutsideLocked(a netip.Addr) error {
	// A pin of ours that no longer keeps a outside goes first.
	d.deletePinRoutes(a)
	// So does a tunnel route for exactly a (DropPinsExcept adds those
	// back when it drops a's pin): it is the same key as the pin for
	// IPv6 and would make the add fail. Meanwhile a's packets follow the
	// next wider route; under the kill switch that is the tunnel.
	if r := netip.PrefixFrom(a, a.BitLen()); slices.Contains(d.routes, r) {
		if err := run("route", "-n", "delete", family(a), "-net", r.String(), "-interface", d.name); err != nil {
			return err
		}
		d.routes = slices.DeleteFunc(d.routes, func(x netip.Prefix) bool { return x == r })
		d.excluded = append(d.excluded, r)
	}
	if ifname := d.onLinkIface(a); ifname != "" && a.Is4() {
		// The tunnel's route is more specific than the network's own
		// route. A host route with a gateway would send a's packets to
		// the router (and the kernel refuses one whose gateway is a
		// itself, xnu route.c rt_setgate): add a cloning on-link route
		// instead, so the system resolves a's link address as usual.
		// IPv4 only: for IPv6 that form is not tested, and an IPv6
		// server is never the (link-local) gateway; it gets a host
		// route through the default route below.
		return d.addOnLinkPinLocked(a, ifname)
	}
	def, err := d.defaultRoute(a)
	if err != nil {
		return err
	}
	return d.addPinLocked(a, def, true)
}

// onLinkIface names the interface, other than the tunnel, that has an
// address on a network containing a, or "".
func (d *Device) onLinkIface(a netip.Addr) string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifi := range ifs {
		// Point-to-point interfaces (this and other tunnels) have no
		// neighbours to reach directly.
		if ifi.Name == d.name || ifi.Flags&net.FlagUp == 0 ||
			ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			p, err := netip.ParsePrefix(ad.String())
			if err != nil || p.Bits() == p.Addr().BitLen() {
				continue
			}
			if p.Masked().Contains(a) {
				return ifi.Name
			}
		}
	}
	return ""
}

// deletePinRoutes removes the route this device added for a, if any. It
// never sends a delete for a route it did not add: the kernel deletes by
// destination and mask alone, ignoring the gateway and interface (xnu
// route.c rtrequest RTM_DELETE -> rnh_deladdr), so such a delete could
// hit someone else's route. d.pmu is held.
func (d *Device) deletePinRoutes(a netip.Addr) {
	p, ok := d.pins[a]
	if !ok {
		return
	}
	// The pin can also vanish by itself (routes on an address go when
	// its link goes down): then a delete without a mask would take
	// whatever entry has the key a. Delete only what is still our pin.
	cur, err := routeGet(a, a.String())
	if err != nil {
		return // cannot tell; keep the record (a new add fails closed)
	}
	if cur.isHost(a) && cur.iface == p.iface && (p.onLink || cur.gateway == p.gateway) {
		var err error
		if p.onLink {
			err = run("route", "-n", "delete", family(a), "-net", netip.PrefixFrom(a, a.BitLen()).String(), "-interface", p.iface)
		} else {
			err = run("route", "-n", "delete", family(a), "-host", a.String())
		}
		if err != nil {
			return // still there: keep the record and its cleanup
		}
	}
	delete(d.pins, a)
	d.dropCleanup(a.String())
}

// addPinLocked adds the host route for a through r and records how to
// remove it. viaDefault says r is the system's default route, which the
// pin then follows when the network changes. d.pmu is held.
func (d *Device) addPinLocked(a netip.Addr, r routeInfo, viaDefault bool) error {
	fam, host := family(a), a.String()
	if err := run("route", append([]string{"-n", "add", fam, "-host", host}, r.via()...)...); err != nil {
		return err
	}
	d.recordPin(a, pinRoute{gateway: r.gateway, iface: r.iface, viaDefault: viaDefault})
	gw, iface := r.gateway, r.iface
	d.addCleanup(host, func() {
		// As in deletePinRoutes: only while it is still this pin.
		if cur, err := routeGet(a, host); err == nil && cur.isHost(a) && cur.iface == iface && cur.gateway == gw {
			run("route", "-n", "delete", fam, "-host", host)
		}
	})
	return nil
}

// addOnLinkPinLocked adds a cloning on-link route for a alone on ifname
// (IPv4), so the system resolves a's link address as for any neighbour.
// The root test checks that the route is used. d.pmu is held.
func (d *Device) addOnLinkPinLocked(a netip.Addr, ifname string) error {
	fam, host := family(a), netip.PrefixFrom(a, a.BitLen()).String()
	if err := run("route", "-n", "add", fam, "-net", host, "-interface", ifname, "-cloning"); err != nil {
		return err
	}
	d.recordPin(a, pinRoute{iface: ifname, onLink: true})
	d.addCleanup(a.String(), func() {
		run("route", "-n", "delete", fam, "-net", host, "-interface", ifname)
	})
	return nil
}

// recordPin remembers a route the device added for a. d.pmu is held.
func (d *Device) recordPin(a netip.Addr, p pinRoute) {
	if d.pins == nil {
		d.pins = make(map[netip.Addr]pinRoute)
	}
	d.pins[a] = p
}

// defaultRoute is the system's own default route for a's family: the
// 0.0.0.0/0 (or ::/0) entry itself, never the tunnel's 0.0.0.0/1. The
// route program sends "default" with a zero-length netmask, and with a
// netmask the kernel looks up that exact key and mask instead of the
// longest match (network_cmds route.c getaddr "default"; xnu rtsock.c
// RTM_GET -> rt_lookup with RTAX_NETMASK -> node_lookup ->
// rnh_lookup_args). A default route on the tunnel is refused.
func (d *Device) defaultRoute(a netip.Addr) (routeInfo, error) {
	r, err := routeGet(a, "default")
	if err != nil {
		return routeInfo{}, err
	}
	if r.iface == "" || r.iface == d.name {
		return routeInfo{}, fmt.Errorf("tun: no route to %s outside the tunnel", a)
	}
	return r, nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "-inet"
	}
	return "-inet6"
}

// routeInfo is what "route -n get" prints about the route it found.
type routeInfo struct {
	dest    string // "default", a network or a host address
	gateway string // empty when the route has no gateway (RTF_GATEWAY unset)
	iface   string
}

// via is how a host route through r names its next hop for the route
// program: the gateway, or the interface when r has none.
func (r routeInfo) via() []string {
	if r.gateway != "" {
		return []string{r.gateway}
	}
	return []string{"-interface", r.iface}
}

// isHost reports whether the route is a host route for a itself.
func (r routeInfo) isHost(a netip.Addr) bool {
	host, _, _ := strings.Cut(r.dest, "%")
	b, err := netip.ParseAddr(host)
	return err == nil && b.Unmap() == a
}

// routeGet asks the kernel which route it uses for dst ("default" for the
// default route itself) in a's family. Any other dst is looked up as a
// host: without "-host" the route program reads an address with a zero
// host part (10.0.0.0, or an IPv6 address whose low 64 bits are zero) as
// a network and asks for that exact network instead (route.c getaddr,
// inet6_makenetandmask; newroute drops the IPv6 mask for "-host").
func routeGet(a netip.Addr, dst string) (routeInfo, error) {
	args := []string{"-n", "get", family(a)}
	if dst != "default" {
		args = append(args, "-host")
	}
	out, err := output("route", append(args, dst)...)
	if err != nil {
		return routeInfo{}, err
	}
	r := parseRouteGet(out)
	if r.iface == "" {
		return routeInfo{}, fmt.Errorf("tun: no route to %s", dst)
	}
	return r, nil
}

// parseRouteGet reads the lines print_getmsg writes (network_cmds
// route.c): "destination:", "gateway:" (only for routes with a gateway)
// and "interface:".
func parseRouteGet(out string) routeInfo {
	var r routeInfo
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "destination":
			r.dest = v
		case "gateway":
			r.gateway = v
		case "interface":
			r.iface = v
		}
	}
	return r
}
