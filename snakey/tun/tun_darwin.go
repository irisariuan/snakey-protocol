package tun

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const defaultName = "utun"

// Configure applies the settings with ifconfig and route. The server pin
// is tested on a macOS runner (tun_darwin_test.go, CI job tun-macos).
func (d *Device) Configure(s Settings) error {
	if err := run("ifconfig", d.name, "mtu", strconv.Itoa(s.MTU), "up"); err != nil {
		return err
	}
	for _, a := range s.Addresses {
		var err error
		if a.Addr().Is4() {
			// A utun interface is point-to-point: local and peer
			// address. The peer is set to the same address and real
			// reachability comes from the routes below.
			err = run("ifconfig", d.name, "inet", a.Addr().String(), a.Addr().String(), "netmask", "255.255.255.255")
		} else {
			err = run("ifconfig", d.name, "inet6", a.Addr().String(), "prefixlen", strconv.Itoa(a.Bits()))
		}
		if err != nil {
			return err
		}
		if a.Bits() < a.Addr().BitLen() {
			s.Routes = append(s.Routes, a.Masked())
		}
	}
	routes := splitDefault(append(append([]netip.Prefix(nil), s.Routes...), s.Block...))
	if covers(routes, s.Keep) {
		// Pin the current route to the server before the tunnel's
		// routes take over, or the tunnel would try to run inside
		// itself.
		if err := d.pin(s.Keep); err != nil {
			return err
		}
	}
	for _, r := range routes {
		if slices.Contains(d.routes, r) {
			continue
		}
		if err := run("route", "-n", "add", family(r.Addr()), "-net", r.String(), "-interface", d.name); err != nil {
			return err
		}
	}
	for _, old := range d.routes {
		if !slices.Contains(routes, old) {
			run("route", "-n", "delete", family(old.Addr()), "-net", old.String(), "-interface", d.name)
		}
	}
	d.addrs = append([]netip.Prefix(nil), s.Addresses...)
	d.routes = routes
	if covers(routes, s.Keep) {
		// A network route the server was left on can be less specific
		// than one of the tunnel's routes; then it goes into the
		// tunnel now and needs a host route after all.
		return d.Protect(s.Keep)
	}
	return nil
}

// pin adds a host route for a through the route the system uses for it
// right now. A route that goes into the tunnel is not used: the system's
// default route is, as in Protect. Nothing is added when a host route for
// a is already in place, or when a is on a directly connected network
// (more specific than the tunnel's split default routes).
func (d *Device) pin(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	cur, err := routeGet(a, a.String())
	if err != nil {
		return err
	}
	if cur.iface == d.name {
		return d.pinOutsideLocked(a)
	}
	if cur.isHost(a) || (cur.gateway == "" && cur.dest != "default") {
		return nil
	}
	return d.addPinLocked(a, cur)
}

// Protect makes sure a stays reachable outside the tunnel. If the routing
// table would send it into the tunnel, a host route through the system's
// own default route is added. It is safe to call often.
func (d *Device) Protect(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	cur, err := routeGet(a, a.String())
	if err != nil {
		return err
	}
	if cur.iface != d.name {
		return nil
	}
	return d.pinOutsideLocked(a)
}

// pinOutsideLocked pins a to the system's default route. d.pmu is held.
func (d *Device) pinOutsideLocked(a netip.Addr) error {
	def, err := d.defaultRoute(a)
	if err != nil {
		return err
	}
	// A host route for a that leads into the tunnel (left from an older
	// interface or added by hand) would beat the new one: remove it.
	run("route", "-n", "delete", family(a), "-host", a.String())
	return d.addPinLocked(a, def)
}

// addPinLocked adds the host route for a through r and records how to
// remove it. d.pmu is held.
func (d *Device) addPinLocked(a netip.Addr, r routeInfo) error {
	fam, host := family(a), a.String()
	args := []string{"-n", "add", fam, "-host", host}
	if r.gateway != "" {
		args = append(args, r.gateway)
	} else {
		args = append(args, "-interface", r.iface)
	}
	if err := run("route", args...); err != nil {
		return err
	}
	d.addCleanup(host, func() { run("route", "-n", "delete", fam, "-host", host) })
	return nil
}

// defaultRoute is the system's own default route for a's family.
//
// "route get default" asks for the 0.0.0.0/0 (or ::/0) entry itself: the
// route program sends the destination with a zero-length netmask, and the
// kernel then looks up that exact key and mask instead of the longest
// match (network_cmds route.c getaddr "default"; xnu rtsock.c RTM_GET ->
// rt_lookup with RTAX_NETMASK -> node_lookup -> rnh_lookup_args). Asking
// for 0.0.0.0 without the mask would find the tunnel's own 0.0.0.0/1.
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

// isHost reports whether the route is a host route for a itself.
func (r routeInfo) isHost(a netip.Addr) bool {
	host, _, _ := strings.Cut(r.dest, "%")
	b, err := netip.ParseAddr(host)
	return err == nil && b.Unmap() == a
}

// routeGet asks the kernel which route it uses for dst ("default" for the
// default route itself) in a's family.
func routeGet(a netip.Addr, dst string) (routeInfo, error) {
	out, err := output("route", "-n", "get", family(a), dst)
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
