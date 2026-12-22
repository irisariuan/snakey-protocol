package tun

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

const defaultName = "snakey0"

// blackhole starts the cleanup keys of the routes that drop what the
// interface cannot take.
const blackhole = "blackhole "

// hasIPv6 reports whether the kernel has IPv6 at all.
func hasIPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

// Configure applies the settings with the ip tool (iproute2 or BusyBox).
// It can be called again with new settings: what is new is added first,
// what is no longer wanted is removed after.
func (d *Device) Configure(s Settings) error {
	if err := run("ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(s.MTU), "up"); err != nil {
		return err
	}
	var addedAddrs, applied []netip.Prefix
	// On a failure, what was added stays recorded, so that the next
	// Configure that works removes what is no longer wanted.
	fail := func(err error) error {
		d.addrs = keepTried(d.addrs, addedAddrs)
		if len(applied) > 0 {
			// Only after routes were written, with pmu held, as
			// Protect and DropPinsExcept change routes under it.
			d.routes = keepTried(d.routes, applied)
		}
		return err
	}
	for _, a := range s.Addresses {
		if slices.Contains(d.addrs, a) {
			continue
		}
		if err := run("ip", "addr", "replace", a.String(), "dev", d.name); err != nil {
			return fail(err)
		}
		addedAddrs = append(addedAddrs, a)
	}
	wanted := append([]netip.Prefix(nil), s.Routes...)
	for _, b := range s.Block {
		if b.Addr().Is6() && !hasIPv6() {
			continue
		}
		wanted = append(wanted, b)
	}
	routes := splitDefault(wanted)
	// A tunnel route for exactly a pinned address (a /32, or /128 for
	// IPv6) is the same routing entry as its pin, so "ip route replace"
	// would swap the pin for the tunnel and send the server's own
	// packets into the tunnel: leave such routes out, the address stays
	// outside. DropPinsExcept adds them once the pin is gone.
	d.pmu.Lock()
	routes, excluded := d.withoutPinnedLocked(routes, s.Keep)
	d.pmu.Unlock()
	if covers(routes, s.Keep) {
		// Pin the current route to the server before the tunnel's
		// routes take over, or the tunnel would try to run inside
		// itself.
		if err := d.pin(s.Keep); err != nil {
			return fail(err)
		}
	}
	blockOnly := splitDefault(s.Block)
	var holes []string // blocked by a blackhole route now
	// Held while the routes are written: a Protect running meanwhile
	// for a dial must not have its new pin replaced by a tunnel route.
	d.pmu.Lock()
	defer d.pmu.Unlock()
	// Again: an address may have been pinned since.
	routes, more := d.withoutPinnedLocked(routes, s.Keep)
	excluded = append(excluded, more...)
	for _, r := range routes {
		if onLink(s.Addresses, r) {
			continue
		}
		err := run("ip", "route", "replace", r.String(), "dev", d.name)
		if err != nil && slices.Contains(blockOnly, r) {
			// The interface cannot take this route (IPv6 can be
			// switched off per interface). A route that drops the
			// traffic does the same job without the interface.
			if err = run("ip", "route", "replace", "blackhole", r.String()); err == nil {
				key := r.String()
				d.addCleanup(blackhole+key, func() { run("ip", "route", "del", "blackhole", key) })
				holes = append(holes, blackhole+key)
				continue
			}
		}
		if err != nil {
			return fail(err)
		}
		// If a blackhole was there, this route has taken its place. Its
		// undo would delete this one: for IPv6 the kernel does not look
		// at a route's type (net/ipv6/route.c, ip6_route_del).
		d.dropCleanup(blackhole + r.String())
		applied = append(applied, r)
	}
	for _, old := range d.routes {
		if !slices.Contains(applied, old) {
			run("ip", "route", "del", old.String(), "dev", d.name)
		}
	}
	d.undoExcept(blackhole, holes)
	for _, old := range d.addrs {
		if !slices.Contains(s.Addresses, old) {
			run("ip", "addr", "del", old.String(), "dev", d.name)
		}
	}
	d.addrs = append([]netip.Prefix(nil), s.Addresses...)
	d.routes, d.excluded = applied, excluded
	return nil
}

// withoutPinnedLocked splits off the routes for exactly keep or an
// address this device pinned. d.pmu is held.
func (d *Device) withoutPinnedLocked(routes []netip.Prefix, keep netip.Addr) (kept, excluded []netip.Prefix) {
	keep = keep.Unmap()
	for _, r := range routes {
		if r.Bits() == r.Addr().BitLen() {
			if _, pinned := d.pins[r.Addr()]; pinned || r.Addr() == keep {
				excluded = append(excluded, r)
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept, excluded
}

// pin adds a host route for a through the route the system uses for it
// right now, which must not be the tunnel.
func (d *Device) pin(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	if d.closed {
		return nil
	}
	via, dev, err := currentRoute(a)
	if err != nil {
		return err
	}
	if dev == d.name {
		return d.protectLocked(a)
	}
	return d.addPinLocked(a, via, dev)
}

// Protect makes sure a stays reachable outside the tunnel. If the routing
// table would send it into the tunnel, a host route through the system's
// own default route is added. It is safe to call often, and it follows the
// system's default route when the network changes.
func (d *Device) Protect(a netip.Addr) error {
	a = a.Unmap()
	d.pmu.Lock()
	defer d.pmu.Unlock()
	if d.closed {
		return nil
	}
	return d.protectLocked(a)
}

// protectLocked is Protect with d.pmu held.
func (d *Device) protectLocked(a netip.Addr) error {
	_, dev, err := currentRoute(a)
	if err != nil {
		return err
	}
	if dev != d.name {
		return nil
	}
	flag := "-4"
	if a.Is6() {
		flag = "-6"
	}
	out, err := output("ip", flag, "route", "show", "default")
	if err != nil {
		return err
	}
	line, _, _ := strings.Cut(out, "\n")
	var via, gwDev string
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			via = f[i+1]
		case "dev":
			gwDev = f[i+1]
		}
	}
	if gwDev == "" || gwDev == d.name {
		return fmt.Errorf("tun: no route to %s outside the tunnel", a)
	}
	return d.addPinLocked(a, via, gwDev)
}

// addPinLocked adds the host route for a and records it. d.pmu is held.
func (d *Device) addPinLocked(a netip.Addr, via, dev string) error {
	exact := netip.PrefixFrom(a, a.BitLen())
	host := exact.String()
	// A tunnel route for exactly a is the same routing entry: the
	// replace below swaps it for the pin in one step. Keep the books
	// right so it is not deleted as ours later; DropPinsExcept adds it
	// back when it drops this pin.
	if err := run("ip", pinArgs("replace", host, via, dev)...); err != nil {
		return err
	}
	if slices.Contains(d.routes, exact) {
		d.routes = slices.DeleteFunc(d.routes, func(x netip.Prefix) bool { return x == exact })
		d.excluded = append(d.excluded, exact)
	}
	if d.pins == nil {
		d.pins = make(map[netip.Addr]pinRoute)
	}
	d.pins[a] = pinRoute{gateway: via, iface: dev}
	// Undone with the same next hop, so a route that replaced the pin
	// meanwhile is left alone.
	del := pinArgs("del", host, via, dev)
	d.addCleanup(host, func() { run("ip", del...) })
	return nil
}

func pinArgs(verb, host, via, dev string) []string {
	args := []string{"route", verb, host}
	if via != "" {
		args = append(args, "via", via)
	}
	return append(args, "dev", dev)
}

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
	for a, p := range d.pins {
		if a == keep {
			continue
		}
		host := netip.PrefixFrom(a, a.BitLen()).String()
		// Only the route as this device added it: same next hop.
		if err := run("ip", pinArgs("del", host, p.gateway, p.iface)...); err != nil {
			if d.ownsLocked(a, p) {
				continue // still there: keep the record and its cleanup
			}
		}
		delete(d.pins, a)
		d.dropCleanup(host)
	}
	// A tunnel route for exactly an address that was pinned was left
	// out; with the pin gone it goes in, or traffic to the address
	// would leave by the system's own route. Not for keep: its exact
	// route was left out even when nothing else covered keep (so keep
	// never got a pin), and it must stay out of the tunnel.
	d.excluded = slices.DeleteFunc(d.excluded, func(r netip.Prefix) bool {
		if _, pinned := d.pins[r.Addr()]; pinned || r.Addr() == keep {
			return false
		}
		if run("ip", "route", "replace", r.String(), "dev", d.name) != nil {
			return false
		}
		d.routes = append(d.routes, r)
		return true
	})
}

// ownsLocked reports whether the host route for a is still the one this
// device added (same next hop). When that cannot be read it says yes, so
// the record is kept rather than a route forgotten. d.pmu is held.
func (d *Device) ownsLocked(a netip.Addr, p pinRoute) bool {
	flag := "-4"
	if a.Is6() {
		flag = "-6"
	}
	out, err := output("ip", flag, "route", "show", "exact", netip.PrefixFrom(a, a.BitLen()).String())
	if err != nil {
		return true
	}
	for line := range strings.SplitSeq(out, "\n") {
		var via, dev string
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "via":
				via = f[i+1]
			case "dev":
				dev = f[i+1]
			}
		}
		if dev == p.iface && via == p.gateway {
			return true
		}
	}
	return false
}

// onLink reports whether the kernel already added this route when the
// interface got its address.
func onLink(addrs []netip.Prefix, r netip.Prefix) bool {
	for _, a := range addrs {
		if a.Masked() == r && a.Bits() < a.Addr().BitLen() {
			return true
		}
	}
	return false
}

// currentRoute asks the kernel how it reaches a today.
func currentRoute(a netip.Addr) (via, dev string, err error) {
	out, err := output("ip", "route", "get", a.String())
	if err != nil {
		return "", "", err
	}
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			via = f[i+1]
		case "dev":
			dev = f[i+1]
		}
	}
	if dev == "" {
		return "", "", fmt.Errorf("tun: no route to %s", a)
	}
	return via, dev, nil
}
