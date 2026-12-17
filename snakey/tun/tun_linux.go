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
		d.routes = keepTried(d.routes, applied)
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
	if covers(routes, s.Keep) {
		// Pin the current route to the server before the tunnel's
		// routes take over, or the tunnel would try to run inside
		// itself.
		if err := d.pin(s.Keep); err != nil {
			return fail(err)
		}
	}
	blockOnly := splitDefault(s.Block)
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
				d.addCleanup(key, func() { run("ip", "route", "del", "blackhole", key) })
				continue
			}
		}
		if err != nil {
			return fail(err)
		}
		applied = append(applied, r)
	}
	for _, old := range d.routes {
		if !slices.Contains(applied, old) {
			run("ip", "route", "del", old.String(), "dev", d.name)
		}
	}
	for _, old := range d.addrs {
		if !slices.Contains(s.Addresses, old) {
			run("ip", "addr", "del", old.String(), "dev", d.name)
		}
	}
	d.addrs = append([]netip.Prefix(nil), s.Addresses...)
	d.routes = applied
	return nil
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
	host := netip.PrefixFrom(a, a.BitLen()).String()
	if err := run("ip", pinArgs("replace", host, via, dev)...); err != nil {
		return err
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
