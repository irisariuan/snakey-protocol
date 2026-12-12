package tun

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const defaultName = "utun"

// Configure applies the settings with ifconfig and route.
//
// This file compiles but has not been run on a Mac yet.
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
		gw, err := currentGateway(s.Keep)
		if err != nil {
			return err
		}
		fam := family(s.Keep)
		if err := run("route", "-n", "add", fam, "-host", s.Keep.String(), gw); err != nil {
			return err
		}
		keep := s.Keep.String()
		d.addCleanup(keep, func() { run("route", "-n", "delete", fam, "-host", keep) })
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
	return nil
}

// Protect makes sure a stays reachable outside the tunnel. See the Linux
// version; like the rest of this file it has not been run on a Mac yet.
func (d *Device) Protect(a netip.Addr) error {
	a = a.Unmap()
	out, err := output("route", "-n", "get", family(a), a.String())
	if err != nil {
		return err
	}
	if !strings.Contains(out, "interface: "+d.name) {
		return nil
	}
	gw, err := currentGateway(netip.IPv4Unspecified())
	if a.Is6() {
		gw, err = currentGateway(netip.IPv6Unspecified())
	}
	if err != nil {
		return err
	}
	fam, host := family(a), a.String()
	run("route", "-n", "delete", fam, "-host", host)
	if err := run("route", "-n", "add", fam, "-host", host, gw); err != nil {
		return err
	}
	d.addCleanup(host, func() { run("route", "-n", "delete", fam, "-host", host) })
	return nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "-inet"
	}
	return "-inet6"
}

func currentGateway(a netip.Addr) (string, error) {
	out, err := output("route", "-n", "get", family(a), a.String())
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "gateway" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("tun: no gateway to %s", a)
}
