package tun

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const defaultName = "snakey0"

// Configure applies the settings with the ip tool (iproute2 or BusyBox).
func (d *Device) Configure(s Settings) error {
	if err := run("ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(s.MTU), "up"); err != nil {
		return err
	}
	for _, a := range s.Addresses {
		if err := run("ip", "addr", "add", a.String(), "dev", d.name); err != nil {
			return err
		}
	}
	routes := splitDefault(s.Routes)
	if covers(routes, s.Keep) {
		// Pin the current route to the server before the tunnel's
		// routes take over, or the tunnel would try to run inside
		// itself.
		via, dev, err := currentRoute(s.Keep)
		if err != nil {
			return err
		}
		host := netip.PrefixFrom(s.Keep, s.Keep.BitLen()).String()
		args := []string{"route", "replace", host}
		if via != "" {
			args = append(args, "via", via)
		}
		args = append(args, "dev", dev)
		if err := run("ip", args...); err != nil {
			return err
		}
		d.cleanup = append(d.cleanup, func() { run("ip", "route", "del", host, "dev", dev) })
	}
	for _, r := range routes {
		if onLink(s.Addresses, r) {
			continue
		}
		if err := run("ip", "route", "replace", r.String(), "dev", d.name); err != nil {
			return err
		}
	}
	return nil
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
