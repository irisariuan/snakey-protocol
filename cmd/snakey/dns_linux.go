package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// resolvConf is a variable so tests can point it elsewhere.
var resolvConf = "/etc/resolv.conf"

// usesResolved reports whether lookups here go to systemd-resolved: its
// stub resolver is the only server in /etc/resolv.conf (the file as this
// process sees it; `ip netns exec` may put another one in its place), and
// resolvectl is there to configure it.
func usesResolved() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	b, err := os.ReadFile(resolvConf)
	if err != nil {
		return false
	}
	return stubOnly(string(b))
}

// stubOnly reports whether every nameserver line names resolved's stub
// (127.0.0.53, or 127.0.0.54 in its proxy mode).
func stubOnly(conf string) bool {
	n := 0
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			if f[1] != "127.0.0.53" && f[1] != "127.0.0.54" {
				return false
			}
			n++
		}
	}
	return n > 0
}

// setDNS: with systemd-resolved, the tunnel interface gets the servers and
// the "~." routing domain, so every lookup goes to them (resolved.conf(5),
// resolvectl(1)); resolved forgets them when the interface goes away.
// Without it, /etc/resolv.conf is rewritten in place (in place, not by
// rename, so it also works when the file is bind-mounted, as `ip netns
// exec` does).
func setDNS(d *systemDNS, servers []netip.Addr) error {
	if usesResolved() {
		if err := d.saveBackup(dnsBackup{Method: "resolved"}); err != nil {
			return err
		}
		if _, err := command("resolvectl", append([]string{"dns", d.iface}, addrStrings(servers)...)...); err != nil {
			return err
		}
		if _, err := command("resolvectl", "domain", d.iface, "~."); err != nil {
			return err
		}
		// Older systemd has no default-route verb; "~." alone is enough
		// there.
		command("resolvectl", "default-route", d.iface, "true")
		return nil
	}
	old, err := os.ReadFile(resolvConf)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := d.saveBackup(dnsBackup{Method: "resolv.conf", ResolvConf: string(old)}); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Written by snakey while its tunnel is up; the old file comes back when it stops.\n")
	for _, s := range servers {
		fmt.Fprintf(&b, "nameserver %s\n", s)
	}
	return os.WriteFile(resolvConf, []byte(b.String()), 0o644)
}

func restoreDNS(d *systemDNS, bk dnsBackup) error {
	switch bk.Method {
	case "resolved":
		// The interface may be gone already, which also clears it.
		command("resolvectl", "revert", d.iface)
		return nil
	case "resolv.conf":
		return os.WriteFile(resolvConf, []byte(bk.ResolvConf), 0o644)
	}
	return fmt.Errorf("unknown DNS backup method %q", bk.Method)
}
