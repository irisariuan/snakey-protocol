package main

import (
	"fmt"
	"net/netip"
)

// setDNS sets the servers on every network service with networksetup, as
// wg-quick does on macOS (wireguard-tools src/wg-quick/darwin.bash,
// set_dns/del_dns), remembering each service's old servers.
func setDNS(d *systemDNS, servers []netip.Addr) error {
	services, err := networkServices()
	if err != nil {
		return err
	}
	bk := dnsBackup{Method: "networksetup", Services: map[string][]string{}}
	for _, s := range services {
		out, err := command("networksetup", "-getdnsservers", s)
		if err != nil {
			return err
		}
		bk.Services[s] = parseDNSServers(out)
	}
	if err := d.saveBackup(bk); err != nil {
		return err
	}
	for _, s := range services {
		if _, err := command("networksetup", append([]string{"-setdnsservers", s}, addrStrings(servers)...)...); err != nil {
			return err
		}
	}
	return nil
}

func restoreDNS(d *systemDNS, bk dnsBackup) error {
	if bk.Method != "networksetup" {
		return fmt.Errorf("unknown DNS backup method %q", bk.Method)
	}
	var first error
	for s, old := range bk.Services {
		if _, err := command("networksetup", append([]string{"-setdnsservers", s}, old...)...); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// restoreDefaultDNS is for a backup that cannot be read: every service
// goes back to the DNS servers its network hands out ("Empty").
func restoreDefaultDNS(*systemDNS) error {
	services, err := networkServices()
	if err != nil {
		return err
	}
	var first error
	for _, s := range services {
		if _, err := command("networksetup", "-setdnsservers", s, "Empty"); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// networkServices lists the services networksetup knows. The first line
// of its output is a note; a leading "*" marks a disabled service.
func networkServices() ([]string, error) {
	out, err := command("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return parseServices(out), nil
}
