//go:build !linux && !darwin

package main

import (
	"errors"
	"net/netip"
)

func setDNS(*systemDNS, []netip.Addr) error {
	return errors.New("setting the system's DNS is not supported on this system")
}

func restoreDNS(*systemDNS, dnsBackup) error { return nil }

func restoreDefaultDNS(*systemDNS) error { return nil }
