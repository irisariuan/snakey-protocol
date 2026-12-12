package main

import "strings"

// parseServices reads `networksetup -listallnetworkservices`.
func parseServices(out string) []string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var s []string
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if i == 0 || l == "" {
			continue // "An asterisk (*) denotes that a network service is disabled."
		}
		s = append(s, strings.TrimPrefix(l, "*"))
	}
	return s
}

// parseDNSServers reads `networksetup -getdnsservers <service>`: one
// address per line, or a sentence ("There aren't any DNS Servers set on
// Wi-Fi.") when none are set, which -setdnsservers spells "Empty".
func parseDNSServers(out string) []string {
	var s []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.Contains(l, " ") {
			return []string{"Empty"}
		}
		s = append(s, l)
	}
	if len(s) == 0 {
		return []string{"Empty"}
	}
	return s
}
