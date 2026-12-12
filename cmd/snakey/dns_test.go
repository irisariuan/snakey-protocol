package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseNetworksetup(t *testing.T) {
	services := parseServices("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\n")
	if want := []string{"Wi-Fi", "Thunderbolt Bridge", "USB 10/100/1000 LAN"}; !slices.Equal(services, want) {
		t.Fatalf("services = %q", services)
	}
	if got := parseDNSServers("There aren't any DNS Servers set on Wi-Fi.\n"); !slices.Equal(got, []string{"Empty"}) {
		t.Fatalf("none set = %q", got)
	}
	if got := parseDNSServers("192.168.1.1\n2001:db8::1\n"); !slices.Equal(got, []string{"192.168.1.1", "2001:db8::1"}) {
		t.Fatalf("set = %q", got)
	}
}

func TestServerRoutesItsDNS(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	dns := []netip.Addr{netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("1.1.1.1")}
	got := withHosts(routes, dns)
	want := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("1.1.1.1/32")}
	if !slices.Equal(got, want) {
		t.Fatalf("routes = %v", got)
	}
	if len(routes) != 1 {
		t.Fatal("the server's own route list was changed")
	}
}
