//go:build linux || darwin

package tun

import (
	"net/netip"
	"slices"
	"testing"
)

// A Configure that fails part way keeps what it added on top of what the
// device had, each prefix once.
func TestKeepTried(t *testing.T) {
	p := netip.MustParsePrefix
	had := []netip.Prefix{p("10.0.0.0/8"), p("0.0.0.0/1")}
	got := keepTried(had, []netip.Prefix{p("0.0.0.0/1"), p("172.16.0.0/12")})
	want := []netip.Prefix{p("10.0.0.0/8"), p("0.0.0.0/1"), p("172.16.0.0/12")}
	if !slices.Equal(got, want) {
		t.Fatalf("keepTried = %v, want %v", got, want)
	}
	got[0] = p("192.168.0.0/16")
	if had[0] != p("10.0.0.0/8") {
		t.Fatal("keepTried changed the slice it was given")
	}
}

// An address added again with another prefix length replaces the old entry.
func TestKeepTriedAddrs(t *testing.T) {
	p := netip.MustParsePrefix
	got := keepTriedAddrs([]netip.Prefix{p("10.99.0.2/32"), p("fd00::2/64")}, []netip.Prefix{p("fd00::2/48")})
	want := []netip.Prefix{p("10.99.0.2/32"), p("fd00::2/48")}
	if !slices.Equal(got, want) {
		t.Fatalf("keepTriedAddrs = %v, want %v", got, want)
	}
}
