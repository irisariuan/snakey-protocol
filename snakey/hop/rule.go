// Package hop lets a snakey server pass its devices' traffic on to a next
// server, so that several servers form a chain:
//
//	device ══▶ server A ══▶ server B ══▶ server C ──▶ internet
//
// Each server is an ordinary device of the one after it: it holds one
// session there and has one tunnel address there. Next takes the packets
// that go on, gives them that address (NAT, in this program, so nothing
// has to be set up in the system's firewall) and takes the answers back.
// Each session of the chain is encrypted on its own, so a server in the
// middle can read what it passes on, as the server at the end can.
package hop

import (
	"net/netip"
	"slices"
)

// Rule says which destinations a server passes on to its next server.
type Rule struct {
	// Own are the networks the server serves itself: its tunnel networks
	// and the routes it announces for its own side. The more specific of
	// Own and Routes wins, and Own wins a tie; but a default route in Own
	// always gives way.
	Own []netip.Prefix `json:"own,omitempty"`
	// Routes are the networks that go to the next server. Empty means
	// everything that is not in Own.
	Routes []netip.Prefix `json:"routes,omitempty"`
}

// Equal reports whether two rules say the same.
func (r Rule) Equal(o Rule) bool {
	return slices.Equal(r.Own, o.Own) && slices.Equal(r.Routes, o.Routes)
}

// Onward reports whether packets to dst go to the next server. Those that
// mean something on one link only (multicast, link-local and such) never
// do.
func (r Rule) Onward(dst netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.IsGlobalUnicast() {
		return false
	}
	route := 0
	if len(r.Routes) > 0 {
		route = longest(r.Routes, dst)
	}
	own := longest(r.Own, dst)
	if own <= 1 {
		// A default route, also when written as its two halves.
		own = -1
	}
	return route >= 0 && route > own
}

// longest returns the length of the most specific prefix that holds a, or
// -1.
func longest(ps []netip.Prefix, a netip.Addr) int {
	best := -1
	for _, p := range ps {
		if p.Bits() > best && p.Contains(a) {
			best = p.Bits()
		}
	}
	return best
}

// Covered reports whether the whole of p stays with the server, so that
// there is no point in announcing it as a route of the next one.
func (r Rule) Covered(p netip.Prefix) bool {
	return p.Bits() > 1 && slices.ContainsFunc(r.Own, func(o netip.Prefix) bool {
		return o.Bits() > 1 && o.Bits() <= p.Bits() && o.Contains(p.Addr())
	})
}
