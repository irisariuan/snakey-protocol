package krait

import (
	"context"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Two sides find each other over a link of any delay, without flooding it.
func TestSlowLinks(t *testing.T) {
	for _, rtt := range []time.Duration{0, 300 * time.Millisecond, 800 * time.Millisecond, 1200 * time.Millisecond, 2500 * time.Millisecond} {
		t.Run(fmt.Sprint(rtt), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), checksFor)
			defer cancel()
			ca, sa := netip.MustParseAddrPort("203.0.113.1:1000"), netip.MustParseAddrPort("203.0.113.2:2000")
			cc, sc := newCreds(), newCreds()
			var client, server *checker
			var n atomic.Int32
			link := func(to func() *checker, from, back netip.AddrPort) func([]byte, netip.AddrPort) {
				return func(pkt []byte, _ netip.AddrPort) {
					n.Add(1)
					time.AfterFunc(rtt/2, func() {
						if m, ok := parseSTUN(pkt); ok {
							c := to()
							c.handle(m, from, func(b []byte) { c.send(b, back) })
						}
					})
				}
			}
			any := func(netip.AddrPort) bool { return true }
			client = newChecker(cc, sc, true, link(func() *checker { return server }, ca, ca), any)
			server = newChecker(sc, cc, false, link(func() *checker { return client }, sa, sa), any)
			client.add(sa, false)
			server.add(ca, false)
			go server.run(ctx)
			start := time.Now()
			if got, ok := client.run(ctx); !ok || got != sa {
				t.Fatalf("no path in %v, %d packets", time.Since(start), n.Load())
			}
			if d := time.Since(start); d > rtt+500*time.Millisecond {
				t.Errorf("took %v", d)
			}
			if n.Load() > 100 {
				t.Errorf("%d packets sent", n.Load())
			}
		})
	}
}
