package main

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// TestNextSetAndOff chains one server to another with the wizard and undoes
// it.
func TestNextSetAndOff(t *testing.T) {
	setup := func(dir, network string) string {
		var out bytes.Buffer
		if err := runSetup(answers("2", "443", "vpn.example.com", "y", "7443", "y", "7443", network, "2", "", ""), &out, dir); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		return out.String()
	}
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	setup(a, "10.99.0.1/24")
	said := setup(b, "10.98.0.1/24")
	line := said[strings.LastIndex(said, invitePrefix):]
	line = strings.TrimSpace(strings.SplitN(line, "\n", 2)[0])

	var out bytes.Buffer
	cmd := func(in ...string) *deviceCmd {
		return &deviceCmd{w: newWizard(answers(in...), &out), o: deviceOptions{dir: a, mustRestart: true}}
	}
	if err := cmd("tokyo", line, "").next("set", "10.0.0.0/8,192.168.7.1/24"); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), deviceCodePrefix) || strings.Contains(out.String(), "snakey client -config") {
		t.Errorf("the wizard said\n%s", out.String())
	}
	var c serverConfig
	if _, err := loadConfig(filepath.Join(a, serverFile), &c); err != nil {
		t.Fatal(err)
	}
	if c.Next == nil || !slices.Equal(c.Next.Routes, prefixes("10.0.0.0/8", "192.168.7.0/24")) {
		t.Fatalf("next is %+v", c.Next)
	}
	h, err := newNextHop(&c, a, func([]byte) {}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.r.targets) == 0 {
		t.Error("no way to the next server")
	}
	out.Reset()
	if err := cmd().next("show", ""); err != nil || !strings.Contains(out.String(), "vpn.example.com") {
		t.Errorf("show: %v\n%s", err, out.String())
	}
	if err := cmd().next("off", ""); err != nil {
		t.Fatal(err)
	}
	c = serverConfig{}
	if _, err := loadConfig(filepath.Join(a, serverFile), &c); err != nil || c.Next != nil {
		t.Errorf("still on: %v %+v", err, c.Next)
	}
	// On again: the keys are used again, nothing is asked.
	if err := cmd().next("set", ""); err != nil {
		t.Fatal(err)
	}
	if err := cmd().next("set", "nonsense"); err == nil {
		t.Error("took nonsense for a network")
	}
}

func TestNextParams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.state.json")
	h := &nextHop{news: make(chan struct{}, 1), log: slog.New(slog.DiscardHandler), r: &clientRunner{log: slog.New(slog.DiscardHandler), statePath: path, dialer: &tunnel.Dialer{}}}
	h.next = hop.NewNext(hop.Rule{Own: prefixes("10.99.0.0/24", "192.168.1.0/24")}, nil, func([]byte) {})
	changed := func() bool {
		select {
		case <-h.news:
			return true
		default:
			return false
		}
	}
	own := tunnel.Params{Addresses: prefixes("10.99.0.2/32"), Routes: prefixes("10.99.0.0/24", "192.168.1.0/24")}
	all := prefixes("10.99.0.0/24", "192.168.1.0/24", "0.0.0.0/0")
	// Before the next server was ever reached, devices must not send
	// beside the tunnel what will go there.
	if p := h.params(own); !slices.Equal(p.Routes, all) {
		t.Errorf("routes %v while the next server is unknown", p.Routes)
	}
	told := tunnel.Params{Routes: prefixes("0.0.0.0/0", "::/0", "10.99.0.0/24"), DNS: []netip.Addr{netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("9.9.9.9")}}
	h.told(told)
	if !changed() {
		t.Error("devices not told")
	}
	h.told(told)
	if changed() {
		t.Error("devices told again")
	}
	if st, err := os.ReadFile(path); err != nil || !strings.Contains(string(st), "0.0.0.0/0") {
		t.Errorf("not remembered: %v %s", err, st)
	}
	p := h.params(own)
	// No IPv6 for a device without an IPv6 address, and not the next
	// server's DNS on an address that means this server here.
	if !slices.Equal(p.Routes, all) || !slices.Equal(p.DNS, []netip.Addr{netip.MustParseAddr("9.9.9.9")}) {
		t.Errorf("routes %v, dns %v", p.Routes, p.DNS)
	}
	if len(own.Routes) != 2 {
		t.Error("changed the server's own list")
	}
	own.DNS = []netip.Addr{netip.MustParseAddr("192.168.1.1")}
	if p := h.params(own); !slices.Equal(p.DNS, own.DNS) {
		t.Errorf("the server's own DNS gave way to %v", p.DNS)
	}

	// The next server lost its own next one: fewer routes. Devices keep
	// theirs; and Viper names the DNS servers a moment later.
	defer func(d time.Duration) { dnsWait = d }(dnsWait)
	dnsWait = 50 * time.Millisecond
	own.DNS = nil
	late := tunnel.Params{Routes: prefixes("10.99.0.0/24")}
	h.told(late)
	if p := h.params(own); !slices.Equal(p.Routes, all) || len(p.DNS) != 1 || changed() {
		t.Errorf("routes %v, dns %v", p.Routes, p.DNS)
	}
	h.told(told)
	time.Sleep(3 * dnsWait)
	if p := h.params(own); len(p.DNS) != 1 || changed() {
		t.Errorf("dns %v after it was named again", p.DNS)
	}
	h.told(late)
	select {
	case <-h.news:
	case <-time.After(5 * time.Second):
		t.Error("the devices keep DNS servers that are gone")
	}
	if p := h.params(own); len(p.DNS) != 0 {
		t.Errorf("dns %v", p.DNS)
	}
}

func TestNextUncarried(t *testing.T) {
	h := &nextHop{next: hop.NewNext(hop.Rule{}, nil, func([]byte) {})}
	for routes, want := range map[string]bool{"0.0.0.0/0": false, "0.0.0.0/1 128.0.0.0/1": false, "10.0.0.0/8": true} {
		p := tunnel.Params{Addresses: prefixes("10.99.0.2/32"), Routes: prefixes(strings.Fields(routes)...)}
		if r, got := h.uncarried(p); got != want {
			t.Errorf("%s: %v %v", routes, r, got)
		}
	}
}
