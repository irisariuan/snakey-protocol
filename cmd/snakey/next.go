package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/hop/inside"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// nextConfig names the server that this one passes its devices' traffic
// on to (package hop). This server is an ordinary device there.
type nextConfig struct {
	// Config is the client config for that server, as snakey setup client
	// writes it, relative to this file. What it says about routes, DNS
	// and the kill switch of this machine does not apply: only the
	// devices' traffic goes there.
	Config string `json:"config"`
	// Routes are the networks that go on. Empty means everything except
	// this server's tunnel network and the networks it announces itself
	// (routes, a default route not counted).
	Routes []netip.Prefix `json:"routes,omitempty"`
}

// hopRule is which destinations go to the next server.
func (c *serverConfig) hopRule() hop.Rule {
	var r hop.Rule
	for _, a := range c.Addresses {
		r.Own = append(r.Own, a.Masked())
	}
	r.Own = append(r.Own, c.Routes...)
	if c.Next != nil {
		r.Routes = c.Next.Routes
	}
	return r
}

// nextHop keeps a server connected to its next one.
type nextHop struct {
	next *hop.Next
	r    *clientRunner
	log  *slog.Logger
	// addresses are this server's own, as it started with them.
	addresses []netip.Prefix
	// changed is called when what devices are told changes. It may take
	// long (a stalled device), so it runs beside the session.
	changed func()
	news    chan struct{}

	mu sync.Mutex
	// known is what the next server announced last. It outlives the
	// session and the program (r.statePath), so that devices keep their
	// DNS servers.
	known clientState
	// turn counts what the next server said, and the ends of sessions.
	turn int

	// ownDNS is set when this server names DNS servers itself.
	ownDNS bool

	saving sync.Mutex // the state file

	// stack reaches the next server's pass service. up is set while
	// there is a session.
	stack *inside.Stack
	up    atomic.Bool
	http  *http.Client
	gate  netip.Addr // the next server's address in its tunnel; mu
}

// dnsWait is how long the next server may take to name its DNS servers:
// Viper brings them after the session started.
var dnsWait = 5 * time.Second

func newNextHop(c *serverConfig, dir string, deliver func([]byte), log *slog.Logger) (*nextHop, error) {
	path := rel(dir, c.Next.Config)
	var cc clientConfig
	cdir, err := loadConfig(path, &cc)
	if err != nil {
		return nil, fmt.Errorf("next: %w", err)
	}
	id, err := cc.Identity.load(cdir)
	if err != nil {
		return nil, fmt.Errorf("next: %w", err)
	}
	mtu, err := checkMTU(cc.MTU)
	if err != nil {
		return nil, fmt.Errorf("next: %w", err)
	}
	log = log.With("next", true)
	h := &nextHop{log: log, addresses: c.Addresses, ownDNS: len(c.DNS) > 0, news: make(chan struct{}, 1), r: &clientRunner{cfg: cc, log: log, configPath: path, mtu: mtu,
		dialer:    &tunnel.Dialer{Identity: id, ServerPin: cc.ServerPin, Shape: cc.Shape.policy(), Log: log},
		statePath: statePathOf(path)}}
	if h.r.targets, err = h.r.targetsOf(&cc); err != nil {
		return nil, fmt.Errorf("next: %w", err)
	}
	if b, err := os.ReadFile(h.r.statePath); err == nil {
		json.Unmarshal(b, &h.known)
	}
	for host, addrs := range h.known.Servers {
		h.r.dialer.Prime(host, addrs)
	}
	var gateways []netip.Addr
	for _, a := range c.Addresses {
		gateways = append(gateways, a.Addr())
	}
	h.next = hop.NewNext(c.hopRule(), gateways, deliver)
	if h.stack, err = inside.New(h.next); err != nil {
		return nil, fmt.Errorf("next: %w", err)
	}
	h.http = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: h.stack.DialContext, IdleConnTimeout: 30 * time.Second}}
	return h, nil
}

// params adds what lies behind the next server to what a device is told.
// The routes are the rule's and never fewer because the next server is
// unknown, down or carries less: what a device is not told, it sends over
// its own network.
func (h *nextHop) params(p tunnel.Params) tunnel.Params {
	rule := h.next.Rule()
	h.mu.Lock()
	dns := h.known.DNS
	h.mu.Unlock()
	routes := rule.Routes
	if len(routes) == 0 {
		routes = everything
	}
	has := func(v6 bool) bool {
		return slices.ContainsFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr().Is6() == v6 })
	}
	p.Routes = slices.Clone(p.Routes)
	for _, r := range routes {
		if has(r.Addr().Is6()) && !rule.Covered(r) && !slices.Contains(p.Routes, r) {
			p.Routes = append(p.Routes, r)
		}
	}
	if len(p.DNS) == 0 {
		for _, a := range dns {
			if has(a.Is6()) && rule.Onward(a) {
				p.DNS = append(p.DNS, a)
			}
		}
		p.Routes = withHosts(p.Routes, p.DNS)
	}
	return p
}

var everything = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}

// told takes what the next server says about the session.
func (h *nextHop) told(p tunnel.Params) {
	h.r.takeInvite(p.Invite)
	gates := pass.Gateways(p)
	if len(p.Gateways) > 0 {
		h.next.SetServers(p.Gateways)
	} else {
		h.next.SetServers(gates) // an older server: a guess
	}
	st := clientState{Addresses: p.Addresses, Routes: p.Routes, MTU: p.MTU, DNS: p.DNS, Servers: h.r.dialer.Known()}
	h.mu.Lock()
	h.gate = netip.Addr{}
	if len(gates) > 0 {
		h.gate = gates[0]
	}
	h.turn++
	if turn := h.turn; len(st.DNS) == 0 && len(h.known.DNS) > 0 {
		st.DNS = h.known.DNS
		time.AfterFunc(dnsWait, func() { h.noDNS(turn) })
	}
	same := slices.Equal(st.DNS, h.known.DNS)
	h.known = st
	ownDNS := h.ownDNS
	h.mu.Unlock()
	if !same && !ownDNS && len(st.DNS) > 0 && !slices.ContainsFunc(st.DNS, h.next.Rule().Onward) {
		h.log.Warn("the next server's DNS servers have addresses that are this server's own network, so devices get none from it; name others in dns, or use different tunnel networks", "dns", st.DNS)
	}
	h.save(same)
}

// noDNS believes that the next server has no DNS servers any more, unless
// it said something else since turn.
func (h *nextHop) noDNS(turn int) {
	h.mu.Lock()
	if h.turn != turn {
		h.mu.Unlock()
		return
	}
	h.known.DNS = nil
	h.mu.Unlock()
	h.save(false)
}

func (h *nextHop) save(same bool) {
	h.saving.Lock()
	defer h.saving.Unlock()
	h.mu.Lock()
	st := h.known
	h.mu.Unlock()
	if err := writeJSONAtomic(h.r.statePath, st, 0o600); err != nil {
		h.log.Warn("could not save what the next server announced", "err", err)
	}
	if !same {
		select {
		case h.news <- struct{}{}:
		default: // already on its way
		}
	}
}

// uncarried returns one of the networks that go on although the next
// server does not carry all of it.
func (h *nextHop) uncarried(p tunnel.Params) (netip.Prefix, bool) {
	within := func(r netip.Prefix) bool {
		return slices.ContainsFunc(p.Routes, func(o netip.Prefix) bool { return o.Bits() <= r.Bits() && o.Contains(r.Addr()) })
	}
	want := h.next.Rule().Routes
	if len(want) == 0 {
		want = everything
	}
	for _, r := range want {
		has := slices.ContainsFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr().Is4() == r.Addr().Is4() })
		if !has || within(r) {
			continue
		}
		if r.Bits() == 0 {
			// Written as two halves?
			low, high := netip.PrefixFrom(r.Addr(), 1), netip.MustParsePrefix("128.0.0.0/1")
			if r.Addr().Is6() {
				high = netip.MustParsePrefix("8000::/1")
			}
			if within(low) && within(high) {
				continue
			}
		}
		return r, true
	}
	return netip.Prefix{}, false
}

// onward is the way to the next server's pass service (pass.Service).
func (h *nextHop) onward(auth.Device) (*pass.Onward, error) {
	h.mu.Lock()
	gate := h.gate
	h.mu.Unlock()
	if !h.up.Load() {
		return nil, pass.WhyDown
	}
	if !gate.IsValid() {
		return nil, pass.WhyUnknown
	}
	h.r.mu.Lock()
	cc := h.r.cfg
	h.r.mu.Unlock()
	return &pass.Onward{Name: "next", Client: &pass.Client{Gateway: gate, HTTP: h.http}, Token: tokenFor(&cc, pass.Issued{}, true), Rule: h.next.Rule()}, nil
}

// run connects to the next server, again and again, until ctx ends.
func (h *nextHop) run(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.news:
				h.changed()
			}
		}
	}()
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := h.once(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		h.log.Warn("no connection to the next server; traffic for it is dropped meanwhile", "retry", backoff, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (h *nextHop) once(ctx context.Context) error {
	h.r.mu.Lock()
	targets := h.r.targets
	h.r.dialer.ServerPin = h.r.cfg.ServerPin
	h.r.mu.Unlock()
	s, err := transport.Dial(ctx, targets, h.r.dialer, 0)
	if err != nil {
		return err
	}
	defer s.Close()
	p := s.Params()
	h.log.Info("connected to the next server", "protocol", transport.ProtocolName(s.Transport()), "server", s.Peer(),
		"addresses", p.Addresses, "routes", p.Routes, "dns", p.DNS, "mtu", p.MTU)
	if r, ok := h.uncarried(p); ok {
		h.log.Warn("the next server does not carry everything that is passed on to it; the rest is refused. To leave it with the devices, name the networks with snakey next set -routes", "network", r)
	}
	// Connections of an earlier session would wait for their timeout.
	h.http.CloseIdleConnections()
	h.up.Store(true)
	defer h.up.Store(false)
	defer func() {
		h.mu.Lock()
		h.turn++
		h.mu.Unlock()
	}()
	return h.next.Serve(ctx, s, h.told)
}

const nextUsage = `usage: snakey next [command] [-dir DIR]

  show                 which server this one passes traffic on to
  set [-routes NETS]   pass devices' traffic on to another snakey server; the
                       first time it asks for that server's icons or invite
  off                  stop passing traffic on

-routes 10.0.0.0/8,192.168.7.0/24 passes only these networks on. Without it
everything goes on, except the networks this server announces itself.
-dir is this server's folder, as for snakey device.`

// nextDir is the folder, inside the server's, with this server's keys and
// config as a device of the next one.
const nextDir = "next"

// nextCmd handles "snakey next ...".
func nextCmd(args []string) error {
	verb := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	if verb == "help" {
		fmt.Println(nextUsage)
		return nil
	}
	o := deviceOptions{mustRestart: true}
	fs := flag.NewFlagSet("next "+verb, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, nextUsage) }
	fs.StringVar(&o.dir, "dir", "", "the server's folder, as given to snakey setup")
	routes := fs.String("routes", "", "set: only these networks go on, separated by commas")
	fs.BoolVar(&o.restart, "restart", false, "restart the installed server service without asking")
	fs.BoolVar(&o.noRestart, "no-restart", false, "leave the installed server service as it is")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New(nextUsage)
	}
	if o.dir == "" {
		o.dir = findServerDir()
	}
	d := &deviceCmd{w: newWizard(os.Stdin, os.Stdout), o: o, restart: restartServerFor}
	return d.next(verb, *routes)
}

func (d *deviceCmd) next(verb, routes string) error {
	switch verb {
	case "show":
		return d.nextShow()
	case "set":
		return d.nextSet(routes)
	case "off":
		return d.change(func(c *serverConfig) error {
			if c.Next == nil {
				return errors.New("this server does not pass traffic on")
			}
			d.w.say("Devices' traffic will leave from this server again. The keys in %s stay for the next time.",
				filepath.Dir(rel(d.o.dir, c.Next.Config)))
			c.Next = nil
			return nil
		})
	}
	return fmt.Errorf("unknown command %q\n%s", verb, nextUsage)
}

func (d *deviceCmd) nextShow() error {
	c, err := d.load()
	if err != nil {
		return err
	}
	if c.Next == nil {
		d.w.say("This server does not pass traffic on. To chain it to another one: snakey next set")
		return nil
	}
	path := rel(d.o.dir, c.Next.Config)
	var cc clientConfig
	if _, err := loadConfig(path, &cc); err != nil {
		return err
	}
	targets, err := cc.targets(tunnel.DefaultMTU)
	if err != nil {
		return err
	}
	var hosts []string
	for _, t := range targets {
		for _, h := range targetHosts(t) {
			if h != "" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	d.w.say("Next server: %s (%s)", strings.Join(hosts, ", "), path)
	if len(c.Next.Routes) > 0 {
		d.w.say("Passed on:   %v", c.Next.Routes)
	} else {
		d.w.say("Passed on:   everything except this server's own networks")
	}
	return nil
}

func (d *deviceCmd) nextSet(routes string) error {
	var nets []netip.Prefix
	for _, s := range strings.FieldsFunc(routes, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("-routes: %q is not a network like 10.0.0.0/8", s)
		}
		nets = append(nets, p.Masked())
	}
	if _, err := d.load(); err != nil {
		return err
	}
	file := filepath.Join(nextDir, "client.json")
	dir := filepath.Join(d.o.dir, nextDir)
	if _, err := os.Stat(filepath.Join(d.o.dir, file)); err == nil {
		d.w.say("Using the next server set up before in %s. For another one, move that folder away first.", dir)
	} else if err := clientSetup(d.w.in, d.w.out, dir, true); err != nil {
		return err
	}
	return d.change(func(c *serverConfig) error {
		c.Next = &nextConfig{Config: file, Routes: nets}
		return nil
	})
}
