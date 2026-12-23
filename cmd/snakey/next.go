package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/hop"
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
	// changed is called when what devices are told changes.
	changed func()

	mu sync.Mutex
	// known is what the next server announced last. It outlives the
	// session, and the program (r.statePath): devices that were told
	// fewer routes while there is no session would send the rest over
	// their own network.
	known clientState
}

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
	h := &nextHop{log: log, r: &clientRunner{cfg: cc, log: log, configPath: path, mtu: mtu,
		dialer:    &tunnel.Dialer{Identity: id, ServerPin: cc.ServerPin, Shape: cc.Shape.policy(), Log: log},
		statePath: strings.TrimSuffix(path, filepath.Ext(path)) + ".state.json"}}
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
	return h, nil
}

// params adds what lies behind the next server to what a device is told.
func (h *nextHop) params(p tunnel.Params) tunnel.Params {
	rule := h.next.Rule()
	h.mu.Lock()
	routes, dns := h.known.Routes, h.known.DNS
	h.mu.Unlock()
	if len(rule.Routes) > 0 {
		routes = rule.Routes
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

// told takes what the next server says about the session.
func (h *nextHop) told(p tunnel.Params) {
	h.r.takeInvite(p.Invite)
	st := clientState{Addresses: p.Addresses, Routes: p.Routes, MTU: p.MTU, DNS: p.DNS, Servers: h.r.dialer.Known()}
	h.mu.Lock()
	same := slices.Equal(st.Routes, h.known.Routes) && slices.Equal(st.DNS, h.known.DNS)
	h.known = st
	h.mu.Unlock()
	if err := writeJSONAtomic(h.r.statePath, st, 0o600); err != nil {
		h.log.Warn("could not save what the next server announced", "err", err)
	}
	if !same {
		h.changed()
	}
}

// run connects to the next server, again and again, until ctx ends.
func (h *nextHop) run(ctx context.Context) {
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
