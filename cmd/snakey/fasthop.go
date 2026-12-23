package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Fast hop: a client whose server passes traffic on to further ones
// (docs/HOPS.md) asks it for a pass for the last of them and has a direct
// session with that one beside its ordinary one. New connections take the
// direct one, those that began before it stay where they are, and while it
// is down new ones go the ordinary way.

// fastHop runs the direct session beside one ordinary session.
type fastHop struct {
	r    *clientRunner
	log  *slog.Logger
	main tunnel.Session
	next *hop.Next
	said string // the last thing logged about not having one
	// hops is how far to go: less than possible after the furthest
	// server could not be reached from here.
	hops int
}

// guestKeys are made anew each time the program starts: they are good for
// passes only, so there is no reason to keep them.
type guestKeys struct {
	id    tls.Certificate
	pin   string
	mamba mamba.Key
	pub   mamba.Key
}

func newGuestKeys() (*guestKeys, error) {
	cert, key, pin, err := auth.GenerateIdentity("fast-hop")
	if err != nil {
		return nil, err
	}
	id, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	priv, pub, err := mamba.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &guestKeys{id, pin, priv, pub}, nil
}

// fastHopWaits are the times between tries: after a session that ended,
// after a failure (doubled up to max).
var fastHopWaits = struct{ again, first, max time.Duration }{time.Second, 5 * time.Second, 5 * time.Minute}

// newFastHop returns the direct session's side, and the interface as the
// ordinary session is to see it.
func newFastHop(r *clientRunner, s tunnel.Session, p tunnel.Params, view tunnel.Device) (*fastHop, tunnel.Device) {
	bd, ok := view.(tunnel.BatchDevice)
	if !ok {
		return nil, view
	}
	from := slices.Clone(p.Gateways)
	if len(from) == 0 {
		// Only to say why a packet cannot go on.
		from = []netip.Addr{netip.MustParseAddr("192.0.0.8"), netip.MustParseAddr("100::8")}
	}
	f := &fastHop{r: r, log: r.log.With("fast_hop", true), main: s,
		next: hop.NewNext(hop.Rule{}, from, func(b []byte) { view.Write(b) })}
	f.next.DeliverBatch = func(pkts [][]byte) { bd.WriteBatch(pkts) }
	f.next.MTU = func(netip.Addr) int { return p.MTU }
	return f, &hop.TakingDevice{BatchDevice: bd, Next: f.next}
}

func (f *fastHop) run(ctx context.Context) {
	wait := fastHopWaits.first
	f.hops = pass.MaxHops
	for ctx.Err() == nil {
		up, err := f.once(ctx)
		if ctx.Err() != nil {
			return
		}
		sleep := wait
		if up {
			sleep, wait = fastHopWaits.again, fastHopWaits.first
			f.log.Info("the direct session ended; connections go through the chain", "err", err)
			f.said = ""
		} else {
			wait = min(wait*2, fastHopWaits.max)
			if err.Error() != f.said {
				f.said = err.Error()
				f.log.Warn("no direct session; connections go through the chain", "why", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(sleep):
		}
	}
}

// ask gets a pass from the server of the ordinary session.
func (f *fastHop) ask(ctx context.Context, k *guestKeys) (*pass.Client, pass.Issued, error) {
	err := errors.New("the server did not say its address")
	for _, gw := range pass.Gateways(f.main.Params()) {
		c := &pass.Client{Gateway: gw}
		var is pass.Issued
		if is, err = c.Issue(ctx, pass.Request{Name: "fast hop", Pin: k.pin, MambaKey: k.pub.String(), Hops: f.hops, NotHere: true}); err == nil {
			if is.Token == "" {
				c.Cancel(ctx, is.ID)
				return nil, is, errors.New("the server is an older version, which cannot do this")
			}
			return c, is, nil
		}
		var no *pass.Refusal
		if errors.As(err, &no) {
			break
		}
	}
	return nil, pass.Issued{}, err
}

func (f *fastHop) once(ctx context.Context) (up bool, err error) {
	if f.r.guest == nil {
		if f.r.guest, err = newGuestKeys(); err != nil {
			return false, err
		}
	}
	k := f.r.guest
	c, is, err := f.ask(ctx, k)
	if err != nil {
		return false, err
	}
	session := ctx
	defer func() {
		if session.Err() != nil {
			return // no way to the server; the pass ends by itself
		}
		cctx, cancel := context.WithTimeout(session, 5*time.Second)
		defer cancel()
		c.Cancel(cctx, is.ID)
	}()
	t, err := pass.ParseToken(is.Token)
	if err != nil {
		return false, err
	}
	cc := clientFromToken(t, "", "", k.mamba.String())
	f.r.mu.Lock() // a new invite changes cfg
	cc.Passthrough, cc.Shape = f.r.cfg.Passthrough, f.r.cfg.Shape
	f.r.mu.Unlock()
	targets, err := cc.targets(f.r.mtu)
	if err != nil {
		return false, err
	}
	dialer := &tunnel.Dialer{Identity: k.id, ServerPin: t.ServerPin, Shape: cc.Shape.policy(), Log: f.log, Protect: f.protect}
	// The direct server's address goes back into the tunnel afterwards.
	defer f.r.dropPins(f.main.Underlay())
	defer f.next.Forget()
	defer func() {
		if up {
			f.hops = pass.MaxHops
		}
	}()
	f.next.Direct(t.Carries)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go f.renew(ctx, cancel, c, is)
	// A session that ends can come back with the same pass for a while.
	grace := time.Duration(min(t.Grace, 300))*time.Second - 5*time.Second
	for lost := time.Now(); ; {
		s, derr := transport.Dial(ctx, targets, dialer, 0)
		if derr == nil {
			up = true
			f.log.Info("direct session up: new connections skip the servers between", "protocol", transport.ProtocolName(s.Transport()),
				"server", s.Peer(), "skipped", len(t.Through))
			err = f.next.Serve(ctx, s, nil)
			s.Close()
			lost = time.Now()
		} else if err == nil {
			err = derr
		}
		if cause := context.Cause(ctx); cause != nil {
			return up, cause
		}
		if !up {
			// Perhaps one before it can be reached.
			if f.hops = len(t.Through) - 1; f.hops <= 0 {
				f.hops = pass.MaxHops
			}
			return false, fmt.Errorf("the server %d further on cannot be reached from here: %w", len(t.Through), err)
		}
		if time.Since(lost) > grace {
			return true, err
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// protect keeps the direct server's address outside the tunnel, as the
// ordinary server's. It comes from a server further on, so it may not be
// one that this device needs in the tunnel or that is no server's.
func (f *fastHop) protect(a netip.Addr) error {
	if a = a.Unmap(); !a.IsGlobalUnicast() || f.r.usedForDNS(a) || slices.Contains(f.main.Params().DNS, a) {
		return fmt.Errorf("%s cannot be a server's address", a)
	}
	return f.r.protect(a)
}

// renew keeps the pass alive.
func (f *fastHop) renew(ctx context.Context, cancel context.CancelCauseFunc, c *pass.Client, is pass.Issued) {
	// The number comes from a server further on.
	lease := time.Duration(min(max(is.LeaseSeconds, 30), 600)) * time.Second
	t := time.NewTicker(lease / 5)
	defer t.Stop()
	heard := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		alive, err := c.Renew(ctx, []string{is.ID})
		var no *pass.Refusal
		switch {
		case err == nil && slices.Contains(alive, is.ID):
			heard = time.Now()
		case err == nil:
			cancel(errors.New("the pass ended"))
			return
		case errors.As(err, &no) || time.Since(heard) > lease:
			cancel(err)
			return
		}
	}
}

// pathCmd is "snakey path": which servers this machine's traffic passes.
func pathCmd(args []string) error {
	fs := flag.NewFlagSet("path", flag.ExitOnError)
	config := fs.String("config", "", "the config of the client that is running here")
	server := fs.String("server", "", "the server's tunnel address, if it cannot be found")
	fs.Parse(args)
	var p tunnel.Params
	if *server != "" {
		a, err := netip.ParseAddr(*server)
		if err != nil {
			return errors.New("-server needs the server's tunnel address, e.g. 10.99.0.1")
		}
		p.Gateways = []netip.Addr{a}
	} else {
		if *config == "" {
			return errors.New("usage: snakey path -config CLIENT.json | -server ADDR")
		}
		var st clientState
		if err := readState(*config, &st); err != nil {
			return fmt.Errorf("the client has not connected with this config yet: %w", err)
		}
		p = tunnel.Params{Addresses: st.Addresses, Routes: st.Routes, DNS: st.DNS, Gateways: st.Gateways}
	}
	ctx, stop := signalContext()
	defer stop()
	err := errors.New("the server did not say its address; name it with -server")
	for _, gw := range pass.Gateways(p) {
		var path []pass.PathHop
		if path, err = (&pass.Client{Gateway: gw}).Path(ctx, pass.MaxHops); err == nil && len(path) > 0 {
			printPath(os.Stdout, path)
			return nil
		}
		var no *pass.Refusal
		if errors.As(err, &no) {
			break
		}
	}
	return fmt.Errorf("the server does not say (it may be an older version): %w", err)
}

func printPath(w io.Writer, path []pass.PathHop) {
	reach := pass.Reach(path)
	fmt.Fprintln(w, "this machine")
	for i, h := range path {
		var notes []string
		switch {
		case i < reach:
			notes = append(notes, "can be skipped")
		case i == reach && reach > 0:
			notes = append(notes, "fast hop can go straight here")
		case i == 0 && len(path) > 1 && h.Passes:
			notes = append(notes, "cannot be skipped")
		case i == 0 && len(path) > 1:
			notes = append(notes, fmt.Sprintf("cannot be skipped: passes are off here for %q", h.Asker))
		case i > 0 && !h.Passes:
			notes = append(notes, fmt.Sprintf("cannot be reached straight: passes are off here for %q", h.Asker))
		}
		if i == len(path)-1 {
			switch h.End {
			case pass.WhyDown, pass.WhyUnknown, pass.WhyMixed, pass.WhyFar, pass.WhyOther:
				notes = append(notes, "goes on, but "+h.End.String())
			default:
				notes = append(notes, "last server")
			}
		}
		line := fmt.Sprintf("%s└▶ %s %s   %s", strings.Repeat("   ", i), cmp.Or(h.Kind, "server"), cmp.Or(h.Name, "?"), strings.Join(notes, "; "))
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
}
