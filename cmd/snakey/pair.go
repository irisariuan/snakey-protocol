package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
	"github.com/irisariuan/snakey-protocol/snakey/pair/pairterm"
)

// Pairing by icons: the server waits and shows 5 coloured icons ("snakey device
// pair"), the device finds it (nearby list, address or the snakey-pair:
// line of the QR code) during "snakey setup client", the person types the
// icons there, and the invite and the device's keys cross over. With an
// older version on one side both show 7 icons, and the person compares.

// pairPrefix starts the text of the server's QR code: where it waits, as
// host:port, comma-separated.
const pairPrefix = "snakey-pair:"

const (
	pairWait     = 10 * time.Minute // how long a server waits for a device
	pairConfirm  = 5 * time.Minute  // how long comparing icons may take
	pairDialWait = 10 * time.Second
	pairFinish   = 30 * time.Second // the exchange once the icons are proven
)

func iconLine(icons pair.Icons) string {
	names := make([]string, len(icons))
	for i, n := range icons {
		names[i] = pair.IconName(n)
	}
	return strings.Join(names, " · ")
}

func sayIcons(w *wizard, icons pair.Icons) {
	w.say("")
	w.say("    %s", iconLine(icons))
	w.say("")
}

// pairListen opens the port "snakey device pair" waits on. Tests swap it
// for a listener they already hold, so no other code can take the port
// between picking it and the server using it.
var pairListen = func() (net.Listener, error) {
	return net.Listen("tcp", ":"+strconv.Itoa(pair.Port))
}

// pairAnnounce answers nearby devices' mDNS queries for this server until
// closed. Tests swap it so go test never answers on the real network with
// the machine's name.
var pairAnnounce = func(name string, port int) (io.Closer, error) {
	a, err := pair.Announce(name, port)
	if err != nil {
		return nil, err // not a typed nil inside the interface
	}
	return a, nil
}

// pair runs "snakey device pair": show icons, wait for one device on which
// they are entered, add it and hand it the invite.
func (d *deviceCmd) pair(name string) error {
	if name != "" {
		c, err := d.load()
		if err != nil {
			return err
		}
		if err := checkDeviceName(c, name); err != nil {
			return err
		}
	}
	ln, err := pairListen()
	if err != nil {
		return fmt.Errorf("cannot wait for a device on TCP port %d: %w", pair.Port, err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if host == "" {
		host = "snakey server"
	}
	if a, err := pairAnnounce(host, port); err == nil {
		defer a.Close()
	} else {
		d.w.say("(Devices on this network cannot list this server: %v. They can still type an address.)", err)
	}

	addrs := pairAddresses(d, port)
	d.w.say("Waiting for a device (up to %d minutes).", int(pairWait/time.Minute))
	d.w.say("On the device run snakey setup client and press Enter at the invite question.")
	d.w.say("Nearby devices list this server as %q. Otherwise type one of:", host)
	for _, a := range addrs {
		d.w.say("  %s", a)
	}
	if len(addrs) > 0 {
		text := pairPrefix + strings.Join(addrs, ",")
		d.w.say("or scan this with a phone (it reads %s):", text)
		if err := sayQR(d.w, text); err != nil {
			d.w.say("  (no QR code: %v)", err)
		}
	}
	d.w.say("From away, TCP port %d must reach this machine.", port)

	code := pair.NewCode()
	d.w.say("")
	d.w.say("Enter these icons on the device, with their colors, in this order:")
	pairterm.Entered(d.w.out, code.Icons())

	ctx, cancel := context.WithTimeout(context.Background(), pairWait)
	defer cancel()
	changed := make(chan struct{}, 1)
	wait := pair.Tunnel.Wait(ctx, ln, pair.WaitOptions{Code: code, Changed: func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}})
	r, err := d.pairResult(wait, changed)
	if err != nil {
		return err
	}
	s, dev := r.Session, r.Device
	defer s.Close()
	s.SetDeadline(time.Now().Add(pairFinish))
	dc := deviceCode{Version: 1, Name: dev.Name, Pin: dev.Pin, MambaKey: dev.MambaKey}
	if c, err := d.load(); err == nil && c.MambaKey == "" {
		dc.MambaKey = "" // devices always send one; this server has no Mamba
	}
	if _, err := parseDeviceCode(dc.String()); err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: err.Error()})
		return err
	}
	return d.change(func(c *serverConfig) error {
		n := name
		if n == "" {
			n = freeDeviceName(c, dev.Name)
		}
		d.o.pin, d.o.mambaKey = dc.String(), ""
		defer func() { d.o.pin = "" }()
		if err := d.add(c, n); err != nil {
			s.Send(pair.Message{Type: pair.NoMatch, Error: err.Error()})
			return err
		}
		if _, _, _, _, err := c.build(); err != nil {
			s.Send(pair.Message{Type: pair.NoMatch, Error: "the server could not add the device"})
			return err
		}
		ep, serverPin, err := d.endpoints(c)
		if err != nil {
			s.Send(pair.Message{Type: pair.NoMatch, Error: "the server could not add the device"})
			return err
		}
		if err := s.Send(pair.Message{Type: pair.Match, Name: n, Invite: newInvite(c, serverPin, ep).String()}); err != nil {
			return fmt.Errorf("the device went away before it got the invite: %w", err)
		}
		d.w.say("Paired: %s has the invite.", n)
		return nil
	})
}

// pairResult waits for the end of wait. When a device of an older version
// comes it asks whether to compare icons with it instead: never without
// the person saying so, since that device has not proven anything. A
// question does not hold up a device on which the icons are entered.
func (d *deviceCmd) pairResult(wait *pair.Waiter, changed <-chan struct{}) (pair.Result, error) {
	type reply struct {
		yes bool
		err error
	}
	var (
		answer           chan reply // of the open question, nil if none
		asked, comparing *pair.Older
		turned, again    bool
	)
	ask := func(question string) {
		c, left := make(chan reply, 1), make(chan struct{})
		answer, d.asking = c, left
		go func() {
			yes, err := d.w.yesNo(question, false)
			c <- reply{yes, err}
			close(left)
		}()
	}
	for {
		select {
		case r := <-wait.Done():
			if answer != nil {
				d.w.say("")
			}
			switch {
			case errors.Is(r.Err, context.DeadlineExceeded):
				return r, errors.New("no device came; run snakey device pair again when the device is ready")
			case errors.Is(r.Err, pair.ErrWrongIcons):
				return r, errors.New("not added: a device sent wrong icons, by mistake or as a guess; run snakey device pair again for new ones, and if you entered them right, pair on a network you trust")
			case errors.Is(r.Err, pair.ErrDiffer):
				return r, errors.New("not added: the icons differ, so someone may be in between; try again, and if it happens again, pair on a network you trust")
			case r.Err != nil:
				return r, fmt.Errorf("not added: %w", r.Err)
			}
			return r, nil
		case a := <-answer:
			answer, d.asking = nil, nil
			was, now := asked, wait.Older()
			asked = nil
			switch {
			case a.err != nil:
				return pair.Result{}, a.err
			case was == nil || was != now:
				// It left, which was said.
			case comparing == nil && !a.yes:
				d.w.say("Still waiting for the icons above to be entered…")
			case comparing == nil:
				comparing = was
				d.w.say("The older device shows these icons:")
				sayIcons(d.w, was.Icons)
				asked = was
				ask("Does it show the same 7 icons, in the same order?")
			case wait.Compare(a.yes) == nil && a.yes:
				d.w.say("Now waiting for the device to confirm too…")
			}
		case <-changed:
			o := wait.Older()
			switch {
			case asked != nil && o == nil:
				asked = nil
				d.w.say("")
				d.w.say("That device has gone. Press Enter; the icons above can still be entered.")
			case o != nil && asked == nil && comparing == nil && answer == nil:
				d.w.say("")
				d.w.say("A device connected from %s that cannot take the icons above, most likely an older version.", o.From)
				d.w.say("If it is not yours, or you are entering the icons on another device, answer n.")
				asked = o
				ask("Compare other icons with it instead?")
			}
			if now := wait.Again(); now != again {
				if again = now; again {
					d.w.say("")
					d.w.say("(A device with an older version connected, which asks for 7 icons. Update it, or stop there and connect again: then you can compare icons with it.)")
				}
			}
			if wait.TurnedAway() && !turned {
				turned = true
				d.w.say("")
				d.w.say("(A device with an older version was turned away: to compare icons with it, stop and run snakey device pair again.)")
			}
		}
	}
}

// freeDeviceName is the device's own name, or the first of name-2,
// name-3, … that is free; "device" if it sent none that fits.
func freeDeviceName(c *serverConfig, name string) string {
	if checkName(name) != nil {
		name = "device"
	}
	if checkDeviceName(c, name) == nil {
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s-%d", name, i)
		if len(n) > 40 {
			n = fmt.Sprintf("device-%d", i)
		}
		if checkDeviceName(c, n) == nil {
			return n
		}
	}
}

// pairAddresses lists where devices can reach this server: its LAN
// addresses, then the public host of its endpoints.
func pairAddresses(d *deviceCmd, port int) []string {
	p := strconv.Itoa(port)
	var out []string
	ifaddrs, _ := net.InterfaceAddrs()
	for _, a := range ifaddrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := pfx.Addr()
		if ip.Is4() && ip.IsPrivate() {
			out = append(out, net.JoinHostPort(ip.String(), p))
		}
	}
	var ep endpoints
	if _, err := loadConfig(filepath.Join(d.o.dir, endpointsFile), &ep); err == nil {
		for _, a := range []string{ep.QUICAddr, ep.MambaAddr, ep.CobraAddr} {
			if h, _, err := net.SplitHostPort(a); err == nil && h != "" {
				hp := net.JoinHostPort(h, p)
				if !strings.Contains(strings.Join(out, ","), hp) {
					out = append(out, hp)
				}
				break
			}
		}
	}
	return out
}

// sayQR prints text as a QR code with half-block characters (two modules
// per character cell), with the 4-module quiet zone around it.
func sayQR(w *wizard, text string) error {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return err
	}
	const quiet = 4
	black := func(x, y int) bool { return c.Black(x-quiet, y-quiet) }
	n := c.Size + 2*quiet
	for y := 0; y < n; y += 2 {
		var b strings.Builder
		b.WriteString("  ")
		for x := 0; x < n; x++ {
			top, bottom := black(x, y), y+1 < n && black(x, y+1)
			// Light terminal cells are the code's black modules, so the
			// code reads on dark terminals: print light where it is white.
			switch {
			case !top && !bottom:
				b.WriteString("█")
			case !top && bottom:
				b.WriteString("▀")
			case top && !bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		w.say("%s", b.String())
	}
	return nil
}

// pairTargets turns what the person typed (an address, host:port, or a
// snakey-pair: line) into addresses to try, in order.
func pairTargets(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, pairPrefix); ok {
		s = rest
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(strings.Trim(part, "[]"), strconv.Itoa(pair.Port))
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return nil, errors.New("type the server's address, or paste its snakey-pair: line")
	}
	return out, nil
}

// pairedServer is what the device gets from a pairing.
type pairedServer struct {
	inv  invite
	name string // the name the server listed this device under
}

// pairWithServer is the device side, inside snakey setup client: find the
// server, have the person enter its icons, and return its invite.
func pairWithServer(w *wizard, me pair.Device, browse func() []pair.Found) (pairedServer, error) {
	var res pairedServer
	w.say("")
	w.say("Looking for servers on this network…")
	found := browse()
	var targets []string
	if len(found) > 0 {
		opts := make([]string, 0, len(found)+1)
		for _, f := range found {
			opts = append(opts, fmt.Sprintf("%s (%s)", f.Name, f.Addr))
		}
		opts = append(opts, "Another server: type its address")
		i, err := w.choose("Which server?", opts, 0)
		if err != nil {
			return res, err
		}
		if i < len(found) {
			targets = []string{found[i].Addr.String()}
		}
	} else {
		w.say("None found nearby.")
	}
	if targets == nil {
		if _, err := w.askValid("The server's address, or its snakey-pair: line", "", func(s string) error {
			var err error
			targets, err = pairTargets(s)
			return err
		}); err != nil {
			return res, err
		}
	}
	dial := func() (net.Conn, error) {
		var lastErr error
		for _, t := range targets {
			conn, err := net.DialTimeout("tcp", t, pairDialWait)
			if err == nil {
				targets = []string{t} // also if it connects again
				return conn, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("cannot reach the server (is snakey device pair running there?): %w", lastErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), pairDialWait*time.Duration(len(targets)+1))
	defer cancel()
	s, err := pair.Tunnel.Connect(ctx, dial, true)
	if errors.Is(err, context.DeadlineExceeded) {
		return res, errors.New("the server did not answer in time")
	}
	if err != nil {
		return res, err
	}
	defer s.Close()
	w.say("")
	if s.Entering {
		s.SetDeadline(time.Now().Add(pairWait))
		var icons pair.Entered
		w.say("Connected. Type the %d icons the server shows, in order, each with its color:", pair.EntryCount)
		w.say("red key, blue router, … (or ? for all icons and their names)")
		if _, err := w.askValid("The server's icons", "", func(a string) error {
			if strings.TrimSpace(a) == "?" {
				pairterm.All(w.out)
				return errors.New("type the icons the server shows, such as red key")
			}
			icons, err = pair.ParseIcons(a)
			return err
		}); err != nil {
			return res, err
		}
		if err := s.Enter(icons); errors.Is(err, pair.ErrWrongIcons) {
			return res, errors.New("the icons differ from the server's: start again there and enter its new ones; if the server still shows the same icons, something else answered in its place, so pair on a network you trust")
		} else if err != nil {
			return res, fmt.Errorf("the server stopped: %w", err)
		}
		s.SetDeadline(time.Now().Add(pairFinish))
		if err := s.Send(pair.Message{Type: pair.Match, Device: &me}); err != nil {
			return res, err
		}
	} else {
		s.SetDeadline(time.Now().Add(pairConfirm))
		w.say("Connected. One side has an older version, or the connection was cut once, so there is nothing to enter:")
		w.say("the server shows icons too; check they are the same:")
		sayIcons(w, s.Icons)
		ok, err := w.yesNo("Does the server show the same 7 icons, in the same order?", false)
		if err != nil {
			return res, err
		}
		if !ok {
			s.Send(pair.Message{Type: pair.NoMatch, Error: "the device's owner said the icons differ"})
			return res, errors.New("stopped: the icons differ, so someone may be in between; try again, and if it happens again, pair on a network you trust")
		}
		if err := s.Send(pair.Message{Type: pair.Match, Device: &me}); err != nil {
			return res, err
		}
		w.say("Now confirm on the server…")
	}
	m, err := s.Recv()
	if err != nil {
		return res, fmt.Errorf("the server went away before confirming: %w", err)
	}
	if m.Type != pair.Match {
		if m.Error != "" {
			return res, fmt.Errorf("the server did not add this device: %s", m.Error)
		}
		return res, errors.New("the server did not add this device")
	}
	if res.inv, err = parseInvite(m.Invite); err != nil {
		return res, fmt.Errorf("the server sent a bad invite: %w", err)
	}
	res.name = m.Name
	w.say("Paired.")
	return res, nil
}

// nearbyBrowse finds waiting servers; tests replace it.
var nearbyBrowse = browseNearby

// browseNearby lists waiting servers for 3 seconds.
func browseNearby() []pair.Found {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	found, _ := pair.Browse(ctx, 3*time.Second)
	return found
}
