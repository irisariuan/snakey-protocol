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
	"slices"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// issuers counts the devices that may issue passes.
func (c *serverConfig) issuers() int {
	n := 0
	for _, d := range c.Devices {
		if d.MayIssue {
			n++
		}
	}
	return n
}

// passBook builds the server's pass book: guests get addresses from the
// tunnel networks that no fixed device uses, and never a fixed device's
// keys. now returns the current config, which a reload can change.
func (c *serverConfig) passBook(now func() *serverConfig) (*pass.Book, error) {
	if _, err := c.mambaDevices(); err != nil {
		return nil, err
	}
	grace := time.Duration(c.PassGrace) * time.Second
	return pass.NewBook(pass.Config{
		Networks: c.Addresses,
		Grace:    grace,
		Taken: func(a netip.Addr) bool {
			for _, d := range now().Devices {
				if slices.Contains(d.Addresses, a) {
					return true
				}
			}
			return false
		},
		KeyTaken: func(pin string, k mamba.Key) bool {
			for _, d := range now().Devices {
				if d.Pin == pin {
					return true
				}
				if dk, err := mamba.ParseKey(d.MambaKey); err == nil && k != (mamba.Key{}) && dk == k {
					return true
				}
			}
			return false
		},
	}), nil
}

// passCaller finds the fixed device that owns a tunnel address. Guests are
// not fixed devices, so a guest can never issue.
func passCaller(now func() *serverConfig, lookup func(auth.Device) (tunnel.Params, bool)) pass.Caller {
	return func(src netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
		for _, d := range now().Devices {
			for _, a := range d.Addresses {
				if a == src {
					dev := auth.Device{Name: d.Name, Pin: d.Pin}
					p, _ := lookup(dev)
					return dev, p, d.MayIssue, true
				}
			}
		}
		return auth.Device{}, tunnel.Params{}, false, false
	}
}

func passUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  snakey pass issue -config CLIENT.json -server ADDR -pin PIN [-mamba-key PUB] [-name NAME] [-hold]
      On a device whose tunnel is up and that the server lets issue
      (may_issue in its device entry): ask the server for a pass for
      another device and print its token. -server is the server's tunnel
      address. -hold keeps renewing the pass every 20 s until stopped;
      without it, the pass ends 2 minutes after its last renewal.
  snakey pass client -token TOKEN -cert FILE -key FILE [-mamba-key PRIVATE]
      On the other device: print a client config that uses the token
      with this device's own keys. Run it with snakey client -config.`)
	os.Exit(2)
}

func passCmd(args []string) error {
	if len(args) == 0 {
		passUsage()
	}
	switch args[0] {
	case "issue":
		return passIssue(args[1:])
	case "client":
		return passClient(args[1:])
	}
	passUsage()
	return nil
}

func passIssue(args []string) error {
	fs := flag.NewFlagSet("pass issue", flag.ExitOnError)
	path := fs.String("config", "", "this device's client config")
	server := fs.String("server", "", "the server's tunnel address, e.g. 10.99.0.1")
	port := fs.Int("port", 0, "pass service port (0 = 7444)")
	pin := fs.String("pin", "", "the other device's pin")
	mk := fs.String("mamba-key", "", "the other device's Mamba public key")
	name := fs.String("name", "guest", "label for the other device")
	hold := fs.Bool("hold", false, "keep renewing until stopped")
	fs.Parse(args)
	var c clientConfig
	if _, err := loadConfig(*path, &c); err != nil {
		return err
	}
	gw, err := netip.ParseAddr(*server)
	if err != nil {
		return errors.New("-server needs the server's tunnel address")
	}
	cl := &pass.Client{Gateway: gw, Port: *port}
	ctx, stop := signalContext()
	defer stop()
	is, err := cl.Issue(ctx, pass.Request{Name: *name, Pin: *pin, MambaKey: *mk})
	if err != nil {
		return err
	}
	t := tokenFor(&c, is, *mk != "")
	if !*hold {
		// Nothing renews the pass: it ends with its first lease, before
		// the time to connect would.
		if lease := time.Now().Add(time.Duration(is.LeaseSeconds) * time.Second).Unix(); is.LeaseSeconds > 0 && lease < t.UseBy {
			t.UseBy = lease
		}
	}
	fmt.Println(t.String())
	if !*hold {
		return nil
	}
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return cl.Cancel(cctx, is.ID)
		case <-tick.C:
			ren, err := cl.Renew(ctx, []string{is.ID})
			if err != nil {
				slog.Warn("renew failed", "err", err)
				continue
			}
			if len(ren) == 0 {
				return errors.New("the pass ended")
			}
		}
	}
}

// tokenFor builds a guest's token from the issuing device's own way of
// reaching the server. Mamba and Cobra are in it only when the pass was
// booked with a Mamba key (mamba): the server knows no other key of the
// guest's, and Cobra uses the same key.
func tokenFor(c *clientConfig, is pass.Issued, mamba bool) pass.Token {
	t := pass.Token{Version: 1, ID: is.ID, ServerPin: c.ServerPin, UseBy: is.UseBy.Unix(), Grace: is.GraceSeconds}
	if c.QUIC != nil {
		t.QUICAddr, t.QUICServerName, t.KnockKey = c.QUIC.Addr, c.QUIC.ServerName, c.QUIC.KnockKey
	}
	if c.Mamba != nil && mamba {
		t.MambaAddr, t.MambaKey = c.Mamba.Addr, c.Mamba.ServerKey
	}
	if c.Cobra != nil && mamba {
		t.CobraAddr = c.Cobra.Addr
		if c.Cobra.ServerKey != "" {
			t.MambaKey = c.Cobra.ServerKey
		}
		if t.MambaKey == "" {
			t.CobraAddr = ""
		}
	}
	if c.WS != nil {
		t.WSURL, t.PinOuter = c.WS.URL, c.WS.PinOuter
	}
	for _, n := range c.Transports {
		if n := transportName(n); (n != "mamba" || t.MambaAddr != "") && (n != "cobra" || t.CobraAddr != "") && n != "krait" {
			t.Order = append(t.Order, n)
		}
	}
	return t
}

func passClient(args []string) error {
	fs := flag.NewFlagSet("pass client", flag.ExitOnError)
	token := fs.String("token", "", "the token from the issuing device")
	cert := fs.String("cert", "", "this device's certificate file")
	key := fs.String("key", "", "this device's private key file")
	mk := fs.String("mamba-key", "", "this device's Mamba private key")
	fs.Parse(args)
	t, err := pass.ParseToken(*token)
	if err != nil {
		return err
	}
	if t.Expired(time.Now()) {
		return errors.New("the token's time to connect has passed; ask for a new one")
	}
	c := clientFromToken(t, *cert, *key, *mk)
	b, _ := json.MarshalIndent(c, "", "  ")
	fmt.Println(string(b))
	return nil
}

func clientFromToken(t pass.Token, cert, key, mambaKey string) clientConfig {
	c := clientConfig{Identity: identityConfig{Cert: cert, Key: key}, ServerPin: t.ServerPin, Transports: t.Order}
	if t.QUICAddr != "" {
		c.QUIC = &quicClientConfig{Addr: t.QUICAddr, ServerName: t.QUICServerName, KnockKey: t.KnockKey}
	}
	if t.MambaAddr != "" && mambaKey != "" {
		c.Mamba = &mambaClientConfig{Addr: t.MambaAddr, ServerKey: t.MambaKey, Key: mambaKey}
	}
	if t.CobraAddr != "" && mambaKey != "" {
		c.Cobra = &cobraClientConfig{Addr: t.CobraAddr}
		if c.Mamba == nil {
			c.Cobra.ServerKey, c.Cobra.Key = t.MambaKey, mambaKey
		}
	}
	if t.WSURL != "" {
		c.WS = &wsClientConfig{URL: t.WSURL, PinOuter: t.PinOuter}
	}
	if len(c.Transports) > 0 {
		var keep []string
		for _, n := range c.Transports {
			if n := transportName(n); n == "mamba" && c.Mamba == nil || n == "cobra" && c.Cobra == nil {
				continue
			}
			keep = append(keep, n)
		}
		c.Transports = keep
	}
	return c
}
