package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
)

// targets builds the transports to try, in order.
func (c *clientConfig) targets(mtu int) ([]transport.Target, error) {
	byName := map[string]transport.Target{}
	var err error
	if c.QUIC != nil {
		knock, err := auth.ParseKnockKey(c.QUIC.KnockKey)
		if err != nil {
			return nil, fmt.Errorf("quic: %w", err)
		}
		cc, err := transport.ParseCongestion(c.QUIC.Congestion)
		if err != nil {
			return nil, fmt.Errorf("quic: %w", err)
		}
		byName["quic"] = transport.Target{Fast: &transport.FastTarget{Addr: c.QUIC.Addr, ServerName: c.QUIC.ServerName, Knock: knock, MTU: mtu, Congestion: cc}}
	}
	if c.WS != nil {
		t := &cdn.Target{URL: c.WS.URL}
		if c.WS.PinOuter {
			if t.OuterTLS, err = auth.PinOnlyTLS(c.ServerPin, ""); err != nil {
				return nil, err
			}
			t.OuterTLS.NextProtos = []string{"http/1.1"}
		}
		byName["ws"] = transport.Target{WS: t}
	}
	if c.Mamba != nil {
		var t mamba.Target
		t.Addr = c.Mamba.Addr
		t.NoOffload = c.Mamba.NoOffload
		t.Passthrough = c.Passthrough
		if t.ServerKey, err = mamba.ParseKey(c.Mamba.ServerKey); err != nil {
			return nil, fmt.Errorf("mamba: server_key: %w", err)
		}
		if t.Key, err = mamba.ParseKey(c.Mamba.Key); err != nil {
			return nil, fmt.Errorf("mamba: key: %w", err)
		}
		byName["mamba"] = transport.Target{Mamba: &t}
	}
	if c.Cobra != nil {
		t, err := c.cobraTarget()
		if err != nil {
			return nil, err
		}
		byName["cobra"] = transport.Target{Cobra: &t}
	}
	if c.Krait != nil {
		t, err := c.kraitTarget()
		if err != nil {
			return nil, err
		}
		byName["krait"] = transport.Target{Krait: &t}
	}
	order := c.Transports
	if len(order) == 0 {
		order = defaultOrder
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[transportName(name)]; ok {
			targets = append(targets, t)
		} else if len(c.Transports) > 0 {
			return nil, fmt.Errorf("transport %q is listed but not configured", name)
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("no transport configured: set mamba, krait, cobra, quic or ws")
	}
	return targets, nil
}

// applyInvite brings the config's server details up to the invite: the
// server's pin, and the address and keys of each protocol it offers.
// Protocols it no longer offers are dropped, and new ones added where this
// device can use them (Mamba, Cobra and Krait need this device's Mamba key, which
// the server must already know). A partial invite does not name every
// protocol: those it leaves out stay, with the server's new keys. The
// device's own keys and choices stay.
// It reports whether anything changed.
func (c *clientConfig) applyInvite(inv invite) bool {
	before, _ := json.Marshal(c)
	ep := inv.Endpoints
	c.ServerPin = inv.ServerPin
	if ep.Partial {
		if ep.QUICAddr == "" && c.QUIC != nil {
			ep.QUICAddr = c.QUIC.Addr
			if inv.KnockKey == "" {
				inv.KnockKey = c.QUIC.KnockKey
			}
		}
		if ep.WSURL == "" && c.WS != nil {
			ep.WSURL, ep.PinOuter = c.WS.URL, c.WS.PinOuter
		}
		if ep.MambaAddr == "" && c.Mamba != nil {
			ep.MambaAddr = c.Mamba.Addr
		}
		if ep.CobraAddr == "" && c.Cobra != nil {
			ep.CobraAddr = c.Cobra.Addr
		}
		if ep.KraitMeet == "" && c.Krait != nil {
			ep.KraitMeet, ep.KraitRoom, ep.KraitSTUN = c.Krait.Meet, c.Krait.Room, c.Krait.STUN
		}
		if inv.MambaKey == "" {
			inv.MambaKey = c.serverMambaKey()
		}
	}
	if ep.QUICAddr != "" {
		q := clientCopy(c.QUIC)
		q.Addr, q.KnockKey = ep.QUICAddr, inv.KnockKey
		c.QUIC = &q
	} else {
		c.QUIC = nil
	}
	if ep.WSURL != "" {
		w := clientCopy(c.WS)
		w.URL, w.PinOuter = ep.WSURL, ep.PinOuter
		c.WS = &w
	} else {
		c.WS = nil
	}
	myKey := ""
	if c.Mamba != nil {
		myKey = c.Mamba.Key
	} else if c.Cobra != nil {
		myKey = c.Cobra.Key
	}
	if myKey == "" && c.Krait != nil {
		myKey = c.Krait.Key
	}
	if ep.MambaAddr != "" && myKey != "" && inv.MambaKey != "" {
		m := clientCopy(c.Mamba)
		m.Addr, m.ServerKey, m.Key = ep.MambaAddr, inv.MambaKey, myKey
		c.Mamba = &m
	} else {
		c.Mamba = nil
	}
	if ep.CobraAddr != "" && myKey != "" && inv.MambaKey != "" {
		k := clientCopy(c.Cobra)
		k.Addr = ep.CobraAddr
		k.ServerKey, k.Key = "", ""
		if c.Mamba == nil {
			k.ServerKey, k.Key = inv.MambaKey, myKey
		}
		c.Cobra = &k
	} else {
		c.Cobra = nil
	}
	if ep.KraitMeet != "" && myKey != "" && inv.MambaKey != "" {
		k := clientCopy(c.Krait)
		k.Meet, k.Room, k.STUN = ep.KraitMeet, ep.KraitRoom, ep.KraitSTUN
		k.ServerKey, k.Key = "", ""
		if c.Mamba == nil {
			k.ServerKey, k.Key = inv.MambaKey, myKey
		}
		c.Krait = &k
	} else {
		c.Krait = nil
	}
	// Keep the device's choice of protocols, less those that are gone.
	if len(c.Transports) > 0 {
		var keep []string
		for _, n := range c.Transports {
			switch transportName(n) {
			case "quic":
				if c.QUIC == nil {
					continue
				}
			case "ws":
				if c.WS == nil {
					continue
				}
			case "mamba":
				if c.Mamba == nil {
					continue
				}
			case "cobra":
				if c.Cobra == nil {
					continue
				}
			case "krait":
				if c.Krait == nil {
					continue
				}
			}
			keep = append(keep, n)
		}
		c.Transports = keep // empty: every one there is
	}
	after, _ := json.Marshal(c)
	return string(before) != string(after)
}

// serverMambaKey is the server's Mamba key as the config knows it: in the
// mamba block, or in cobra's or krait's without one.
func (c *clientConfig) serverMambaKey() string {
	switch {
	case c.Mamba != nil:
		return c.Mamba.ServerKey
	case c.Cobra != nil && c.Cobra.ServerKey != "":
		return c.Cobra.ServerKey
	case c.Krait != nil:
		return c.Krait.ServerKey
	}
	return ""
}

// clientCopy returns a copy of *p, or the zero value for nil.
func clientCopy[T any](p *T) T {
	var v T
	if p != nil {
		v = *p
	}
	return v
}

// writeJSONAtomic writes v to path through a temporary file and a rename,
// so a crash never leaves half a config.
func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil { // on disk before the rename
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename itself on disk too, so a power cut cannot lose it.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
