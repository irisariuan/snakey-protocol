package main

import (
	"encoding/json"
	"log/slog"
	"path/filepath"
	"sync/atomic"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// serverState is what a running server can change without a restart: the
// devices, their routes and DNS, and the invite it tells devices about.
type serverState struct {
	cfg    *serverConfig
	lookup func(auth.Device) (tunnel.Params, bool)
	mamba  map[mamba.Key]auth.Device
	invite string
}

// liveServer holds the running server's state and swaps it on reload.
type liveServer struct {
	path string
	dir  string
	cur  atomic.Pointer[serverState]
	// base is the part of the config a reload cannot change.
	base  string
	allow *auth.AllowList
	ep    *tunnel.Endpoint
	next  *nextHop // nil: traffic is not passed on
	log   *slog.Logger
}

// baseOf is a fingerprint of everything in c except what a reload changes.
func baseOf(c *serverConfig) string {
	cc := *c
	cc.Devices, cc.Routes, cc.DNS = nil, nil, nil
	b, _ := json.Marshal(cc)
	return string(b)
}

// newState builds the reloadable state of c.
func newState(c *serverConfig, dir string) (*serverState, []auth.Device, error) {
	_, lookup, _, _, err := c.build()
	if err != nil {
		return nil, nil, err
	}
	devs, err := c.mambaDevices()
	if err != nil {
		return nil, nil, err
	}
	var allowed []auth.Device
	for _, d := range c.Devices {
		allowed = append(allowed, auth.Device{Name: d.Name, Pin: d.Pin})
	}
	return &serverState{cfg: c, lookup: lookup, mamba: devs, invite: inviteOf(c, dir)}, allowed, nil
}

// inviteOf is the invite of a server config, as snakey device invite
// prints it, or "" without an endpoints file (a server set up by hand).
func inviteOf(c *serverConfig, dir string) string {
	var ep endpoints
	if _, err := loadConfig(filepath.Join(dir, endpointsFile), &ep); err != nil {
		return ""
	}
	id, err := c.Identity.load(dir)
	if err != nil {
		return ""
	}
	pin, err := auth.IdentityPin(id)
	if err != nil {
		return ""
	}
	return newInvite(c, pin, ep).String()
}

// state returns the current state.
func (l *liveServer) state() *serverState { return l.cur.Load() }

// lookup answers for the fixed devices of the current state.
func (l *liveServer) lookup(d auth.Device) (tunnel.Params, bool) {
	p, ok := l.state().lookup(d)
	if ok && l.next != nil {
		p = l.next.params(p)
	}
	return p, ok
}

// mambaDevice finds a fixed device by its Mamba key.
func (l *liveServer) mambaDevice(pub mamba.Key) (auth.Device, bool) {
	d, ok := l.state().mamba[pub]
	return d, ok
}

// invite is the invite told to fixed devices; guests (passes) get none.
func (l *liveServer) invite(d auth.Device) string {
	st := l.state()
	if _, ok := st.lookup(d); !ok {
		return ""
	}
	return st.invite
}

// reload reads the config again (on SIGHUP). Devices, routes and DNS take
// effect at once: connected devices get the change in their session, or
// connect again where it cannot be applied in place. The invite follows
// the endpoints file only when nothing else changed: an invite for
// listeners that do not run yet would lead devices nowhere.
func (l *liveServer) reload() error {
	var c serverConfig
	if _, err := loadConfig(l.path, &c); err != nil {
		return err
	}
	st, allowed, err := newState(&c, l.dir)
	if err != nil {
		return err
	}
	if baseOf(&c) != l.base {
		l.log.Warn("the config changed beyond devices, routes and dns: those changes take effect when the server restarts")
		st.invite = l.state().invite
	}
	if err := l.allow.Replace(allowed); err != nil {
		return err
	}
	l.cur.Store(st)
	if l.next != nil {
		// Its routes; the next server itself only changes at a restart.
		// So do the server's own addresses.
		l.next.mu.Lock()
		l.next.ownDNS = len(c.DNS) > 0
		l.next.mu.Unlock()
		rc := c
		rc.Addresses = l.next.addresses
		l.next.next.SetRule(hop.Rule{Own: rc.hopRule().Own, Routes: l.next.next.Rule().Routes})
	}
	up, cut := l.ep.Refresh()
	l.log.Info("reloaded", "devices", len(c.Devices), "updated", up, "reconnecting", cut)
	return nil
}

// announce tells connected devices the invite of the config on disk, as
// the server stops: if it is stopping to restart with new ports, keys or
// protocols, its devices then already know them. It reports whether any
// session was told.
func (l *liveServer) announce() bool {
	var c serverConfig
	if _, err := loadConfig(l.path, &c); err != nil {
		return false
	}
	inv := inviteOf(&c, l.dir)
	cur := l.state()
	if inv == "" || inv == cur.invite {
		return false
	}
	next := *cur
	next.invite = inv
	l.cur.Store(&next)
	up, cut := l.ep.Refresh()
	if up+cut > 0 {
		l.log.Info("told connected devices the new invite", "updated", up, "reconnecting", cut)
	}
	return up+cut > 0
}
