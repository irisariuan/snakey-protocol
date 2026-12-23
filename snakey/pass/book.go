// Package pass lets an allowed device hand out short-lived access to a
// snakey server for another device, without sharing its own keys.
//
// The flow:
//
//  1. The new device (a guest) makes its own key pair and gives only its
//     pin and, for Mamba, its Mamba public key to an issuing device it
//     already trusts.
//  2. The issuing device, connected to the server, asks the server for a
//     pass over its own tunnel (Client.Issue). The server checks that the
//     issuing device may issue (a per-device switch, off by default),
//     books a temporary device with its own tunnel address, and answers.
//  3. The issuing device gives the guest a Token: the pass id plus what
//     the guest needs to reach the server. The token is useless without
//     the guest's private key, because the server only accepts the keys
//     named in the request.
//  4. The guest connects with its own keys. The pass must be used within
//     UseWindow and serves one device: when its session ends (the guest
//     disconnected, or its network changed), the pass stays good for
//     Grace, so the guest can connect again with the same keys, and ends
//     after that; a later reconnect needs a new pass. All along, the
//     pass lives only as long as the issuing device renews it
//     (Client.Renew) at least every Lease. When renewal stops, or the
//     issuing device cancels it, the pass ends and the server closes the
//     guest's session.
//
// Package pass knows nothing about why the issuing device renews: that is
// the issuing program's business (for example, a heartbeat from the guest).
package pass

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Defaults of Config.
const (
	DefaultUseWindow    = 5 * time.Minute
	DefaultLease        = 2 * time.Minute
	DefaultGrace        = 30 * time.Second
	DefaultMaxPerIssuer = 32
)

// Errors returned by Book.Issue.
var (
	ErrFull      = errors.New("pass: no free tunnel address")
	ErrTooMany   = errors.New("pass: this device has too many passes")
	ErrKeyInUse  = errors.New("pass: this key already belongs to a device")
	ErrBadPin    = errors.New("pass: malformed pin")
	ErrBadMamba  = errors.New("pass: malformed Mamba key")
	ErrNotIssuer = errors.New("pass: this device may not issue passes")
)

// Request is what an issuing device sends for a guest.
type Request struct {
	// Name labels the guest, e.g. its device name. Only for display.
	Name string `json:"name"`
	// Pin is the pin of the guest's own key pair.
	Pin string `json:"pin"`
	// MambaKey is the guest's Mamba public key. Empty keeps the guest
	// off Mamba.
	MambaKey string `json:"mamba_key,omitempty"`
	// Hops is how many servers further on than the one asked the pass may
	// be for, if that one passes the issuing device's traffic on to a next
	// server (Service). 0 means the server asked itself. The pass is for
	// the furthest one that agrees.
	Hops int `json:"hops,omitempty"`
	// NotHere asks for no pass at all rather than one for the server
	// asked: the guest is the issuing device, which has a session there.
	NotHere bool `json:"not_here,omitempty"`
}

// Grant is one booked pass.
type Grant struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	Pin    string `json:"pin"`
	// MambaKey is the guest's Mamba public key, empty if none.
	MambaKey  string         `json:"mamba_key,omitempty"`
	Addresses []netip.Prefix `json:"addresses"`
	Issued    time.Time      `json:"issued"`
	// UseBy is when an unused pass ends.
	UseBy time.Time `json:"use_by"`
	// LeaseUntil is when the pass ends unless renewed.
	LeaseUntil time.Time `json:"lease_until"`
	// Used is set once the guest has connected.
	Used bool `json:"used"`
	// Live is set while a session of the guest runs.
	Live bool `json:"live"`
	// GoneAt is when the guest's last session ended (zero while Live or
	// unused). The pass ends Grace after it unless the guest is back.
	GoneAt time.Time `json:"gone_at,omitzero"`

	sessions int
	grace    time.Duration

	params tunnel.Params
	mamba  mamba.Key
}

// valid reports whether the grant may still be used at now.
func (g *Grant) valid(now time.Time) bool {
	if !now.Before(g.LeaseUntil) {
		return false
	}
	if !g.Used {
		return now.Before(g.UseBy)
	}
	return g.Live || now.Before(g.GoneAt.Add(g.grace))
}

// Device returns the guest as an allowed device. The name is unique per
// grant, so a server can tell two guests apart in its logs.
func (g *Grant) Device() auth.Device {
	return auth.Device{Name: "pass " + g.ID[:8] + " (" + g.Name + " via " + g.Issuer + ")", Pin: g.Pin}
}

// Config sets up a Book.
type Config struct {
	// Networks are the server's tunnel networks with the server's own
	// address, e.g. 10.99.0.1/24: guests get free addresses from them,
	// one per network.
	Networks []netip.Prefix
	// Taken reports addresses that belong to someone else (the server's
	// fixed devices). The server's own addresses are skipped anyway.
	Taken func(netip.Addr) bool
	// KeyTaken reports pins and Mamba keys that already belong to a
	// fixed device. A pass never shadows one.
	KeyTaken func(pin string, mambaKey mamba.Key) bool
	// UseWindow, Lease and MaxPerIssuer override the defaults when not
	// zero.
	UseWindow    time.Duration
	Lease        time.Duration
	MaxPerIssuer int
	// Grace is how long a used pass stays good after its guest's session
	// ended, so that the guest can connect again (a network change, a
	// short outage). Zero means DefaultGrace; negative means none: the
	// pass ends with the session.
	Grace time.Duration
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Book holds a server's passes. It is safe for concurrent use.
type Book struct {
	cfg Config

	mu      sync.Mutex
	byID    map[string]*Grant
	byPin   map[string]*Grant
	byMamba map[mamba.Key]*Grant
	// dropped are passes removed inside Issue, Renew or List (expired or
	// replaced) whose sessions must still be closed: Sweep hands them
	// out.
	dropped []Grant
}

// NewBook returns an empty book.
func NewBook(cfg Config) *Book {
	if cfg.UseWindow <= 0 {
		cfg.UseWindow = DefaultUseWindow
	}
	if cfg.Lease <= 0 {
		cfg.Lease = DefaultLease
	}
	if cfg.Grace == 0 {
		cfg.Grace = DefaultGrace
	} else if cfg.Grace < 0 {
		cfg.Grace = 0
	}
	if cfg.MaxPerIssuer <= 0 {
		cfg.MaxPerIssuer = DefaultMaxPerIssuer
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Book{cfg: cfg, byID: map[string]*Grant{}, byPin: map[string]*Grant{}, byMamba: map[mamba.Key]*Grant{}}
}

// Lease returns how long a pass lives without renewal.
func (b *Book) Lease() time.Duration { return b.cfg.Lease }

// Grace returns how long a used pass stays good after its guest's session
// ended.
func (b *Book) Grace() time.Duration { return b.cfg.Grace }

// SetNetworks replaces the networks guests get addresses from. Existing
// passes keep their addresses.
func (b *Book) SetNetworks(n []netip.Prefix) {
	b.mu.Lock()
	b.cfg.Networks = slices.Clone(n)
	b.mu.Unlock()
}

// Issue books a pass for req on behalf of issuer. params are the issuer's
// own session parameters: the guest gets the same routes and DNS, with its
// own addresses.
//
// If the same issuer already holds a pass for the same keys, that pass is
// replaced: an app asking again after losing its token gets a fresh one.
// The replaced pass's session must be closed: Sweep returns it.
func (b *Book) Issue(issuer auth.Device, params tunnel.Params, req Request) (Grant, error) {
	if !auth.ValidPin(req.Pin) {
		return Grant{}, ErrBadPin
	}
	var mk mamba.Key
	if req.MambaKey != "" {
		k, err := mamba.ParseKey(req.MambaKey)
		if err != nil {
			return Grant{}, ErrBadMamba
		}
		mk = k
	}
	if req.Pin == issuer.Pin {
		return Grant{}, ErrKeyInUse
	}
	if b.cfg.KeyTaken != nil && b.cfg.KeyTaken(req.Pin, mk) {
		return Grant{}, ErrKeyInUse
	}
	now := b.cfg.Now()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	if old, ok := b.byPin[req.Pin]; ok {
		if old.Issuer != issuer.Name {
			return Grant{}, ErrKeyInUse
		}
		b.removeLocked(old)
		b.dropped = append(b.dropped, old.copy())
	}
	if old, ok := b.byMamba[mk]; ok && mk != (mamba.Key{}) {
		if old.Issuer != issuer.Name {
			return Grant{}, ErrKeyInUse
		}
		b.removeLocked(old)
		b.dropped = append(b.dropped, old.copy())
	}
	n := 0
	for _, g := range b.byID {
		if g.Issuer == issuer.Name {
			n++
		}
	}
	if n >= b.cfg.MaxPerIssuer {
		return Grant{}, ErrTooMany
	}
	addrs, err := b.freeLocked()
	if err != nil {
		return Grant{}, err
	}
	id, err := newID()
	if err != nil {
		return Grant{}, err
	}
	name := req.Name
	if name == "" {
		name = "guest"
	}
	if len(name) > 64 {
		// Cut on a character boundary.
		cut := 0
		for i := range name {
			if i > 64 {
				break
			}
			cut = i
		}
		name = name[:cut]
	}
	g := &Grant{
		ID:         id,
		Name:       name,
		Issuer:     issuer.Name,
		Pin:        req.Pin,
		MambaKey:   req.MambaKey,
		Addresses:  addrs,
		Issued:     now,
		UseBy:      now.Add(b.cfg.UseWindow),
		LeaseUntil: now.Add(b.cfg.Lease),
		params:     tunnel.Params{Addresses: addrs, Routes: slices.Clone(params.Routes), DNS: slices.Clone(params.DNS)},
		mamba:      mk,
		grace:      b.cfg.Grace,
	}
	b.byID[id] = g
	b.byPin[g.Pin] = g
	if mk != (mamba.Key{}) {
		b.byMamba[mk] = g
	}
	return g.copy(), nil
}

// freeLocked picks one free address per network.
func (b *Book) freeLocked() ([]netip.Prefix, error) {
	if len(b.cfg.Networks) == 0 {
		return nil, ErrFull
	}
	inUse := map[netip.Addr]bool{}
	for _, g := range b.byID {
		for _, a := range g.Addresses {
			inUse[a.Addr()] = true
		}
	}
	var out []netip.Prefix
	for _, n := range b.cfg.Networks {
		own := n.Addr()
		net := n.Masked()
		found := false
		// Skip the network address; stop before the IPv4 broadcast
		// address. Large IPv6 networks are walked only so far.
		a := net.Addr().Next()
		for i := 0; i < 1<<16 && net.Contains(a); i, a = i+1, a.Next() {
			if a.Is4() && !net.Contains(a.Next()) {
				break // broadcast
			}
			if a == own || inUse[a] || (b.cfg.Taken != nil && b.cfg.Taken(a)) {
				continue
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			found = true
			break
		}
		if !found {
			return nil, ErrFull
		}
	}
	return out, nil
}

// Renew extends the lease of the issuer's passes named in ids. It returns
// the ids it renewed; the others are gone (ended, cancelled or never
// issued by this issuer).
func (b *Book) Renew(issuer string, ids []string) (renewed []string) {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	for _, id := range ids {
		if g, ok := b.byID[id]; ok && g.Issuer == issuer {
			g.LeaseUntil = now.Add(b.cfg.Lease)
			renewed = append(renewed, id)
		}
	}
	return renewed
}

// Cancel ends one of the issuer's passes. It returns the grant, so the
// caller can close the guest's session.
func (b *Book) Cancel(issuer, id string) (Grant, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g, ok := b.byID[id]
	if !ok || g.Issuer != issuer {
		return Grant{}, false
	}
	b.removeLocked(g)
	return g.copy(), true
}

// CancelIssuer ends every pass of an issuer, for example when the issuer
// is removed from the server or loses its right to issue.
func (b *Book) CancelIssuer(issuer string) []Grant {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Grant
	for _, g := range b.byID {
		if g.Issuer == issuer {
			b.removeLocked(g)
			out = append(out, g.copy())
		}
	}
	return out
}

// List returns the issuer's passes; with issuer "" every pass.
func (b *Book) List(issuer string) []Grant {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	var out []Grant
	for _, g := range b.byID {
		if issuer == "" || g.Issuer == issuer {
			out = append(out, g.copy())
		}
	}
	slices.SortFunc(out, func(a, b Grant) int { return a.Issued.Compare(b.Issued) })
	return out
}

// Device returns the guest device with this pin, if its pass is valid.
// Give it to auth.AllowList.SetExtra.
func (b *Book) Device(pin string) (auth.Device, bool) {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	g, ok := b.byPin[pin]
	if !ok || !g.valid(now) {
		return auth.Device{}, false
	}
	return g.Device(), true
}

// MambaDevice returns the guest device with this Mamba public key, if its
// pass is valid.
func (b *Book) MambaDevice(k mamba.Key) (auth.Device, bool) {
	if k == (mamba.Key{}) {
		return auth.Device{}, false
	}
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	g, ok := b.byMamba[k]
	if !ok || !g.valid(now) {
		return auth.Device{}, false
	}
	return g.Device(), true
}

// Params returns the session parameters of a guest device. Call it from
// the endpoint's Lookup for devices the fixed list does not know. The pass
// is used once its session starts (Serve), so a setup that fails before
// that does not use it up.
//
// Once used, Params answers while a session is live (Mamba asks again
// when the guest re-handshakes or moves to a new address) and for Grace
// after the last one ended, so the guest can connect again; after that
// the pass has ended (Serve, Sweep).
func (b *Book) Params(dev auth.Device) (tunnel.Params, bool) {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	g, ok := b.byPin[dev.Pin]
	if !ok || !g.valid(now) || dev != g.Device() {
		return tunnel.Params{}, false
	}
	p := g.params
	p.Addresses = slices.Clone(p.Addresses)
	return p, true
}

// Serve wraps an endpoint's Serve function. When a guest's last session
// ends, however it ends, its pass stays good for Grace and ends then,
// unless the guest connected again meanwhile (Sweep and Run report it
// with the other ended passes). With no grace the pass ends at once and
// ended is called with it; close whatever else the guest holds there
// (tunnel.Router.Kick(g.Addresses)). Sessions of fixed devices pass
// through untouched.
func (b *Book) Serve(serve func(tunnel.Session) error, ended func(Grant)) func(tunnel.Session) error {
	return func(s tunnel.Session) error {
		id := b.begin(s.Params().Addresses)
		if id == "" {
			return serve(s)
		}
		err := serve(s)
		b.mu.Lock()
		g, ok := b.byID[id]
		gone := false
		if ok {
			// A session that replaced this one keeps the pass live.
			if g.sessions--; g.sessions <= 0 {
				g.sessions, g.Live, g.GoneAt = 0, false, b.cfg.Now()
				if gone = g.grace <= 0; gone {
					b.removeLocked(g)
				}
			}
		}
		b.mu.Unlock()
		if gone && ended != nil {
			ended(g.copy())
		}
		return err
	}
}

// begin marks the pass that owns addrs used and live and returns its id
// ("" when the addresses belong to no pass).
func (b *Book) begin(addrs []netip.Prefix) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, g := range b.byID {
		for _, a := range g.Addresses {
			for _, x := range addrs {
				if a.Addr() == x.Addr().Unmap() {
					g.Used, g.Live, g.GoneAt = true, true, time.Time{}
					g.sessions++
					return g.ID
				}
			}
		}
	}
	return ""
}

// Sweep removes passes that ended and returns them, with those Issue,
// Renew or List removed since the last Sweep, so the caller can close
// their sessions. Run calls it periodically; the pass service's Handler
// after each request.
func (b *Book) Sweep() []Grant {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	out := b.dropped
	b.dropped = nil
	return out
}

// sweepLocked removes the passes that ended into b.dropped.
func (b *Book) sweepLocked(now time.Time) {
	for _, g := range b.byID {
		if !g.valid(now) {
			b.removeLocked(g)
			b.dropped = append(b.dropped, g.copy())
		}
	}
}

func (b *Book) removeLocked(g *Grant) {
	delete(b.byID, g.ID)
	if b.byPin[g.Pin] == g {
		delete(b.byPin, g.Pin)
	}
	if g.mamba != (mamba.Key{}) && b.byMamba[g.mamba] == g {
		delete(b.byMamba, g.mamba)
	}
}

// Run sweeps every few seconds until stop is closed, calling ended with
// each pass that ended. Use ended to close the guest's session, e.g. with
// tunnel.Router.Kick(g.Addresses).
func (b *Book) Run(stop <-chan struct{}, ended func(Grant)) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			for _, g := range b.Sweep() {
				if ended != nil {
					ended(g)
				}
			}
		}
	}
}

func (g *Grant) copy() Grant {
	c := *g
	c.Addresses = slices.Clone(g.Addresses)
	return c
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pass: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
