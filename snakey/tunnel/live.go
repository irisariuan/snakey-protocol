package tunnel

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// ErrParamsChanged ends a client session whose server changed the
// device's tunnel addresses or MTU. The client connects again and sets its
// interface up with the new ones.
var ErrParamsChanged = errors.New("the server changed this device's tunnel address or MTU; connecting again")

// SameNetwork reports whether b can replace a in a running session: the
// addresses and the MTU are the same. Anything else (routes, DNS, the
// invite) a client can take in place.
func SameNetwork(a, b Params) bool {
	return slices.Equal(a.Addresses, b.Addresses) && a.MTU == b.MTU
}

// Equal reports whether two sets of parameters tell a client the same.
// Passthrough and Updates, which only say what the server understands,
// are left out.
func Equal(a, b Params) bool {
	return SameNetwork(a, b) && slices.Equal(a.Routes, b.Routes) && slices.Equal(a.DNS, b.DNS) &&
		slices.Equal(a.Gateways, b.Gateways) && a.Invite == b.Invite
}

func cloneParams(p Params) Params {
	p.Addresses = slices.Clone(p.Addresses)
	p.Routes = slices.Clone(p.Routes)
	p.DNS = slices.Clone(p.DNS)
	p.Gateways = slices.Clone(p.Gateways)
	return p
}

// Live holds a session's parameters, which can change while the session
// runs. Its zero value is ready to use. A client session keeps one and
// returns Load from its Params; the program watches Changed.
type Live struct {
	mu sync.Mutex
	p  Params
	ch chan struct{}
}

// Load returns the current parameters.
func (l *Live) Load() Params {
	l.mu.Lock()
	defer l.mu.Unlock()
	return cloneParams(l.p)
}

// Store replaces the parameters and wakes everyone waiting on Changed, if
// they differ from the current ones. It reports whether they did.
func (l *Live) Store(p Params) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if Equal(l.p, p) && l.p.Passthrough == p.Passthrough && l.p.Updates == p.Updates {
		return false
	}
	l.p = cloneParams(p)
	if l.ch != nil {
		close(l.ch)
		l.ch = nil
	}
	return true
}

// Changed returns a channel that is closed at the next change.
func (l *Live) Changed() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ch == nil {
		l.ch = make(chan struct{})
	}
	return l.ch
}

// Watchable is a client session whose parameters can change while it
// runs. After the channel from Changed closes, Params returns the new
// ones; call Changed again for the next change. Addresses and MTU never
// change in place: a server that changes them ends the session.
type Watchable interface {
	Changed() <-chan struct{}
}

// Updater is a server session that can give its client new parameters
// without ending the session.
type Updater interface {
	// Update sends p to the client and makes it the session's Params.
	// It returns false, and changes nothing, if the client cannot take
	// p in place: a client that did not say it understands updates, a
	// transport that cannot carry the change, or a change of addresses
	// or MTU. The caller then ends the session, and the client gets p
	// when it connects again.
	Update(p Params) bool
}

// liveSessions is the endpoint's list of running sessions, for Refresh.
type liveSessions struct {
	mu sync.Mutex
	m  map[Session]auth.Device
	// last is when Refresh last took the list.
	last time.Time

	// one lets only one refresh run at a time: an earlier one that is
	// slower would put old parameters in place of new ones.
	one sync.Mutex
}

// setupTime is longer than any session takes from the handshake, when it
// gets its parameters, to Run.
const setupTime = 30 * time.Second

// Run serves a new session of dev: it calls Serve and keeps the session on
// the list Refresh goes through until Serve returns. Transports call it.
func (e *Endpoint) Run(dev auth.Device, s Session) error {
	e.live.mu.Lock()
	if e.live.m == nil {
		e.live.m = map[Session]auth.Device{}
	}
	e.live.m[s] = dev
	recent := !e.live.last.IsZero() && time.Since(e.live.last) < setupTime
	e.live.mu.Unlock()
	if recent {
		// It may have its parameters from before that refresh, which
		// did not see it.
		go e.refresh(map[Session]auth.Device{s: dev})
	}
	defer func() {
		e.live.mu.Lock()
		delete(e.live.m, s)
		e.live.mu.Unlock()
	}()
	return e.Serve(s)
}

// Refresh brings every running session up to date after the server's
// devices, routes, DNS or invite changed (after Allow.Replace and with
// Lookup and Invite answering the new way). A session whose device is
// gone is closed. One whose parameters changed gets them in place where
// its client can take them (Updater), and is closed otherwise, so the
// client connects again and gets them then. It returns how many sessions
// were updated and how many closed.
func (e *Endpoint) Refresh() (updated, closed int) {
	e.live.mu.Lock()
	all := make(map[Session]auth.Device, len(e.live.m))
	for s, d := range e.live.m {
		all[s] = d
	}
	e.live.last = time.Now()
	e.live.mu.Unlock()
	return e.refresh(all)
}

func (e *Endpoint) refresh(all map[Session]auth.Device) (updated, closed int) {
	// Who lost the right to be here goes first and does not wait: an
	// update can take up to a minute with a stalled client.
	for s, dev := range all {
		if !e.allowed(dev) {
			s.Close()
			delete(all, s)
			closed++
		}
	}
	e.live.one.Lock()
	defer e.live.one.Unlock()
	for s, dev := range all {
		ok := e.allowed(dev)
		var p Params
		if ok {
			p, ok = e.Params(dev)
		}
		if !ok {
			s.Close()
			closed++
			continue
		}
		cur := s.Params()
		if Equal(cur, p) {
			continue
		}
		if u, isU := s.(Updater); isU && SameNetwork(cur, p) && u.Update(p) {
			updated++
			continue
		}
		s.Close()
		closed++
	}
	if updated+closed > 0 {
		e.Logger().Info("sessions refreshed", "updated", updated, "closed", closed)
	}
	return updated, closed
}

func (e *Endpoint) allowed(dev auth.Device) bool {
	if e.Allow == nil {
		return true
	}
	now, still := e.Allow.Lookup(dev.Pin)
	return still && now.Name == dev.Name
}

// Sessions returns how many sessions the endpoint runs now.
func (e *Endpoint) Sessions() int {
	e.live.mu.Lock()
	defer e.live.mu.Unlock()
	return len(e.live.m)
}
