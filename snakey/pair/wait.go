package pair

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// A server's wait for one device, shared by every program that has one.

const (
	// handshakeTime is how long the key agreement may take.
	handshakeTime = 10 * time.Second
	// maxConns and maxPerAddr are how many connections may be open at
	// once, so that stray ones cannot hold up a device.
	maxConns   = 16
	maxPerAddr = 2
)

// compareTime is how long comparing icons may take (tests change it).
var compareTime = 5 * time.Minute

var (
	// ErrDiffer ends a wait: the person at the server said that the
	// icons of an older device differ.
	ErrDiffer = errors.New("the icons differ, so someone may be in between: nothing was added")
	// ErrDeviceDiffer ends a wait: the older device said so.
	ErrDeviceDiffer = errors.New("the device said the icons differ: nothing was added")
	// ErrGone ends a wait: the device left halfway.
	ErrGone = errors.New("the device went away before it was paired")
	// ErrBusy ends a wait: several older devices came at once.
	ErrBusy = errors.New("several devices connected at once: nothing was added")
	// ErrLate ends a wait: nobody at the server answered an older device.
	ErrLate = errors.New("nobody confirmed the icons in time")
	// ErrNoOlder is returned by Compare when no older device waits.
	ErrNoOlder = errors.New("no icons to confirm")
)

// Older is a connected device that cannot take the server's icons: an
// older version, which shows icons of its own to compare. It never
// replaces the way of entering icons by itself; the person at the server
// has to choose it (Waiter.Compare).
type Older struct {
	Icons Icons
	From  net.Addr
}

// Result is how a wait ended.
type Result struct {
	// Session is the proven link to the device, Device what it sent.
	// The caller adds the device, sends it Match with its invite (or
	// NoMatch) and closes the link.
	Session *Session
	Device  Device
	// Err, if set, says why there is no device.
	Err error
}

// WaitOptions are the options of Kind.Wait.
type WaitOptions struct {
	// Code is the icons the server shows for the person to enter on the
	// device. nil: the person at the server cannot see such icons, so
	// every device compares them, as with an older server. Sync and SyncKey
	// need it (ErrEnterOnly).
	Code *Code
	// Allow says which addresses devices may connect from (nil: any).
	Allow func(netip.Addr) bool
	// Changed is called when Older, TurnedAway or Again may have changed (nil:
	// not needed).
	Changed func()
}

// Waiter is a server's wait for one device.
type Waiter struct {
	kind   *Kind
	o      WaitOptions
	ctx    context.Context
	cancel context.CancelFunc
	ln     net.Listener
	done   chan Result

	mu       sync.Mutex
	ended    bool
	conns    map[net.Conn]netip.Addr
	older    *Older
	olderS   *Session
	hadOlder bool // one older device per wait: each is a guess
	hidden   int  // devices that saw this server's key and did not show theirs
	turned   bool // an older device was turned away
	again    bool // an older device can compare when it connects again
	// plain are the addresses of devices that enter icons, but not these
	// (from before the colours): their next connection compares.
	plain    map[netip.Addr]bool
	agreed   bool // the person at the server said its icons match
	olderMsg *Message
}

// Wait waits on ln for one device until ctx ends, and closes ln.
func (k *Kind) Wait(ctx context.Context, ln net.Listener, o WaitOptions) *Waiter {
	w := &Waiter{kind: k, o: o, ln: ln, done: make(chan Result, 1), conns: map[net.Conn]netip.Addr{}, plain: map[netip.Addr]bool{}}
	w.ctx, w.cancel = context.WithCancel(ctx)
	context.AfterFunc(w.ctx, func() { w.end(Result{Err: context.Cause(w.ctx)}, nil) })
	if k.enterOnly && o.Code == nil {
		w.end(Result{Err: ErrEnterOnly}, nil)
		return w
	}
	go w.accept()
	return w
}

// Done gives the result, once.
func (w *Waiter) Done() <-chan Result { return w.done }

// Older is the older device that waits for the icons to be compared, nil
// if there is none.
func (w *Waiter) Older() *Older {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.older
}

// TurnedAway says that an older device came that this wait could not take
// (it takes one, and none after a connection that broke off halfway): the
// person has to start a new wait to compare icons.
func (w *Waiter) TurnedAway() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.turned
}

// Again says that an older device came that asks its person for icons of
// the kind it knows, which this server does not show. It can compare icons
// once the person connects from it a second time.
func (w *Waiter) Again() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.again
}

// Compare passes what the person at the server says about the icons of
// the older device. A no ends the wait.
func (w *Waiter) Compare(match bool) error {
	w.mu.Lock()
	if w.ended || w.older == nil || w.agreed {
		w.mu.Unlock()
		return ErrNoOlder
	}
	s, m := w.olderS, w.olderMsg
	w.agreed = match
	w.mu.Unlock()
	if !match {
		// The link ends with the wait, so the device hears it first.
		s.SetDeadline(time.Now().Add(handshakeTime))
		s.Send(Message{Type: NoMatch, Error: "the server's owner said the icons differ"})
		w.end(Result{Err: ErrDiffer}, nil)
		return nil
	}
	if m != nil {
		w.end(Result{Session: s, Device: *m.Device}, s)
	}
	return nil
}

// end ends the wait with r, unless it has ended; keep is the link that
// stays open. It reports whether r is the result.
func (w *Waiter) end(r Result, keep *Session) bool {
	w.mu.Lock()
	if w.ended {
		w.mu.Unlock()
		return false
	}
	w.ended = true
	w.older = nil
	for c := range w.conns {
		if keep == nil || c != keep.conn {
			c.Close()
		}
	}
	w.mu.Unlock()
	w.ln.Close()
	w.done <- r
	w.cancel()
	return true
}

func (w *Waiter) accept() {
	for retries := 0; ; {
		conn, err := w.ln.Accept()
		if err != nil {
			// A passing error (out of file descriptors, a connection
			// aborted) is waited out; a lasting one ends the wait.
			if w.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && retries < 50 {
				retries++
				select {
				case <-time.After(100 * time.Millisecond):
					continue
				case <-w.ctx.Done():
				}
			}
			w.end(Result{Err: err}, nil)
			return
		}
		retries = 0
		ra, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		ip := ra.Addr().Unmap()
		if w.add(conn, ip) {
			go w.serve(conn, ip)
		} else {
			conn.Close()
		}
	}
}

func (w *Waiter) add(conn net.Conn, ip netip.Addr) bool {
	if w.o.Allow != nil && !w.o.Allow(ip) {
		return false
	}
	// One machine can have any number of addresses in its IPv6 network.
	net64 := func(a netip.Addr) netip.Prefix {
		if !a.Is6() || a.IsLinkLocalUnicast() {
			return netip.Prefix{}
		}
		p, _ := a.WithZone("").Prefix(64)
		return p
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	same, near, n := 0, 0, net64(ip)
	for _, a := range w.conns {
		if a == ip {
			same++
		}
		if n.IsValid() && net64(a) == n {
			near++
		}
	}
	if w.ended || len(w.conns) >= maxConns || same >= maxPerAddr || near >= maxConns/2 {
		return false
	}
	w.conns[conn] = ip
	return true
}

func (w *Waiter) drop(conn net.Conn) {
	w.mu.Lock()
	delete(w.conns, conn)
	w.mu.Unlock()
	conn.Close()
}

// serve runs one connection. A device that has the server's key knows the
// icons to compare, so one that then leaves without showing its own key
// may be trying again and again until they are those of someone else's
// screen. hidden counts these, and after one no older device is taken.
// Entering icons goes on: it does not depend on those keys.
func (w *Waiter) serve(conn net.Conn, ip netip.Addr) {
	conn.SetDeadline(time.Now().Add(handshakeTime))
	shown := false
	w.mu.Lock()
	enter := w.o.Code != nil && !w.plain[ip]
	delete(w.plain, ip) // once: other devices may be behind this address
	w.mu.Unlock()
	s, err := w.kind.accept(conn, enter, func() {
		shown = true
		w.mu.Lock()
		w.hidden++
		w.mu.Unlock()
	})
	if err != nil {
		w.mu.Lock()
		dead := shown && w.o.Code == nil && !w.hadOlder
		w.mu.Unlock()
		if dead {
			w.end(Result{Err: ErrGone}, nil) // no device can be taken now
		}
		w.drop(conn)
		return
	}
	if !s.Entering {
		w.serveOlder(s, conn)
		return
	}
	w.mu.Lock()
	w.hidden--
	w.mu.Unlock()
	conn.SetDeadline(time.Now().Add(coloursTime))
	if err := s.colours(false); err != nil {
		if errors.Is(err, ErrOlderDevice) && !w.kind.enterOnly {
			w.mu.Lock()
			if w.hadOlder || w.hidden > 0 {
				w.turned, w.again = true, false // too late to compare in this wait
			} else {
				w.again, w.plain[ip] = true, true
			}
			w.mu.Unlock()
			w.changed()
		}
		w.drop(conn)
		return
	}
	conn.SetDeadline(time.Time{}) // the person has as long as the wait
	err = w.o.Code.Check(s)
	switch {
	case errors.Is(err, ErrWrongIcons), errors.Is(err, ErrGone):
		w.end(Result{Err: err}, nil)
	case err == nil:
		conn.SetDeadline(time.Now().Add(handshakeTime))
		m, err := s.Recv()
		if err != nil || m.Type != Match || m.Device == nil {
			w.end(Result{Err: ErrGone}, nil)
			break
		}
		if w.end(Result{Session: s, Device: *m.Device}, s) {
			return // the caller's now
		}
	}
	w.drop(conn)
}

func (w *Waiter) changed() {
	if w.o.Changed != nil {
		w.o.Changed()
	}
}

func (w *Waiter) serveOlder(s *Session, conn net.Conn) {
	defer w.changed()
	until := time.NewTimer(compareTime)
	defer until.Stop()
	conn.SetDeadline(time.Now().Add(compareTime))
	w.mu.Lock()
	w.hidden--
	// Another device that has not shown its key yet may be the same
	// stranger's, who shows only the one that fits.
	if w.ended || w.hadOlder || w.hidden > 0 {
		dead := w.o.Code == nil && !w.hadOlder
		w.hadOlder, w.turned, w.again = true, true, false
		w.mu.Unlock()
		if dead {
			w.end(Result{Err: ErrBusy}, nil) // no device can be taken now
		}
		w.drop(conn)
		return
	}
	w.hadOlder = true
	w.again = false
	w.older, w.olderS = &Older{Icons: s.Icons, From: conn.RemoteAddr()}, s
	w.mu.Unlock()
	w.changed()

	m, err := s.Recv() // the device may answer first, a no included
	yes := err == nil && m.Type == Match && m.Device != nil
	w.mu.Lock()
	agreed := w.agreed
	if yes {
		w.olderMsg = &m
	} else {
		w.older = nil
	}
	w.mu.Unlock()
	switch {
	case yes && agreed:
		if !w.end(Result{Session: s, Device: *m.Device}, s) {
			w.drop(conn)
		}
	case yes: // the person at the server is next (Compare)
		select {
		case <-until.C:
		case <-w.ctx.Done():
			return
		}
		w.mu.Lock()
		late := !w.agreed
		if late {
			w.older = nil
		}
		w.mu.Unlock()
		if late {
			if w.o.Code == nil {
				w.end(Result{Err: ErrLate}, nil)
			}
			w.drop(conn)
		}
	case agreed || w.o.Code == nil:
		r := Result{Err: ErrGone}
		if err == nil {
			r.Err = ErrDeviceDiffer
		}
		w.end(r, nil)
		w.drop(conn)
	default: // icons can still be entered on another device
		w.drop(conn)
	}
}
