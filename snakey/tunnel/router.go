package tunnel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
)

// Router is the server's data path. It owns the server's device, keeps one
// session per client address, sends packets read from the device to the
// session that owns the destination address, and writes packets received
// from sessions to the device.
//
// A packet from a session is accepted only if its source address belongs to
// that session, so one device cannot send as another.
type Router struct {
	dev Device
	log *slog.Logger

	mu       sync.RWMutex
	sessions map[netip.Addr]Session
}

// NewRouter returns a router for dev.
func NewRouter(dev Device, log *slog.Logger) *Router {
	if log == nil {
		log = slog.Default()
	}
	return &Router{dev: dev, log: log, sessions: make(map[netip.Addr]Session)}
}

// Serve attaches a session and blocks, forwarding its packets, until the
// session ends. If the device connects twice, the new session replaces the
// old one, which is closed: that is what a device moving between networks
// or transports looks like.
func (r *Router) Serve(s Session) error {
	addrs := s.Params().Addresses
	if len(addrs) == 0 {
		return errors.New("tunnel: session has no addresses")
	}
	var old []Session
	r.mu.Lock()
	for _, p := range addrs {
		a := p.Addr().Unmap()
		if prev, ok := r.sessions[a]; ok && prev != s {
			old = append(old, prev)
		}
		r.sessions[a] = s
	}
	r.mu.Unlock()
	for _, o := range old {
		o.Close()
	}
	defer func() {
		r.mu.Lock()
		for _, p := range addrs {
			a := p.Addr().Unmap()
			if r.sessions[a] == s {
				delete(r.sessions, a)
			}
		}
		r.mu.Unlock()
		s.Close()
	}()

	buf := make([]byte, MaxMTU+64)
	for {
		n, err := s.ReadPacket(buf)
		if err != nil {
			return err
		}
		src, _, ok := Addrs(buf[:n])
		if !ok || !owns(addrs, src) {
			continue
		}
		if _, err := r.dev.Write(buf[:n]); err != nil {
			return fmt.Errorf("tunnel: device write: %w", err)
		}
	}
}

func owns(addrs []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range addrs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Run reads packets from the device and sends each to the session that
// owns its destination. It returns when the device fails or is closed.
func (r *Router) Run() error {
	buf := make([]byte, MaxMTU+64)
	for {
		n, err := r.dev.Read(buf)
		if err != nil {
			return fmt.Errorf("tunnel: device read: %w", err)
		}
		_, dst, ok := Addrs(buf[:n])
		if !ok {
			continue
		}
		r.mu.RLock()
		s := r.sessions[dst.Unmap()]
		r.mu.RUnlock()
		if s == nil || n > mtuOf(s) {
			continue
		}
		icmp, err := s.WritePacket(buf[:n])
		if err != nil {
			// The session's own read loop notices the failure and
			// detaches it.
			continue
		}
		if len(icmp) > 0 {
			r.dev.Write(icmp)
		}
	}
}

func mtuOf(s Session) int {
	if m := s.Params().MTU; m > 0 {
		return m
	}
	return DefaultMTU
}

// Sessions returns how many client addresses are attached.
func (r *Router) Sessions() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}
