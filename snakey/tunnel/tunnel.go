// Package tunnel has the parts both transports share: the Session a
// transport hands back, the Device packets come from and go to, the pump
// between the two, and the server-side router that sends each packet to the
// right device.
package tunnel

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
)

// DefaultMTU is the tunnel MTU when none is configured. 1280 is the
// smallest MTU IPv6 allows, and RFC 9484 §7.2 requires at least that much
// when the tunnel carries IPv6.
const DefaultMTU = 1280

// MaxMTU bounds the configurable tunnel MTU.
const MaxMTU = 9000

// Params is what a server tells a client when a session starts. A server
// that sets Updates also sends changed Params while the session runs
// (see Updater and Live): routes, DNS and the invite can change in place;
// a change of addresses or MTU ends the session instead, so the client
// connects again and sets its interface up anew.
type Params struct {
	// Addresses are the tunnel addresses assigned to the client.
	Addresses []netip.Prefix
	// Routes are the networks reachable through the tunnel.
	Routes []netip.Prefix
	// DNS are resolvers the client should use inside the tunnel.
	DNS []netip.Addr
	// MTU is the largest IP packet the tunnel carries.
	MTU int
	// Gateways are the server's own tunnel addresses, as far as the
	// transport tells the client (Mamba and Boa do; Viper does not).
	// Services the server offers inside the tunnel, such as passes,
	// listen there.
	Gateways []netip.Addr `json:",omitempty"`
	// Passthrough says the server understands Mamba passthrough
	// packets (header-only encryption, package passthru). Set by Mamba
	// servers that know them; clients use them only if this is set.
	Passthrough bool `json:",omitempty"`
	// Updates says the server sends changed parameters during the
	// session. A client that understands them says so (each transport
	// has its own way), and a server sends them only to such a client;
	// any other client is cut off instead, and connects again.
	Updates bool `json:",omitempty"`
	// Invite is the server's current invite line, if the server knows
	// it (an opaque text to this package; programs define its format).
	// A client may save it in place of the invite it was set up with,
	// so that changed ports, protocols or keys reach it.
	Invite string `json:",omitempty"`
}

// Session is one established tunnel, on either transport.
type Session interface {
	// ReadPacket reads the next IP packet from the peer into b.
	ReadPacket(b []byte) (int, error)
	// WritePacket sends one IP packet to the peer. If the packet cannot
	// be carried, it may return an ICMP packet that the caller should
	// hand back to the packet's sender. WritePacket may modify b.
	WritePacket(b []byte) (icmp []byte, err error)
	// Params returns the session's parameters. On a server they describe
	// the client.
	Params() Params
	// Transport names the transport: "quic" (Viper), "ws" (Boa) or
	// "mamba".
	Transport() string
	// Peer names the other side: the device name on a server, the server
	// address on a client.
	Peer() string
	// Underlay is the address the session's outer connection goes to, if
	// known. A client must keep reaching it outside the tunnel.
	Underlay() netip.Addr
	Close() error
}

// Device is where tunnelled packets come from and go to: normally a TUN
// interface. Read and Write each carry exactly one IP packet.
type Device interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Close() error
}

// Pump copies packets between a device and a session until either side
// fails or ctx ends. It is the whole data path of a client.
func Pump(parent context.Context, dev Device, s Session) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	mtu := s.Params().MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	bd, okd := dev.(BatchDevice)
	bs, oks := s.(BatchSession)
	if okd && oks {
		pumpBatches(ctx, cancel, bd, bs, mtu)
	} else {
		pumpPackets(ctx, cancel, dev, s, mtu)
	}
	<-ctx.Done()
	// Closing the session ends the tunnel-side loop. The device belongs
	// to the caller; its Close ends the device-side loop.
	s.Close()
	if parent.Err() != nil {
		return nil
	}
	return context.Cause(ctx)
}

// pumpPackets is Pump one packet at a time.
func pumpPackets(ctx context.Context, cancel context.CancelCauseFunc, dev Device, s Session, mtu int) {
	go func() {
		buf := make([]byte, MaxMTU+64)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				cancel(fmt.Errorf("device read: %w", err))
				return
			}
			if n == 0 || n > mtu {
				continue
			}
			icmp, err := s.WritePacket(buf[:n])
			if err != nil {
				cancel(fmt.Errorf("tunnel write: %w", err))
				return
			}
			if len(icmp) > 0 {
				dev.Write(icmp)
			}
		}
	}()
	go func() {
		buf := make([]byte, MaxMTU+64)
		for {
			n, err := s.ReadPacket(buf)
			if err != nil {
				cancel(fmt.Errorf("tunnel read: %w", err))
				return
			}
			if n == 0 {
				continue
			}
			if _, err := dev.Write(buf[:n]); err != nil {
				cancel(fmt.Errorf("device write: %w", err))
				return
			}
		}
	}()
}

// Addrs returns the source and destination address of an IP packet.
func Addrs(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 20 {
		return src, dst, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < 40 {
			return src, dst, false
		}
		return netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40])), true
	}
	return src, dst, false
}

// ErrClosed is returned by a closed session or router.
var ErrClosed = io.ErrClosedPipe

// Endpoint is what a server-side transport needs to know to accept
// sessions. Both transports take the same one.
type Endpoint struct {
	// Identity is the server's key pair.
	Identity tls.Certificate
	// Allow lists the devices that may connect.
	Allow *auth.AllowList
	// Lookup returns the session parameters of an allowed device.
	Lookup func(dev auth.Device) (Params, bool)
	// Gateways are the server's own tunnel addresses, at most one per IP
	// version.
	Gateways []netip.Addr
	// MTU is the tunnel MTU. 0 means DefaultMTU.
	MTU int
	// Shape is the start-of-connection padding policy.
	Shape shape.Policy
	// Serve is called with each new session and should block until the
	// session ends. Usually it is (*Router).Serve.
	Serve func(Session) error
	// Invite, if set, returns the invite line a device is told about in
	// its session parameters ("" for none).
	Invite func(dev auth.Device) string
	Log    *slog.Logger

	live liveSessions
}

// Logger returns the endpoint's logger, or the default one.
func (e *Endpoint) Logger() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

// Gateway returns the server's tunnel address of the same IP version as a.
func (e *Endpoint) Gateway(a netip.Addr) (netip.Addr, bool) {
	for _, g := range e.Gateways {
		if g.Unmap().Is4() == a.Unmap().Is4() {
			return g.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// Identify maps the peer's TLS state to an allowed device and its session
// parameters.
func (e *Endpoint) Identify(cs tls.ConnectionState) (auth.Device, Params, error) {
	pin, err := auth.PeerPin(cs)
	if err != nil {
		return auth.Device{}, Params{}, err
	}
	dev, ok := e.Allow.Lookup(pin)
	if !ok {
		return auth.Device{}, Params{}, errors.New("tunnel: unknown device")
	}
	p, ok := e.Params(dev)
	if !ok {
		return auth.Device{}, Params{}, fmt.Errorf("tunnel: device %q has no tunnel address", dev.Name)
	}
	return dev, p, nil
}

// Params returns the full session parameters of an allowed device: what
// Lookup gives, with the MTU, gateways, invite and Updates filled in.
// ok is false if the device has no tunnel address (or is unknown).
func (e *Endpoint) Params(dev auth.Device) (Params, bool) {
	p, ok := e.Lookup(dev)
	if !ok || len(p.Addresses) == 0 {
		return Params{}, false
	}
	p.MTU = e.MTU
	if p.MTU <= 0 {
		p.MTU = DefaultMTU
	}
	p.Gateways = slices.Clone(e.Gateways)
	p.Updates = true
	if e.Invite != nil {
		p.Invite = e.Invite(dev)
	}
	return p, true
}

// Dialer is what a client-side transport needs to know to connect.
type Dialer struct {
	// Identity is the device's key pair.
	Identity tls.Certificate
	// ServerPin is the pin of the only server key the client accepts.
	ServerPin string
	// Shape is the start-of-connection padding policy.
	Shape shape.Policy
	Log   *slog.Logger
	// Protect, if set, is called with each server address just before
	// the client connects to it. A client that routes traffic into the
	// tunnel uses it to keep that address reachable outside the tunnel.
	Protect func(netip.Addr) error
	// Early, if set, returns an IP packet that is waiting to go into the
	// tunnel, or nil. A transport that can carry data in its first
	// message (Mamba) sends it there, so it arrives one round trip
	// sooner.
	Early func() []byte
	// Control, if set, is called for every socket a client transport
	// opens (UDP for Mamba and Viper, TCP for Boa), before it connects,
	// like net.Dialer.Control. A client that can only keep its own
	// sockets out of its tunnel one socket at a time (a phone VPN
	// service) marks or binds the socket here.
	Control func(network, address string, c syscall.RawConn) error
	// Lookup, if set, replaces the system resolver for server host
	// names, for a client whose system resolver is the tunnel itself.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	resolved sync.Map // host name -> []netip.Addr of the last lookup
}

// Resolve returns the addresses of a server host, IPv4 first. If the
// lookup fails and the host was resolved before, the earlier answer is
// used: a client whose tunnel is down, with its routes still in place, may
// have no working resolver, and must still find its server.
func (d *Dialer) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var addrs []netip.Addr
	var err error
	if d.Lookup != nil {
		addrs, err = d.Lookup(lctx, host)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(lctx, "ip", host)
	}
	if err != nil || len(addrs) == 0 {
		if old, ok := d.resolved.Load(host); ok {
			return old.([]netip.Addr), nil
		}
		if err == nil {
			err = fmt.Errorf("no addresses for %s", host)
		}
		return nil, err
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int { return cmp.Compare(a.BitLen(), b.BitLen()) })
	d.resolved.Store(host, addrs)
	return addrs, nil
}

// Known returns the server addresses resolved so far, by host name.
func (d *Dialer) Known() map[string][]netip.Addr {
	m := map[string][]netip.Addr{}
	d.resolved.Range(func(k, v any) bool {
		m[k.(string)] = v.([]netip.Addr)
		return true
	})
	return m
}

// Prime records addresses for a host as if they had been resolved, for a
// client that remembers them from an earlier run.
func (d *Dialer) Prime(host string, addrs []netip.Addr) {
	if len(addrs) > 0 {
		d.resolved.LoadOrStore(host, addrs)
	}
}

// ListenUDP opens an unconnected UDP socket for a client transport,
// with Control applied.
func (d *Dialer) ListenUDP(ctx context.Context) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: d.Control}
	c, err := lc.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

// DialUDP opens a UDP socket connected to raddr, with Control applied.
func (d *Dialer) DialUDP(ctx context.Context, raddr netip.AddrPort) (*net.UDPConn, error) {
	nd := net.Dialer{Control: d.Control}
	c, err := nd.DialContext(ctx, "udp", raddr.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

// Guard calls Protect for one address, if a Protect is set.
func (d *Dialer) Guard(a netip.Addr) error {
	if d.Protect == nil {
		return nil
	}
	return d.Protect(a)
}
