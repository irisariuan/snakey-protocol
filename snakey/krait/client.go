package krait

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Target says how to find a Krait server. The keys are the Mamba keys.
type Target struct {
	// Meet is the meeting point's URL.
	Meet string
	// Room is the server's room there (see Room).
	Room string
	// STUN are the servers asked for this device's public address,
	// host:port. Empty means DefaultSTUN.
	STUN []string
	// ServerKey is the server's Mamba public key.
	ServerKey mamba.Key
	// Key is this device's Mamba private key.
	Key mamba.Key
	// NoOffload and Passthrough are as in mamba.Target.
	NoOffload   bool
	Passthrough bool
	// Control, if set, is called for every socket (as
	// net.Dialer.Control) in place of the Dialer's Control and Protect.
	// It must keep the socket outside the tunnel by itself, whatever the
	// address, by binding it to a network interface for example. That is
	// better than Protect, where a system has it: Krait talks to several
	// addresses, some shared with others (a CDN's), and a route for each
	// would let every program reach them outside the tunnel.
	Control func(network, address string, c syscall.RawConn) error
	// Skip, if set, names addresses the server may offer that must not be
	// tried on its word alone: Dialer.Guard opens a way around the tunnel
	// to each address before it is tried, and one that programs use
	// through the tunnel (a DNS server) may be another machine's here.
	// Such an address is still used once the server's own signed checks
	// arrive from it.
	Skip func(netip.Addr) bool
}

// Hosts are the names Dial looks up: the meeting point and the STUN
// servers.
func (t Target) Hosts() []string {
	var out []string
	if u, err := url.Parse(t.Meet); err == nil {
		out = append(out, u.Hostname())
	}
	stun, _ := stunOrDefault(t.STUN)
	for _, s := range stun {
		if host, _, err := net.SplitHostPort(s); err == nil {
			out = append(out, host)
		}
	}
	return out
}

// giveUp is how long a session whose packets go unanswered lasts. The
// opening in the NATs is gone then (a network change, a restart), and only
// another meeting makes a new one.
const giveUp = 10 * time.Second

// checkFor is how long the two sides look for a path once they know each
// other's addresses. Checks go out every second or less, so where none got
// through by then, none will.
const checkFor = 5 * time.Second

// Dial finds a path to the server and returns the session on it.
func Dial(ctx context.Context, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	s, err := dial(ctx, t, d)
	if err != nil {
		return nil, fmt.Errorf("krait: %w", err)
	}
	return s, nil
}

func dial(ctx context.Context, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	room, err := roomURL(t.Meet, t.Room)
	if err != nil {
		return nil, err
	}
	stun, err := stunOrDefault(t.STUN)
	if err != nil {
		return nil, err
	}
	me, err := dhKey(t.Key)
	if err != nil {
		return nil, err
	}
	control, guard := d.Control, d.Guard
	if t.Control != nil {
		control, guard = t.Control, func(netip.Addr) error { return nil }
	}
	out := outside{once(d.Resolve), guard, control}
	// Looked up while the STUN servers are: with the tunnel down behind a
	// kill switch each lookup may wait for a resolver that is not there,
	// before the last known address is used.
	if u, err := url.Parse(t.Meet); err == nil {
		go out.resolve(ctx, u.Hostname())
	}

	socks, err := listen(ctx, control)
	if err != nil {
		return nil, err
	}
	keep := -1 // the socket the session took over
	defer func() {
		for i, s := range socks {
			if i != keep {
				s.c.Close()
			}
		}
	}()

	// Readers: they serve the questions to the STUN servers first and
	// the checks afterwards, and must be gone before Mamba reads.
	var a asker
	check := make(chan *checker, len(socks))
	for _, s := range socks {
		go s.read(&a, check)
	}
	send := func(b []byte, to netip.AddrPort) {
		if s := socks.of(to); s != nil {
			s.c.WriteToUDPAddrPort(b, to)
		}
	}
	nets := localNets(nil, control)
	servers, _ := out.stunAddrs(ctx, stun, socks[0].v4, len(socks) > 1 || !socks[0].v4)
	seen := a.ask(ctx, servers, send)
	var port4, port6 uint16
	for _, s := range socks {
		if s.v4 {
			port4 = s.port()
		} else {
			port6 = s.port()
		}
	}
	mine := offer{creds: newCreds(), Candidates: candidates(nets, port4, port6, seen)}
	if len(mine.Candidates) == 0 {
		return nil, errors.New("this device has no network")
	}
	hs, msg, err := sealOffer(me, t.ServerKey, mine)
	if err != nil {
		return nil, err
	}
	hc := out.client()
	defer hc.CloseIdleConnections()
	reply, err := exchange(ctx, hc, room, msg)
	if err != nil {
		return nil, err
	}
	theirs, err := openAnswer(hs, reply)
	if err != nil {
		return nil, err
	}

	may := usable(nets, nil)
	c := newChecker(mine.creds, theirs.creds, true, send, func(ap netip.AddrPort) bool {
		// Guard keeps the address outside the tunnel, as for any
		// server address before it is dialled.
		return may(ap) && socks.of(ap) != nil && guard(ap.Addr()) == nil
	})
	for range socks {
		check <- c
	}
	for _, ap := range theirs.Candidates {
		if t.Skip == nil || !t.Skip(ap.Addr()) {
			c.add(ap, false)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, checkFor)
	defer cancel()
	to, ok := c.run(cctx)
	if !ok {
		return nil, errors.New("no direct path to the server: a network in between lets no such connection through")
	}
	s := socks.of(to)
	s.stop()
	for i := range socks {
		if socks[i] == s {
			keep = i // DialPath owns it now, also if it fails
		}
	}
	peer := t.Meet
	if u, err := url.Parse(t.Meet); err == nil {
		peer = u.Host
	}
	return mamba.DialPath(ctx, mamba.Path{Conn: s.c, To: to, Transport: "krait", Peer: peer, GiveUp: giveUp},
		mamba.Target{ServerKey: t.ServerKey, Key: t.Key, NoOffload: t.NoOffload, Passthrough: t.Passthrough}, d)
}

// sock is one of a client's sockets, one per IP version.
type sock struct {
	c    *net.UDPConn
	v4   bool
	done chan struct{} // closed when read returned
}

type socks []*sock

// listen opens the client's sockets. One IP version is enough.
func listen(ctx context.Context, control func(string, string, syscall.RawConn) error) (socks, error) {
	lc := net.ListenConfig{Control: control}
	var out socks
	var errs []error
	for _, n := range []string{"udp4", "udp6"} {
		c, err := lc.ListenPacket(ctx, n, ":0")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, &sock{c: c.(*net.UDPConn), v4: n == "udp4", done: make(chan struct{})})
	}
	if len(out) == 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func (ss socks) of(to netip.AddrPort) *sock {
	for _, s := range ss {
		if s.v4 == to.Addr().Is4() {
			return s
		}
	}
	return nil
}

func (s *sock) port() uint16 { return s.c.LocalAddr().(*net.UDPAddr).AddrPort().Port() }

// stop ends read and leaves the socket ready for another reader.
func (s *sock) stop() {
	s.c.SetReadDeadline(time.Now())
	<-s.done
	s.c.SetReadDeadline(time.Time{})
}

// read passes STUN messages on until the socket closes or stop is called.
func (s *sock) read(a *asker, next <-chan *checker) {
	defer close(s.done)
	var c *checker
	buf := make([]byte, 2048)
	for {
		n, from, err := s.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.Is(err, net.ErrClosed) || errors.As(err, &ne) && ne.Timeout() {
				return
			}
			time.Sleep(time.Millisecond) // whatever it is, do not spin on it
			continue
		}
		if c == nil {
			select {
			case c = <-next:
			default:
			}
		}
		m, ok := parseSTUN(buf[:n])
		if !ok {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if a.handle(m, from) || c == nil {
			continue
		}
		c.handle(m, from, func(b []byte) { s.c.WriteToUDPAddrPort(b, from) })
	}
}
