// Package transport is snakey's fast path: HTTP/3 over QUIC carrying IP
// packets with MASQUE CONNECT-IP (RFC 9484) in unreliable QUIC datagrams.
// It also holds Dial, which tries the configured transports in order.
package transport

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	connectip "github.com/irisariuan/snakey-protocol/third_party/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Path is the path of the CONNECT-IP request. It is the well-known form
// from RFC 9484 §3 with no variables: snakey tunnels all traffic, it does
// not ask for one target.
const Path = "/.well-known/masque/ip/*/*/"

// datagramOverhead is the room left between the tunnel MTU and the QUIC
// packet size: a short header with a 20-byte connection ID, the packet
// number, the AEAD tag, the DATAGRAM frame header and the HTTP Datagram
// prefix come to under 50 bytes.
const datagramOverhead = 80

const setupTimeout = 10 * time.Second

// maxStreams is how many request streams a peer may have open on one
// connection: the session's own, and a little slack. It is kept small
// because every open stream can hold a queue of datagrams.
const maxStreams = 4

// Congestion picks the congestion control for what one end of the fast
// path sends. Each end chooses for its own direction.
type Congestion string

const (
	// CongestionNone (the default) sends tunnelled packets as soon as
	// they are ready, like WireGuard. The connections inside the tunnel
	// run their own congestion control; a second one on the outer
	// connection starves them on lossy links (measured 2.8 Mbit/s
	// instead of 40 on a 50 Mbit/s link with 1% loss, see
	// docs/BENCHMARK.md). RFC 9484 Section 10 allows skipping it.
	CongestionNone Congestion = ""
	// CongestionBBR paces the outer connection with BBR (version 1,
	// ported from Hysteria). It keeps a sender inside the tunnel that
	// ignores congestion from flooding the link, at some cost in speed.
	CongestionBBR Congestion = "bbr"
)

// ParseCongestion reads a congestion setting: "", "none" or "bbr".
func ParseCongestion(s string) (Congestion, error) {
	switch s {
	case "", "none":
		return CongestionNone, nil
	case "bbr":
		return CongestionBBR, nil
	}
	return "", fmt.Errorf("unknown congestion control %q (use none or bbr)", s)
}

// String names the setting as the config files spell it.
func (c Congestion) String() string {
	if c == CongestionBBR {
		return "bbr"
	}
	return "none"
}

func (c Congestion) quic() string {
	if c == CongestionBBR {
		return "bbr"
	}
	return "none"
}

func quicConfig(mtu int, cc Congestion) *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		// Start with packets big enough for a full tunnel MTU, so the
		// tunnel never has to wait for path MTU discovery. The path
		// must carry UDP payloads of this size.
		InitialPacketSize: uint16(mtu + datagramOverhead),
		KeepAlivePeriod:   15 * time.Second,
		MaxIdleTimeout:    45 * time.Second,
		Allow0RTT:         false,
		// A session is one request stream, and a server opens none.
		// Every stream a peer may open can hold a queue of datagrams
		// (512 of them, see third_party/quic-go/SNAKEY-PATCH.md), from
		// before its request is read: quic-go's default of 100
		// streams would let one device make the server hold 100 such
		// queues per connection.
		MaxIncomingStreams: maxStreams,
		// This field exists only in the patched quic-go in
		// third_party/; see Congestion.
		SnakeyCongestionControl: cc.quic(),
	}
}

// fastSession is a tunnel.Session over one CONNECT-IP stream.
type fastSession struct {
	conn   *connectip.Conn
	mu     sync.Mutex // serializes changes of params (DNS arrives late; routes and DNS can change)
	params tunnel.Live
	mtu    int
	server bool
	// peerUpdates (server side) says the client takes route and DNS
	// changes during the session.
	peerUpdates bool
	peer        string
	underlay    netip.Addr
	policy      shape.Policy
	// chaff[0] is the IPv4 source and destination for chaff, chaff[1]
	// the IPv6 one. Invalid addresses mean no chaff for that version.
	chaff [2][2]netip.Addr
	sent  atomic.Uint64
	// answers are the ICMP answers of WritePackets that Answers has
	// not handed out yet.
	answerMu sync.Mutex
	answers  [][]byte

	closeOnce sync.Once
	closeFn   func()
}

func (s *fastSession) Params() tunnel.Params { return s.params.Load() }

// Changed is closed when the server sends new routes or DNS
// (tunnel.Watchable).
func (s *fastSession) Changed() <-chan struct{} { return s.params.Changed() }

// change applies fn to the parameters.
func (s *fastSession) change(fn func(p *tunnel.Params)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.params.Load()
	fn(&p)
	s.params.Store(p)
}

// Update sends the client new routes and DNS (tunnel.Updater, server
// side). CONNECT-IP has capsules for both (RFC 9484 §4.7, and DNS). It
// has none for the invite, which the client gets in a response header
// when it connects; a changed invite therefore needs a new session.
func (s *fastSession) Update(p tunnel.Params) bool {
	cur := s.params.Load()
	if !s.server || !s.peerUpdates || !tunnel.SameNetwork(cur, p) || p.Invite != cur.Invite {
		return false
	}
	if !slices.Equal(cur.Routes, p.Routes) {
		if err := s.conn.AdvertiseRoute(ipRoutes(p.Routes)); err != nil {
			return false
		}
	}
	if !slices.Equal(cur.DNS, p.DNS) {
		if err := s.conn.SendDNSConfiguration(dnsConfig(p.DNS)); err != nil {
			return false
		}
	}
	p.Updates = true
	s.params.Store(p)
	return true
}
func (s *fastSession) Transport() string    { return "quic" }
func (s *fastSession) Peer() string         { return s.peer }
func (s *fastSession) Underlay() netip.Addr { return s.underlay }

func (s *fastSession) ReadPacket(b []byte) (int, error) {
	for {
		n, err := s.conn.ReadPacket(b)
		if err != nil {
			return 0, err
		}
		if shape.IsChaff(b[:n]) {
			continue
		}
		return n, nil
	}
}

// ReadPackets reads at least one packet, and every packet that arrived
// with it (tunnel.BatchSession): the device then gets the whole burst in
// one write.
func (s *fastSession) ReadPackets(bufs [][]byte, sizes []int) (int, error) {
	for {
		got, err := s.conn.ReadPackets(bufs, sizes)
		if err != nil {
			return 0, err
		}
		n := 0
		for i := range got {
			if shape.IsChaff(bufs[i][:sizes[i]]) {
				continue
			}
			if n != i {
				// Close the gap chaff left: the caller's buffers
				// swap places, none is lost.
				bufs[n], bufs[i] = bufs[i], bufs[n]
				sizes[n] = sizes[i]
			}
			n++
		}
		if n > 0 {
			return n, nil
		}
	}
}

// WritePackets sends the packets in order (tunnel.BatchSession). The
// answer that WritePacket returns for a packet too large for a QUIC
// datagram (ICMP "too large") is kept for Answers.
func (s *fastSession) WritePackets(pkts [][]byte) error {
	for _, b := range pkts {
		icmp, err := s.WritePacket(b)
		if err != nil {
			return err
		}
		if len(icmp) > 0 {
			s.answerMu.Lock()
			if len(s.answers) < maxAnswers {
				s.answers = append(s.answers, icmp)
			}
			s.answerMu.Unlock()
		}
	}
	return nil
}

// maxAnswers is how many ICMP answers the session keeps between two
// calls of Answers. One per flow is all a sender needs, and a batch of
// packets that are all too large must not become as many answers.
const maxAnswers = 8

// Answers returns the ICMP answers to packets that WritePackets could
// not send (tunnel.Answerer).
func (s *fastSession) Answers() [][]byte {
	s.answerMu.Lock()
	defer s.answerMu.Unlock()
	a := s.answers
	s.answers = nil
	return a
}

func (s *fastSession) WritePacket(b []byte) ([]byte, error) {
	v6 := len(b) > 0 && b[0]>>4 == 6
	icmp, err := s.conn.WritePacket(b)
	if err != nil {
		return nil, err
	}
	if seq := s.sent.Add(1) - 1; s.policy.Active(seq) {
		pair := s.chaff[0]
		if v6 {
			pair = s.chaff[1]
		}
		if pair[0].IsValid() && pair[1].IsValid() {
			for range s.policy.ChaffCount() {
				s.conn.WritePacket(shape.MakeChaff(pair[0], pair[1], shape.ChaffSize(v6, s.mtu)))
			}
		}
	}
	return icmp, nil
}

func (s *fastSession) Close() error {
	s.closeOnce.Do(func() {
		s.conn.Close()
		if s.closeFn != nil {
			s.closeFn()
		}
	})
	return nil
}

// FastServer is a running fast-path listener.
type FastServer struct {
	udp  *net.UDPConn
	kc   *knockConn
	tr   *quic.Transport
	h3   *http3.Server
	done chan struct{}
}

// Addr returns the UDP address the server listens on.
func (s *FastServer) Addr() net.Addr { return s.udp.LocalAddr() }

// Dropped returns how many packets the knock filter has dropped.
func (s *FastServer) Dropped() uint64 { return s.kc.dropped.Load() }

// Close stops the listener and every session on it.
func (s *FastServer) Close() error {
	s.h3.Close()
	s.tr.Close()
	return s.udp.Close()
}

// ListenFast starts the fast path on a UDP address. cc is the congestion
// control for what the server sends (downloads).
func ListenFast(addr string, knock [32]byte, ep *tunnel.Endpoint, cc Congestion) (*FastServer, error) {
	return ListenFastWith(addr, knock, ep, cc, FastOptions{})
}

// FastOptions are the less common settings of a fast path server.
type FastOptions struct {
	// Control, if set, is called for the server's socket before it is
	// bound, as net.ListenConfig.Control: a program uses it to keep the
	// socket outside its own VPN routes (a socket mark or a bound
	// interface), so answers reach the clients directly. For an address
	// without a host the socket is dual-stack, which Control sees as
	// "udp6": set the IPv6 option there, and the IPv4 one too where the
	// platform needs both for IPv4-mapped traffic (Windows).
	Control func(network, address string, c syscall.RawConn) error
}

// ListenFastWith is ListenFast with options.
func ListenFastWith(addr string, knock [32]byte, ep *tunnel.Endpoint, cc Congestion, o FastOptions) (*FastServer, error) {
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	pc, err := (&net.ListenConfig{Control: o.Control}).ListenPacket(context.Background(), "udp", uaddr.String())
	if err != nil {
		return nil, err
	}
	udp := pc.(*net.UDPConn)
	kc := newKnockConn(udp, knock)
	// No StatelessResetKey: the server must not answer packets of
	// connections it does not know.
	tr := &quic.Transport{Conn: kc}
	tlsConf := http3.ConfigureTLSConfig(tlsServer(ep))
	ln, err := tr.ListenEarly(tlsConf, quicConfig(maxMTU(ep), cc))
	if err != nil {
		udp.Close()
		return nil, err
	}
	s := &FastServer{udp: udp, kc: kc, tr: tr, done: make(chan struct{})}
	s.h3 = &http3.Server{
		Handler:         fastHandler{ep: ep},
		EnableDatagrams: true,
		// A stream whose request never comes does not stay (and keep
		// its datagram queue) for the life of the connection.
		ReadHeaderTimeout: setupTimeout,
	}
	go func() {
		defer close(s.done)
		s.h3.ServeListener(ln)
	}()
	return s, nil
}

// maxMTU is the tunnel MTU the listener sizes its QUIC packets for.
// Per-device MTUs above it are not supported on the fast path.
func maxMTU(ep *tunnel.Endpoint) int {
	if ep.MTU > 0 {
		return ep.MTU
	}
	return tunnel.DefaultMTU
}

func joinAddrs(as []netip.Addr) string {
	var s []string
	for _, a := range as {
		s = append(s, a.String())
	}
	return strings.Join(s, ", ")
}

func splitAddrs(s string) (as []netip.Addr) {
	for f := range strings.SplitSeq(s, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
			as = append(as, a)
		}
	}
	return as
}

type fastHandler struct{ ep *tunnel.Endpoint }

func (h fastHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.ep.Logger()
	if r.TLS == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	dev, params, err := h.ep.Identify(*r.TLS)
	if err != nil {
		// Unreachable in practice: the TLS handshake already refused
		// unknown keys. Kept so that a device removed between the
		// handshake and the request gets nothing.
		w.WriteHeader(http.StatusForbidden)
		return
	}
	tmpl, err := uritemplate.New("https://" + r.Host + Path)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	req, err := connectip.ParseProxyRequest(r, tmpl)
	if err != nil {
		status := http.StatusBadRequest
		if perr, ok := errors.AsType[*connectip.ProxyRequestParseError](err); ok {
			status = perr.HTTPStatus
		}
		w.WriteHeader(status)
		return
	}
	// Snakey's own additions to CONNECT-IP, as header fields: the server
	// sends route and DNS changes to a client that asks for them, and
	// tells it the current invite.
	peerUpdates := r.Header.Get(updatesHeader) == "1"
	w.Header().Set(updatesHeader, "1")
	if params.Invite != "" {
		w.Header().Set(inviteHeader, params.Invite)
	}
	if len(params.Gateways) > 0 {
		w.Header().Set(gatewaysHeader, joinAddrs(params.Gateways))
	}
	params.Updates = true
	var proxy connectip.Proxy
	conn, err := proxy.Proxy(w, req)
	if err != nil {
		log.Warn("fast path: proxying failed", "device", dev.Name, "err", err)
		return
	}
	if err := conn.AssignAddresses(params.Addresses); err != nil {
		log.Warn("fast path: assigning addresses failed", "device", dev.Name, "err", err)
		conn.Close()
		return
	}
	if err := conn.AdvertiseRoute(ipRoutes(params.Routes)); err != nil {
		log.Warn("fast path: advertising routes failed", "device", dev.Name, "err", err)
		conn.Close()
		return
	}
	if len(params.DNS) > 0 {
		if err := conn.SendDNSConfiguration(dnsConfig(params.DNS)); err != nil {
			log.Warn("fast path: sending DNS failed", "device", dev.Name, "err", err)
		}
	}
	s := &fastSession{conn: conn, mtu: params.MTU, server: true, peerUpdates: peerUpdates, peer: dev.Name, policy: h.ep.Shape}
	s.params.Store(params)
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		s.underlay = ap.Addr().Unmap()
	}
	for _, p := range params.Addresses {
		i := 0
		if p.Addr().Unmap().Is6() {
			i = 1
		}
		if gw, ok := h.ep.Gateway(p.Addr()); ok && !s.chaff[i][0].IsValid() {
			s.chaff[i] = [2]netip.Addr{gw, p.Addr().Unmap()}
		}
	}
	log.Info("session up", "device", dev.Name, "transport", "quic", "from", r.RemoteAddr)
	err = h.ep.Run(dev, s)
	log.Info("session down", "device", dev.Name, "transport", "quic", "reason", err)
}

func tlsServer(ep *tunnel.Endpoint) *tls.Config {
	return auth.ServerTLS(ep.Identity, ep.Allow)
}

// Header fields snakey adds to the CONNECT-IP request and response.
const (
	// updatesHeader, "1" in a request, asks for route and DNS changes
	// during the session; "1" in a response says the server sends them.
	updatesHeader = "Snakey-Updates"
	// inviteHeader in a response carries the server's current invite.
	inviteHeader = "Snakey-Invite"
	// gatewaysHeader has the server's own tunnel addresses, separated by
	// commas.
	gatewaysHeader = "Snakey-Gateways"
)

// routePrefixes converts advertised ranges to prefixes.
func routePrefixes(routes []connectip.IPRoute) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		out = append(out, r.Prefixes()...)
	}
	return out
}

// ipRoutes converts prefixes to the address ranges CONNECT-IP advertises.
// RFC 9484 §4.7.3 requires the ranges in one capsule to be ordered by IP
// version and then by address, and not to overlap, so prefixes that lie
// inside another one are folded into it.
func ipRoutes(prefixes []netip.Prefix) []connectip.IPRoute {
	sorted := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		sorted = append(sorted, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := cmp.Compare(a.Addr().BitLen(), b.Addr().BitLen()); c != 0 {
			return c
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	var routes []connectip.IPRoute
	for _, p := range sorted {
		// After sorting, a prefix overlaps an earlier one only by
		// lying inside it.
		if n := len(routes); n > 0 && routes[n-1].StartIP.BitLen() == p.Addr().BitLen() &&
			p.Addr().Compare(routes[n-1].EndIP) <= 0 {
			continue
		}
		routes = append(routes, connectip.IPRoute{StartIP: p.Addr(), EndIP: lastAddr(p)})
	}
	return routes
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func dnsConfig(servers []netip.Addr) []connectip.DNSConfiguration {
	if len(servers) == 0 {
		return nil // no resolvers (any more)
	}
	var ns connectip.DNSNameserver
	ns.ServicePriority = 1
	for _, a := range servers {
		if a = a.Unmap(); a.Is4() {
			ns.IPv4Addresses = append(ns.IPv4Addresses, a)
		} else {
			ns.IPv6Addresses = append(ns.IPv6Addresses, a)
		}
	}
	// The root domain as the only internal domain means: use these
	// resolvers for every name.
	return []connectip.DNSConfiguration{{Nameservers: []connectip.DNSNameserver{ns}, InternalDomains: []string{""}}}
}

// FastTarget says where the fast path of a server is.
type FastTarget struct {
	// Addr is the server's host:port on UDP.
	Addr string
	// ServerName is sent as TLS SNI and as the HTTP authority. If empty,
	// the host of Addr is used.
	ServerName string
	// Knock is the knock secret shared with the server.
	Knock [32]byte
	// MTU is the tunnel MTU; it must match the server's. 0 means
	// tunnel.DefaultMTU.
	MTU int
	// Congestion is the congestion control for what the client sends
	// (uploads).
	Congestion Congestion
}

// DialFast opens a session on the fast path.
func DialFast(ctx context.Context, t FastTarget, d *tunnel.Dialer) (tunnel.Session, error) {
	host, port, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return nil, fmt.Errorf("fast path: bad address %q: %w", t.Addr, err)
	}
	name := t.ServerName
	if name == "" {
		name = host
	}
	mtu := t.MTU
	if mtu <= 0 {
		mtu = tunnel.DefaultMTU
	}
	tlsConf, err := auth.ClientTLS(d.Identity, d.ServerPin, name, http3.NextProtoH3)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("fast path: bad port in %q", t.Addr)
	}
	ips, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("fast path: %w", err)
	}
	if err := d.Guard(ips[0]); err != nil {
		return nil, fmt.Errorf("fast path: %w", err)
	}
	raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0], uint16(portNum)))
	udp, err := d.ListenUDP(ctx)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: udp, ConnectionIDGenerator: knockGenerator{key: t.Knock}}
	cleanup := func() {
		tr.Close()
		udp.Close()
	}

	tmpl, err := uritemplate.New("https://" + net.JoinHostPort(name, port) + Path)
	if err != nil {
		cleanup()
		return nil, err
	}
	// The request's context lives as long as the session, so it must not
	// be the caller's dial context. The dial context only cancels it
	// until the session is up.
	sctx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, cancel)
	fail := func(err error) (tunnel.Session, error) {
		stop()
		cancel()
		cleanup()
		if ctx.Err() != nil {
			err = fmt.Errorf("fast path: %w", context.Cause(ctx))
		}
		return nil, err
	}
	req, err := connectip.NewRequest(sctx, tmpl)
	if err != nil {
		return fail(err)
	}
	req.Header().Set(updatesHeader, "1")
	ct := &connectip.Transport{
		TLSClientConfig: tlsConf,
		QUICConfig:      quicConfig(mtu, t.Congestion),
		DialAddr: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return tr.Dial(ctx, raddr, tc, qc)
		},
	}
	conn, rsp, err := ct.Dial(req)
	if err != nil {
		return fail(fmt.Errorf("fast path: %w", err))
	}
	if rsp != nil && (rsp.StatusCode < 200 || rsp.StatusCode > 299) {
		conn.Close()
		return fail(fmt.Errorf("fast path: server answered %d", rsp.StatusCode))
	}

	// The server sends the assigned addresses and the routes right after
	// accepting the request.
	wctx, wcancel := context.WithTimeout(sctx, setupTimeout)
	defer wcancel()
	assigned, err := conn.ReceiveAddressAssignment(wctx)
	if err != nil {
		conn.Close()
		return fail(fmt.Errorf("fast path: no address assignment: %w", err))
	}
	routes, err := conn.Routes(wctx)
	if err != nil {
		conn.Close()
		return fail(fmt.Errorf("fast path: no routes: %w", err))
	}
	if !stop() {
		conn.Close()
		return fail(context.Cause(ctx))
	}

	s := &fastSession{
		conn:     conn,
		peer:     t.Addr,
		underlay: raddr.AddrPort().Addr().Unmap(),
		policy:   d.Shape,
		closeFn:  func() { cancel(); cleanup() },
	}
	var p tunnel.Params
	p.MTU = mtu
	s.mtu = mtu
	if rsp != nil {
		p.Updates = rsp.Header.Get(updatesHeader) == "1"
		p.Invite = rsp.Header.Get(inviteHeader)
		p.Gateways = splitAddrs(rsp.Header.Get(gatewaysHeader))
	}
	for _, a := range assigned {
		if !a.Rejected() {
			p.Addresses = append(p.Addresses, a.IPPrefix)
		}
	}
	if len(p.Addresses) == 0 {
		s.Close()
		return nil, errors.New("fast path: server assigned no address")
	}
	p.Routes = routePrefixes(routes)
	s.params.Store(p)
	for _, r := range routes {
		// Chaff goes to an address inside a route, so the CONNECT-IP
		// layer lets it through; the server drops it on arrival.
		i := 0
		if r.StartIP.Is6() {
			i = 1
		}
		if s.chaff[i][1].IsValid() {
			continue
		}
		for _, a := range p.Addresses {
			if a.Addr().Is4() == r.StartIP.Is4() {
				dst := r.StartIP
				if n := dst.Next(); n.IsValid() && n.Compare(r.EndIP) <= 0 {
					dst = n
				}
				s.chaff[i] = [2]netip.Addr{a.Addr(), dst}
				break
			}
		}
	}
	// DNS arrives as a separate capsule, a moment later or never (a
	// server with no resolvers sends none). Do not hold the session up
	// for it; take it, and any later update, when it comes.
	go func() {
		for {
			confs, err := conn.ReceiveDNSConfiguration(sctx)
			if err != nil {
				return
			}
			var dns []netip.Addr
			for _, c := range confs {
				for _, ns := range c.Nameservers {
					dns = append(dns, ns.IPv4Addresses...)
					dns = append(dns, ns.IPv6Addresses...)
				}
			}
			s.change(func(p *tunnel.Params) { p.DNS = dns })
		}
	}()
	// The server may advertise other routes later (RFC 9484 §4.7.3:
	// the newest advertisement replaces the earlier ones).
	go func() {
		for {
			routes, err := conn.Routes(sctx)
			if err != nil {
				return
			}
			pfx := routePrefixes(routes)
			s.change(func(p *tunnel.Params) { p.Routes = pfx })
		}
	}()
	return s, nil
}
