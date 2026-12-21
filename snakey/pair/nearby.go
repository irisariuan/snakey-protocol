package pair

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// Nearby discovery uses Multicast DNS service discovery (RFC 6762/6763), so
// Apple's Bonjour browser finds servers too. The service type is
// _snakey-pair._tcp (_snake-control._tcp for the Control kind); it is only announced while a server waits for a
// device.
//
// Browse sends one-shot queries from a random port (RFC 6762 section
// 5.1), so it needs no port 5353 of its own; responders must answer such
// queries by unicast straight back to that port (section 6.7).

// ServiceType is the DNS-SD service type of a server waiting for a device.
const ServiceType = "_snakey-pair._tcp.local."

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// Found is a server that answered a Browse.
type Found struct {
	// Name is the name the server shows (its instance name).
	Name string
	// Addr is where to connect (the answer's source address and the
	// service's port).
	Addr netip.AddrPort
}

// Announcer answers DNS-SD queries for one waiting server until Close.
type Announcer struct {
	conn *net.UDPConn
	pc   *ipv4.PacketConn
	name string
	port uint16
	host string
	svc  string // the service type
	done chan struct{}
	// addrs are the addresses put in A records: those of the interface
	// the current query came in on.
	addrs []netip.Addr
}

// Announce starts answering queries for a server named name that waits on
// port. It shares port 5353 with a system mDNS responder (avahi sets
// SO_REUSEADDR and SO_REUSEPORT on its sockets, avahi-core/socket.c) and
// joins the group on every interface that can multicast, so a router
// answers on its LAN bridge, not only on the interface of its default
// route. It fails if no interface could join; devices can still pair by
// address or QR code then.
func Announce(name string, port int) (*Announcer, error) { return Tunnel.Announce(name, port) }

// Announce is the package's Announce for a pairing of kind k.
func (k *Kind) Announce(name string, port int) (*Announcer, error) {
	lc := net.ListenConfig{Control: reusePort}
	c, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UDPConn)
	pc := ipv4.NewPacketConn(conn)
	joined := 0
	ifs, _ := net.Interfaces()
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		if pc.JoinGroup(&ifi, &net.UDPAddr{IP: mdnsGroup.IP}) == nil {
			joined++
		}
	}
	if joined == 0 {
		conn.Close()
		return nil, errors.New("no network interface could join the mDNS group")
	}
	pc.SetControlMessage(ipv4.FlagInterface, true) // which interface a query came in on
	pc.SetMulticastTTL(255)                        // RFC 6762 section 11
	host, _ := os.Hostname()
	host = dnsLabel(strings.SplitN(host, ".", 2)[0])
	if host == "" {
		host = "snakey"
	}
	a := &Announcer{conn: conn, pc: pc, name: dnsLabel(name), port: uint16(port), host: host + ".local.", svc: k.service, done: make(chan struct{})}
	go a.serve()
	return a, nil
}

// Close stops answering.
func (a *Announcer) Close() error {
	select {
	case <-a.done:
		return nil
	default:
		close(a.done)
	}
	return a.conn.Close()
}

func (a *Announcer) serve() {
	buf := make([]byte, 9000)
	for {
		n, cm, from, err := a.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		src, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ifIndex := 0
		if cm != nil {
			ifIndex = cm.IfIndex
		}
		a.addrs = interfaceIPv4s(ifIndex)
		reply, unicast := a.answer(buf[:n], src.Port != 5353)
		if reply == nil {
			continue
		}
		var to net.Addr = mdnsGroup
		if unicast {
			to = src
		}
		a.pc.WriteTo(reply, &ipv4.ControlMessage{IfIndex: ifIndex}, to)
	}
}

// answer builds the reply to one query, or nil if it is not about us.
// legacy is set when the query came from a port other than 5353 (RFC 6762
// section 6.7): then the reply repeats the id and question, goes back by
// unicast, and its TTLs are at most 10 s.
func (a *Announcer) answer(query []byte, legacy bool) ([]byte, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil, false
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, false
	}
	svc := dnsmessage.MustNewName(a.svc)
	inst, err := dnsmessage.NewName(a.name + "." + a.svc)
	if err != nil {
		return nil, false
	}
	var asked []dnsmessage.Question
	unicastAsked := false
	for _, q := range qs {
		name := strings.ToLower(q.Name.String())
		if name == a.svc || name == strings.ToLower(inst.String()) {
			asked = append(asked, q)
			// The top bit of the class asks for a unicast reply (QU).
			if q.Class&(1<<15) != 0 {
				unicastAsked = true
			}
		}
	}
	if len(asked) == 0 {
		return nil, false
	}
	ttl := uint32(120)
	if legacy {
		ttl = 10
	}
	host := dnsmessage.MustNewName(a.host)
	rh := dnsmessage.ResourceHeader{Class: dnsmessage.ClassINET, TTL: ttl}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	if legacy {
		b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
		b.StartQuestions()
		for _, q := range asked {
			b.Question(q)
		}
	}
	b.StartAnswers()
	rh.Name = svc
	b.PTRResource(rh, dnsmessage.PTRResource{PTR: inst})
	b.StartAdditionals()
	rh.Name = inst
	b.SRVResource(rh, dnsmessage.SRVResource{Port: a.port, Target: host})
	b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{"v=1"}})
	rh.Name = host
	for _, ip := range a.addrs {
		b.AResource(rh, dnsmessage.AResource{A: ip.As4()})
	}
	out, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return out, legacy || unicastAsked
}

// Browse asks the local networks for waiting servers for as long as wait,
// and returns each one once.
func Browse(ctx context.Context, wait time.Duration) ([]Found, error) {
	return Tunnel.Browse(ctx, wait)
}

// Browse is the package's Browse for a pairing of kind k.
func (k *Kind) Browse(ctx context.Context, wait time.Duration) ([]Found, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	q := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0})
	q.StartQuestions()
	q.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(k.service), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
	query, err := q.Finish()
	if err != nil {
		return nil, err
	}
	// Ask on every interface that can multicast, then on the default one.
	pc := ipv4.NewPacketConn(conn)
	sent := false
	ifs, _ := net.Interfaces()
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if pc.SetMulticastInterface(&ifi) == nil {
			if _, err := conn.WriteToUDP(query, mdnsGroup); err == nil {
				sent = true
			}
		}
	}
	if !sent {
		if _, err := conn.WriteToUDP(query, mdnsGroup); err != nil {
			return nil, err
		}
	}
	return k.collect(ctx, conn, wait)
}

func (k *Kind) collect(ctx context.Context, conn *net.UDPConn, wait time.Duration) ([]Found, error) {
	end := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	conn.SetReadDeadline(end)
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()
	var found []Found
	seen := map[Found]bool{}
	buf := make([]byte, 9000)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return found, nil
			}
			return found, err
		}
		for _, f := range k.parseReply(buf[:n], from.Addr().Unmap()) {
			if !seen[f] {
				seen[f] = true
				found = append(found, f)
			}
		}
	}
}

// parseReply reads the servers out of one reply. The address to connect to
// is the one the reply came from: it is on a network we share.
func (k *Kind) parseReply(msg []byte, from netip.Addr) []Found {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return nil
	}
	p.SkipAllQuestions()
	insts := map[string]string{} // lower case -> as sent
	ports := map[string]uint16{}
	read := func(next func() (dnsmessage.ResourceHeader, error)) {
		for {
			rh, err := next()
			if err != nil {
				return
			}
			switch rh.Type {
			case dnsmessage.TypePTR:
				r, err := p.PTRResource()
				if err != nil {
					return
				}
				if strings.EqualFold(rh.Name.String(), k.service) {
					insts[strings.ToLower(r.PTR.String())] = r.PTR.String()
				}
			case dnsmessage.TypeSRV:
				r, err := p.SRVResource()
				if err != nil {
					return
				}
				{
					ports[strings.ToLower(rh.Name.String())] = r.Port
				}
			default:
				if _, err := p.UnknownResource(); err != nil {
					return
				}
			}
		}
	}
	read(p.AnswerHeader)
	read(p.AuthorityHeader)
	read(p.AdditionalHeader)
	var out []Found
	for inst, sent := range insts {
		if len(sent) <= len(k.service)+1 {
			continue
		}
		port, ok := ports[inst]
		if !ok {
			port = Port
		}
		name := sent[:len(sent)-len(k.service)-1]
		out = append(out, Found{Name: unescapeLabel(name), Addr: netip.AddrPortFrom(from, port)})
	}
	return out
}

// dnsLabel makes s fit one DNS label (63 bytes, no dots).
func dnsLabel(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), ".", "-")
	if len(s) > 63 {
		s = s[:63]
	}
	return s
}

func unescapeLabel(s string) string { return strings.ReplaceAll(s, `\ `, " ") }

// interfaceIPv4s lists the usable IPv4 addresses of one interface (all
// interfaces for index 0).
func interfaceIPv4s(index int) []netip.Addr {
	var out []netip.Addr
	var addrs []net.Addr
	if index == 0 {
		addrs, _ = net.InterfaceAddrs()
	} else if ifi, err := net.InterfaceByIndex(index); err == nil {
		addrs, _ = ifi.Addrs()
	}
	for _, a := range addrs {
		if pfx, err := netip.ParsePrefix(a.String()); err == nil {
			ip := pfx.Addr()
			if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip)
			}
		}
	}
	return out
}
