package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

var (
	gateway    = netip.MustParseAddr("10.99.0.1")
	clientAddr = netip.MustParseAddr("10.99.0.2")
	lanHost    = netip.MustParseAddr("192.168.50.7")
)

type world struct {
	srv       *FastServer
	srvDev    *testkit.Device
	serverPin string
	knock     auth.KnockKey
	clientID  tls.Certificate
	router    *tunnel.Router
}

func newWorld(t *testing.T, policy shape.Policy) *world {
	t.Helper()
	return newWorldCC(t, policy, CongestionNone)
}

func newWorldCC(t *testing.T, policy shape.Policy, cc Congestion) *world {
	t.Helper()
	return newWorldOn(t, "127.0.0.1:0", policy, cc)
}

func newWorldOn(t *testing.T, addr string, policy shape.Policy, cc Congestion) *world {
	t.Helper()
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	knock, _ := auth.NewKnockKey()
	dev := testkit.NewDevice(4096)
	router := tunnel.NewRouter(dev, nil)
	go router.Run()
	ep := &tunnel.Endpoint{
		Identity: serverID,
		Allow:    allow,
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("192.168.50.0/24")},
				DNS:       []netip.Addr{gateway},
			}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    policy,
		Serve:    router.Serve,
	}
	srv, err := ListenFast(addr, knock, ep, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close(); dev.Close() })
	return &world{srv: srv, srvDev: dev, serverPin: serverPin, knock: knock, clientID: clientID, router: router}
}

func (w *world) dial(t *testing.T, policy shape.Policy) tunnel.Session {
	t.Helper()
	return w.dialAt(t, w.srv.Addr().String(), policy)
}

func (w *world) dialAt(t *testing.T, addr string, policy shape.Policy) tunnel.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := DialFast(ctx, FastTarget{Addr: addr, ServerName: "snakey.test", Knock: w.knock},
		&tunnel.Dialer{Identity: w.clientID, ServerPin: w.serverPin, Shape: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func recv(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no packet arrived")
		return nil
	}
}

func TestFastPathCarriesPacketsBothWays(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		w := newWorld(t, policy)
		s := w.dial(t, policy)

		p := s.Params()
		if len(p.Addresses) != 1 || p.Addresses[0].Addr() != clientAddr {
			t.Fatalf("assigned addresses = %v", p.Addresses)
		}
		if len(p.Routes) != 2 {
			t.Fatalf("routes = %v", p.Routes)
		}
		// DNS may arrive a moment after the session is up.
		deadline := time.Now().Add(2 * time.Second)
		for len(s.Params().DNS) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if dns := s.Params().DNS; len(dns) != 1 || dns[0] != gateway {
			t.Fatalf("dns = %v", dns)
		}

		cliDev := testkit.NewDevice(4096)
		go tunnel.Pump(context.Background(), cliDev, s)
		defer cliDev.Close()

		// Full-MTU packets must fit from the very first packet on.
		const n = 100
		for i := range n {
			cliDev.In <- testkit.UDP4(clientAddr, lanHost, tunnel.DefaultMTU, uint32(i+1))
			got := recv(t, w.srvDev.Out)
			if len(got) != tunnel.DefaultMTU || testkit.Tag(got) != uint32(i+1) {
				t.Fatalf("up packet %d: got %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
			w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, tunnel.DefaultMTU, uint32(i+1000))
			got = recv(t, cliDev.Out)
			if len(got) != tunnel.DefaultMTU || testkit.Tag(got) != uint32(i+1000) {
				t.Fatalf("down packet %d: got %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
		}
		// Nothing but the real packets may come out: chaff stays inside.
		select {
		case p := <-w.srvDev.Out:
			t.Fatalf("unexpected extra packet on the server, protocol %d", p[9])
		case p := <-cliDev.Out:
			t.Fatalf("unexpected extra packet on the client, protocol %d", p[9])
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func TestFastPathRefusesSpoofedSource(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	// A packet whose source is not the device's assigned address.
	s.WritePacket(testkit.UDP4(netip.MustParseAddr("10.99.0.77"), lanHost, 200, 1))
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 200, 2))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 2 {
		t.Fatalf("spoofed packet was forwarded (tag %d)", testkit.Tag(got))
	}
}

// countingConn counts the UDP packets a client receives.
type countingConn struct {
	net.PacketConn
	got chan struct{}
}

func (c *countingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		select {
		case c.got <- struct{}{}:
		default:
		}
	}
	return n, a, err
}

func TestFastPathIsSilentWithoutKnock(t *testing.T) {
	w := newWorld(t, shape.Off)
	raddr := w.srv.Addr().(*net.UDPAddr)

	// 1. A complete, standard QUIC client with the right keys but no
	// knock. The server must not send a single packet back.
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	cc := &countingConn{PacketConn: udp, got: make(chan struct{}, 1)}
	tr := &quic.Transport{Conn: cc}
	defer tr.Close()
	tlsConf, _ := auth.ClientTLS(w.clientID, w.serverPin, "snakey.test", http3.NextProtoH3)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if _, err := tr.Dial(ctx, raddr, tlsConf, &quic.Config{EnableDatagrams: true}); err == nil {
		t.Fatal("handshake without a knock succeeded")
	}
	select {
	case <-cc.got:
		t.Fatal("the server answered a client that sent no knock")
	default:
	}

	// 2. A knock made with the wrong key.
	wrong, _ := auth.NewKnockKey()
	udp2, _ := net.ListenUDP("udp", nil)
	defer udp2.Close()
	cc2 := &countingConn{PacketConn: udp2, got: make(chan struct{}, 1)}
	tr2 := &quic.Transport{Conn: cc2, ConnectionIDGenerator: knockGenerator{key: wrong}}
	defer tr2.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	if _, err := tr2.Dial(ctx2, raddr, tlsConf, &quic.Config{EnableDatagrams: true}); err == nil {
		t.Fatal("handshake with a wrong knock succeeded")
	}
	select {
	case <-cc2.got:
		t.Fatal("the server answered a wrong knock")
	default:
	}

	// 3. Garbage, short-header look-alikes and a version negotiation
	// probe (unknown version).
	raw, _ := net.DialUDP("udp", nil, raddr)
	defer raw.Close()
	probes := [][]byte{
		make([]byte, 1200),
		append([]byte{0x40}, make([]byte, 1199)...),
		append([]byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8}, make([]byte, 1180)...),
		[]byte("GET / HTTP/1.1\r\n\r\n"),
	}
	for _, p := range probes {
		raw.Write(p)
	}
	raw.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	if n, err := raw.Read(make([]byte, 2000)); err == nil {
		t.Fatalf("the server answered a probe with %d bytes", n)
	}
	if w.srv.Dropped() == 0 {
		t.Fatal("the knock filter dropped nothing")
	}

	// The server still works for a real client afterwards.
	s := w.dial(t, shape.Off)
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, 9))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 9 {
		t.Fatal("real client failed after the probes")
	}
}

func TestFastPathRefusesUnknownDeviceAndWrongServer(t *testing.T) {
	w := newWorld(t, shape.Off)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A device with a valid knock but a key the server does not list.
	strangerID, _ := testkit.Identity(t, "stranger")
	_, err := DialFast(ctx, FastTarget{Addr: w.srv.Addr().String(), Knock: w.knock},
		&tunnel.Dialer{Identity: strangerID, ServerPin: w.serverPin})
	if err == nil {
		t.Fatal("unknown device got a session")
	}

	// A client that expects a different server key must refuse.
	_, otherPin := testkit.Identity(t, "other-server")
	_, err = DialFast(ctx, FastTarget{Addr: w.srv.Addr().String(), Knock: w.knock},
		&tunnel.Dialer{Identity: w.clientID, ServerPin: otherPin})
	if err == nil {
		t.Fatal("client accepted a server with the wrong key")
	}
	if w.router.Sessions() != 0 {
		t.Fatal("a refused peer left a session behind")
	}
}

func TestRoutesAreOrderedAndDoNotOverlap(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("fd00::/8"),
		netip.MustParsePrefix("192.168.50.0/24"),
		netip.MustParsePrefix("10.99.0.0/24"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.99.0.7/32"),
	}
	got := ipRoutes(in)
	want := [][2]string{
		{"10.0.0.0", "10.255.255.255"},
		{"192.168.50.0", "192.168.50.255"},
		{"fd00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	if len(got) != len(want) {
		t.Fatalf("routes = %v", got)
	}
	for i, w := range want {
		if got[i].StartIP.String() != w[0] || got[i].EndIP.String() != w[1] {
			t.Fatalf("route %d = %s-%s, want %s-%s", i, got[i].StartIP, got[i].EndIP, w[0], w[1])
		}
	}
	all := ipRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.99.0.0/24")})
	if len(all) != 1 || all[0].StartIP.String() != "0.0.0.0" || all[0].EndIP.String() != "255.255.255.255" {
		t.Fatalf("default route = %v", all)
	}
}

// TestFastPathRepliesFromDialedAddress: a Viper server on the wildcard
// address answers from the address the client dialed (quic-go reads
// IP_PKTINFO on wildcard sockets and sends from it), the case that broke
// Mamba for clients at home dialing the router's public address.
func TestFastPathRepliesFromDialedAddress(t *testing.T) {
	w := newWorldOn(t, ":0", shape.Off, CongestionNone)
	if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}); err != nil {
		// Linux has all of 127/8 on lo; macOS needs an alias (CI adds it).
		t.Skip("127.0.0.2 is not an address here")
	} else {
		c.Close()
	}
	port := w.srv.Addr().(*net.UDPAddr).Port
	s := w.dialAt(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), shape.Off)
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	for i := range 10 {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 200, uint32(i+1))
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(i+1) {
			t.Fatalf("up: tag %d", testkit.Tag(got))
		}
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 200, uint32(i+100))
		if got := recv(t, cliDev.Out); testkit.Tag(got) != uint32(i+100) {
			t.Fatalf("down: tag %d", testkit.Tag(got))
		}
	}
}

// A burst of packets waits for a reader that is busy elsewhere: nothing
// that the network delivered is dropped on the way to it. (Stock quic-go
// keeps 32 datagrams per HTTP/3 stream and drops the rest; the TCP
// connections in the tunnel then see loss on a clean link.)
func TestFastPathKeepsBurstForBusyReader(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	buf := make([]byte, tunnel.MaxMTU)
	// The server takes packets for the session a moment after the
	// client has it: wait until one comes through.
	through := make(chan struct{})
	go func() {
		defer close(through)
		for {
			n, err := s.ReadPacket(buf)
			if err != nil || testkit.Tag(buf[:n]) == probeTag {
				return
			}
		}
	}()
	deadline := time.After(setupTimeout)
	for up := false; !up; {
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, probeTag)
		select {
		case <-through:
			up = true
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("the tunnel never carried a packet")
		}
	}
	const burst = 300
	for i := range burst {
		// In small groups, so that the kernel's socket buffers are
		// not what the burst overflows.
		if i%20 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, tunnel.DefaultMTU, uint32(i+1))
	}
	// The whole burst is on the client before anything reads it.
	time.Sleep(500 * time.Millisecond)
	got := make(chan int, 1)
	go func() {
		n := 0
		for n < burst {
			k, err := s.ReadPacket(buf)
			if err != nil {
				break
			}
			if testkit.Tag(buf[:k]) != probeTag {
				n++
			}
		}
		got <- n
	}()
	n := 0
	select {
	case n = <-got:
	case <-time.After(3 * time.Second):
		s.Close()
		n = <-got
	}
	if n < burst*95/100 {
		t.Fatalf("%d of %d packets reached a reader that came late", n, burst)
	}
}

// probeTag marks packets a test sends only to see that the tunnel is up.
const probeTag = 0xfffffff0

// patterned returns a packet of the given size and tag whose every
// payload byte depends on both, so that a mix-up of packets shows.
func patterned(src, dst netip.Addr, size int, tag uint32) []byte {
	p := testkit.UDP4(src, dst, size, tag)
	for j := 32; j < len(p); j++ {
		p[j] = byte(int(tag) + j)
	}
	return p
}

func isPatterned(p []byte) bool {
	if len(p) < 32 || int(p[2])<<8|int(p[3]) != len(p) {
		return false
	}
	tag := testkit.Tag(p)
	for j := 32; j < len(p); j++ {
		if p[j] != byte(int(tag)+j) {
			return false
		}
	}
	return true
}

// Bursts of packets of mixed sizes arrive whole, unchanged and once,
// both ways. Packets of one size leave joined in one send, and a
// packet of another size in a burst starts the next one: no packet
// may be cut at the wrong place or carry another one's bytes.
func TestFastPathBurstsOfMixedSizes(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	cliDev := testkit.NewBatchDevice(8192)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	deadline := time.After(setupTimeout)
	for up := false; !up; {
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, probeTag)
		select {
		case <-cliDev.Out:
			up = true
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("the tunnel never carried a packet")
		}
	}

	const total = 3000
	size := func(i int) int {
		switch {
		case i%97 == 0:
			return 33 + i%1200 // one of its own size inside a run
		case i/40%3 == 0:
			return 64
		case i/40%3 == 1:
			return tunnel.DefaultMTU
		default:
			return 700
		}
	}
	run := func(dir string, src, dst netip.Addr, in chan<- []byte, out <-chan []byte) {
		seen := make(map[uint32]bool, total)
		// A group at a time, and the next one when this one is
		// through: the queues on the way are short on purpose and
		// drop what does not fit, so a burst on top of a backlog
		// would measure the machine and not the tunnel.
		const group = 64
		for start := 0; start < total; start += group {
			end := min(start+group, total)
			for i := start; i < end; i++ {
				in <- patterned(src, dst, size(i), uint32(i+1))
			}
			lost := time.After(2 * time.Second)
			for got := 0; got < end-start; {
				select {
				case p := <-out:
					tag := testkit.Tag(p)
					if tag == probeTag {
						continue
					}
					if tag == 0 || tag > total || !isPatterned(p) || len(p) != size(int(tag-1)) {
						t.Fatalf("%s: a packet of %d bytes with tag %d arrived damaged", dir, len(p), tag)
					}
					if seen[tag] {
						t.Fatalf("%s: packet %d arrived twice", dir, tag)
					}
					seen[tag] = true
					got++
				case <-lost:
					got = end - start
				}
			}
		}
		if len(seen) < total*95/100 {
			t.Fatalf("%s: %d of %d packets arrived", dir, len(seen), total)
		}
	}
	run("up", clientAddr, lanHost, cliDev.In, w.srvDev.Out)
	run("down", lanHost, clientAddr, w.srvDev.In, cliDev.Out)
}

// A flood of small packets of one size from several writers does not
// end the session. (That a joined send never holds more packets than
// the kernel takes is tested where it is decided, in
// third_party/quic-go/snakey_gso_test.go: this test cannot force that
// many packets into one send.)
func TestFastPathSurvivesSmallPacketFlood(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	bs, ok := s.(tunnel.BatchSession)
	if !ok {
		t.Fatal("the session takes no batches")
	}
	probe := make(chan struct{}, 1)
	stop := make(chan struct{})
	defer close(stop)
	var arrived atomic.Int64
	go func() {
		for {
			select {
			case p := <-w.srvDev.Out:
				if testkit.Tag(p) == probeTag {
					select {
					case probe <- struct{}{}:
					default:
					}
					continue
				}
				arrived.Add(1)
			case <-stop:
				return
			}
		}
	}()
	const writers, calls, batch = 4, 150, 64
	errs := make(chan error, writers)
	for range writers {
		go func() {
			pkts := make([][]byte, batch)
			for range calls {
				// New packets for every call: sending one lowers
				// its hop count in place.
				for i := range pkts {
					pkts[i] = testkit.UDP4(clientAddr, lanHost, 32, uint32(i+1))
				}
				if err := bs.WritePackets(pkts); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}()
	}
	for range writers {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("the session ended in the flood: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the flood did not get through the session")
		}
	}
	// A send the kernel refuses ends the connection a moment later:
	// the session must still carry a packet after the flood is out.
	time.Sleep(200 * time.Millisecond)
	deadline := time.After(5 * time.Second)
	for alive := false; !alive; {
		if _, err := s.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, probeTag)); err != nil {
			t.Fatalf("the session ended after the flood: %v", err)
		}
		select {
		case <-probe:
			alive = true
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("no packet got through after the flood")
		}
	}
	// How much of a flood arrives is up to the machine: the queues on
	// the way drop what the reader does not take in time.
	if arrived.Load() == 0 {
		t.Fatal("no packet of the flood arrived")
	}
}

// A batch read hands out every packet that waits, in the caller's own
// buffers, and never chaff: where chaff was in the batch, the buffers
// behind it move up and none is lost or handed out twice.
func TestFastPathReadsBatchesWithoutChaff(t *testing.T) {
	w := newWorld(t, shape.Default)
	s := w.dial(t, shape.Default)
	bs, ok := s.(tunnel.BatchSession)
	if !ok {
		t.Fatal("the session gives no batches")
	}
	const slots = 16
	bufs := make([][]byte, slots)
	sizes := make([]int, slots)
	own := make(map[*byte]bool, slots)
	for i := range bufs {
		bufs[i] = make([]byte, tunnel.MaxMTU)
		own[&bufs[i][0]] = true
	}
	// The first packets of a session are the shaped ones, with chaff
	// between them: send those while nothing reads, so that they wait
	// together.
	const total = 200
	sent := 0
	seen := make(map[uint32]bool, total)
	largest := 0
	type result struct {
		n   int
		err error
	}
	read := make(chan result, 1)
	for quiet := 0; quiet < 3 && len(seen) < total; {
		for range min(40, total-sent) {
			sent++
			w.srvDev.In <- patterned(lanHost, clientAddr, 200+sent, uint32(sent))
		}
		// Let the group and its chaff arrive before the read.
		time.Sleep(50 * time.Millisecond)
		go func() {
			n, err := bs.ReadPackets(bufs, sizes)
			read <- result{n, err}
		}()
		var r result
		deadline := time.After(setupTimeout)
		for done := false; !done; {
			select {
			case r = <-read:
				done = true
			case <-time.After(200 * time.Millisecond):
				// Nothing waits: the server was not ready for
				// the group, or it was lost. A probe ends the read.
				w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, probeTag)
			case <-deadline:
				t.Fatal("the tunnel never carried a packet")
			}
		}
		before := len(seen)
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.n < 1 || r.n > slots {
			t.Fatalf("a read returned %d packets", r.n)
		}
		largest = max(largest, r.n)
		for i := range r.n {
			p := bufs[i][:sizes[i]]
			if shape.IsChaff(p) {
				t.Fatal("a read handed out chaff")
			}
			tag := testkit.Tag(p)
			if tag == probeTag {
				continue
			}
			if tag == 0 || tag > total || len(p) != 200+int(tag) || !isPatterned(p) {
				t.Fatalf("a packet of %d bytes with tag %d arrived damaged", len(p), tag)
			}
			if seen[tag] {
				t.Fatalf("packet %d arrived twice", tag)
			}
			seen[tag] = true
		}
		// Every buffer is still the caller's, each one once.
		still := make(map[*byte]bool, slots)
		for i := range bufs {
			if len(bufs[i]) != tunnel.MaxMTU || !own[&bufs[i][0]] || still[&bufs[i][0]] {
				t.Fatalf("buffer %d is not one of the caller's own any more", i)
			}
			still[&bufs[i][0]] = true
		}
		// Once everything is sent, reads that bring nothing new mean
		// the rest was lost on the way, which is not this test's
		// business.
		if sent == total && len(seen) == before {
			quiet++
		}
	}
	if len(seen) < total/2 {
		t.Fatalf("%d of %d packets arrived", len(seen), total)
	}
	if largest < 2 {
		t.Fatal("no read returned more than one packet")
	}
}

// One connection gets a handful of request streams, not quic-go's
// hundred: each stream a peer opens can make this side hold a queue of
// datagrams, from before its request is read.
func TestFastPathLimitsStreams(t *testing.T) {
	w := newWorld(t, shape.Off)
	tlsConf, err := auth.ClientTLS(w.clientID, w.serverPin, "snakey.test", http3.NextProtoH3)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp, ConnectionIDGenerator: knockGenerator{key: w.knock}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qc, err := tr.Dial(ctx, w.srv.Addr().(*net.UDPAddr), tlsConf, quicConfig(tunnel.DefaultMTU, CongestionNone))
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	opened := 0
	for ; opened < 50; opened++ {
		str, err := qc.OpenStream()
		if err != nil {
			break
		}
		// The type of a HEADERS frame and nothing after it: the server
		// has the stream and waits for the request.
		if _, err := str.Write([]byte{0x01}); err != nil {
			t.Fatal(err)
		}
	}
	if opened != maxStreams {
		t.Fatalf("the server let one connection open %d request streams, want %d", opened, maxStreams)
	}
	// And a session on a connection of its own still works.
	s := w.dial(t, shape.Off)
	if _, err := s.WritePacket(testkit.UDP4(clientAddr, lanHost, 200, 7)); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 7 {
		t.Fatalf("tag %d", testkit.Tag(got))
	}
}

// A packet too large for the tunnel gets an ICMP "too large" answer
// from a batch write too, addressed to its sender, and a batch of such
// packets gets a handful of answers, not one each.
func TestFastPathAnswersTooLargePacketsInBatches(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	bs, ok := s.(tunnel.BatchSession)
	if !ok {
		t.Fatal("the session takes no batches")
	}
	as, ok := s.(tunnel.Answerer)
	if !ok {
		t.Fatal("the session gives no answers")
	}
	pkts := [][]byte{
		testkit.UDP4(clientAddr, lanHost, 200, 1),
		testkit.UDP4(clientAddr, lanHost, tunnel.MaxMTU, 2),
		testkit.UDP4(clientAddr, lanHost, 200, 3),
	}
	if err := bs.WritePackets(pkts); err != nil {
		t.Fatal(err)
	}
	answers := as.Answers()
	if len(answers) != 1 {
		t.Fatalf("%d answers, want 1", len(answers))
	}
	a := answers[0]
	if len(a) < 28 || a[9] != 1 || a[20] != 3 || a[21] != 4 {
		t.Fatalf("the answer is not ICMP \"fragmentation needed\": % x", a[:min(len(a), 28)])
	}
	if src, dst := netip.AddrFrom4([4]byte(a[12:16])), netip.AddrFrom4([4]byte(a[16:20])); src != lanHost || dst != clientAddr {
		t.Fatalf("the answer goes from %s to %s, want %s to %s", src, dst, lanHost, clientAddr)
	}
	// The packets around the large one were sent.
	for _, want := range []uint32{1, 3} {
		if got := testkit.Tag(recv(t, w.srvDev.Out)); got != want {
			t.Fatalf("packet %d arrived, want %d", got, want)
		}
	}
	if more := as.Answers(); len(more) != 0 {
		t.Fatalf("%d answers were handed out twice", len(more))
	}
	// Many packets that are too large: a few answers.
	pkts = pkts[:0]
	for i := range 50 {
		pkts = append(pkts, testkit.UDP4(clientAddr, lanHost, tunnel.MaxMTU, uint32(i)))
	}
	if err := bs.WritePackets(pkts); err != nil {
		t.Fatal(err)
	}
	if n := len(as.Answers()); n != maxAnswers {
		t.Fatalf("%d answers to 50 packets, want %d", n, maxAnswers)
	}
}
