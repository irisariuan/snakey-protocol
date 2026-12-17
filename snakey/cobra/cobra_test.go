package cobra

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

var (
	gateway    = netip.MustParseAddr("10.99.0.1")
	clientAddr = netip.MustParseAddr("10.99.0.2")
	lanHost    = netip.MustParseAddr("192.168.50.7")
)

type world struct {
	srv      *Server
	srvDev   *testkit.Device
	srvKey   mamba.Key
	srvPub   mamba.Key
	cliKey   mamba.Key
	cliPub   mamba.Key
	policy   shape.Policy
	sessions chan tunnel.Session
	ep       *tunnel.Endpoint
	// afterReply goes into the Config of servers that listen from now on.
	afterReply func()
}

func newWorld(t *testing.T, policy shape.Policy) *world {
	t.Helper()
	srvKey, srvPub, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cliKey, cliPub, _ := mamba.GenerateKey()
	dev := testkit.NewDevice(4096)
	router := tunnel.NewRouter(dev, nil)
	go router.Run()
	w := &world{srvDev: dev, srvKey: srvKey, srvPub: srvPub, cliKey: cliKey, cliPub: cliPub, policy: policy,
		sessions: make(chan tunnel.Session, 8)}
	w.ep = &tunnel.Endpoint{
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("192.168.50.0/24")},
				DNS:       []netip.Addr{gateway},
			}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    policy,
		Serve: func(s tunnel.Session) error {
			w.sessions <- s
			return router.Serve(s)
		},
	}
	w.srv = w.listen(t, "127.0.0.1:0")
	t.Cleanup(func() { w.srv.Close(); dev.Close() })
	return w
}

func (w *world) listen(t *testing.T, addr string) *Server {
	t.Helper()
	srv, err := Listen(addr, Config{Key: w.srvKey, Device: func(pub mamba.Key) (auth.Device, bool) {
		return auth.Device{Name: "phone"}, pub == w.cliPub
	}, afterReply: w.afterReply}, w.ep)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func (w *world) target() Target {
	return Target{Addr: w.srv.Addr().String(), ServerKey: w.srvPub, Key: w.cliKey}
}

func (w *world) dial(t *testing.T, early []byte) *clientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &tunnel.Dialer{Shape: w.policy}
	if early != nil {
		d.Early = func() []byte { return early }
	}
	s, err := Dial(ctx, w.target(), d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.(*clientSession)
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

// udp makes a UDP packet of one flow: port picks the flow.
func udp(src, dst netip.Addr, size int, tag uint32, port uint16) []byte {
	p := testkit.UDP4(src, dst, size, tag)
	binary.BigEndian.PutUint16(p[20:22], port)
	return p
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCarriesPacketsBothWaysOnAllLanes(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		w := newWorld(t, policy)
		s := w.dial(t, nil)
		p := s.Params()
		if len(p.Addresses) != 1 || p.Addresses[0].Addr() != clientAddr || len(p.Routes) != 2 || p.MTU != tunnel.DefaultMTU ||
			len(p.Gateways) != 1 || p.Gateways[0] != gateway {
			t.Fatalf("params = %+v", p)
		}
		if s.Transport() != "cobra" {
			t.Fatalf("transport = %q", s.Transport())
		}
		waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
		ss := (<-w.sessions).(*serverSession)
		cliDev := testkit.NewDevice(4096)
		go tunnel.Pump(context.Background(), cliDev, s)
		defer cliDev.Close()
		for i := range 200 {
			port := uint16(1000 + i%16)
			cliDev.In <- udp(clientAddr, lanHost, tunnel.DefaultMTU, uint32(i+1), port)
			got := recv(t, w.srvDev.Out)
			if len(got) != tunnel.DefaultMTU || testkit.Tag(got) != uint32(i+1) {
				t.Fatalf("up packet %d: %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
			w.srvDev.In <- udp(lanHost, clientAddr, 60+i, uint32(i+1000), port)
			got = recv(t, cliDev.Out)
			if len(got) != 60+i || testkit.Tag(got) != uint32(i+1000) {
				t.Fatalf("down packet %d: %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
		}
		// Every lane carried something each way.
		for i := range ss.lanes {
			l := ss.lanes[i].Load()
			if l == nil || l.open.ctr < 2 || l.seal.ctr < 2 {
				t.Fatalf("server lane %d idle: %+v", i, l)
			}
		}
		s.Close()
		ss.Close()
	}
}

// A client opens its other lanes the moment it reads message 2, so the
// server must accept their joins from then on, even while it is still
// busy after the write.
func TestLanesJoinRightAfterMessage2(t *testing.T) {
	release := make(chan struct{})
	w := newWorld(t, shape.Off)
	w.srv.Close()
	w.afterReply = func() { <-release }
	w.srv = w.listen(t, "127.0.0.1:0")
	s := w.dial(t, nil)
	time.Sleep(300 * time.Millisecond) // the joins arrive while the server waits
	close(release)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	if n := w.srv.Dropped(); n != 0 {
		t.Fatalf("server dropped %d joins as strangers", n)
	}
}

func TestFlowHashIsSymmetricAndSpreads(t *testing.T) {
	seen := map[uint32]bool{}
	for port := uint16(1000); port < 1064; port++ {
		up := udp(clientAddr, lanHost, 100, 0, port)
		down := udp(lanHost, clientAddr, 100, 0, 0)
		binary.BigEndian.PutUint16(down[20:22], 40001)
		binary.BigEndian.PutUint16(down[22:24], port)
		if flowHash(up) != flowHash(down) {
			t.Fatalf("port %d: up %x, down %x", port, flowHash(up), flowHash(down))
		}
		seen[flowHash(up)%DefaultLanes] = true
	}
	if len(seen) != DefaultLanes {
		t.Fatalf("64 flows used only %d of %d lanes", len(seen), DefaultLanes)
	}
}

func TestFirstPacketRidesInTheHandshake(t *testing.T) {
	w := newWorld(t, shape.Off)
	first := udp(clientAddr, lanHost, 200, 77, 5)
	w.dial(t, first)
	got := recv(t, w.srvDev.Out)
	if testkit.Tag(got) != 77 || len(got) != 200 {
		t.Fatalf("got %d bytes, tag %d", len(got), testkit.Tag(got))
	}
}

func TestFramesRoundTripAndRejectTampering(t *testing.T) {
	var secret [secretSize]byte
	secret[0] = 1
	s := newSealer(&secret, 2, 3, toServer)
	o := newOpener(&secret, 2, 3, toServer)
	var wire []byte
	for i := range 5 {
		wire = s.seal(wire, bytes.Repeat([]byte{byte(i + 1)}, 100*i))
	}
	r := bytes.NewReader(wire)
	for i := range 5 {
		pt, err := o.readFrame(r, make([]byte, 0, bufSize))
		if err != nil || len(pt) != 100*i {
			t.Fatalf("frame %d: %d bytes, %v", i, len(pt), err)
		}
	}
	if len(wire) != 5*FrameOverhead+1000 {
		t.Fatalf("wire is %d bytes", len(wire))
	}
	// A flipped bit anywhere fails the frame.
	for _, pos := range []int{0, 1, 2, 10, FrameOverhead + 50} {
		bad := bytes.Clone(wire)
		bad[pos] ^= 1
		o := newOpener(&secret, 2, 3, toServer)
		_, err1 := o.readFrame(bytes.NewReader(bad), make([]byte, 0, bufSize))
		_, err2 := o.readFrame(bytes.NewReader(bad[FrameOverhead:]), make([]byte, 0, bufSize))
		if err1 == nil && err2 == nil {
			t.Fatalf("flip at %d not caught", pos)
		}
	}
	// Another lane, generation or direction cannot read it.
	for _, o := range []*opener{newOpener(&secret, 1, 3, toServer), newOpener(&secret, 2, 4, toServer), newOpener(&secret, 2, 3, toClient)} {
		if _, err := o.readFrame(bytes.NewReader(wire), make([]byte, 0, bufSize)); err == nil {
			t.Fatal("frame opened with the wrong keys")
		}
	}
}

// A stranger gets nothing back: no bytes, and no quick hang-up.
func TestServerStaysSilentToStrangers(t *testing.T) {
	w := newWorld(t, shape.Off)
	stranger, _, _ := mamba.GenerateKey()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tgt := w.target()
	tgt.Key = stranger
	if _, err := Dial(ctx, tgt, &tunnel.Dialer{}); err == nil {
		t.Fatal("a stranger got in")
	}
	for _, junk := range [][]byte{bytes.Repeat([]byte{0x16}, 600), []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")} {
		c, err := net.Dial("tcp", w.srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Write(junk)
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, err := c.Read(make([]byte, 64))
		if n != 0 || err == io.EOF {
			t.Fatalf("server answered junk: %d bytes, %v", n, err)
		}
		c.Close()
	}
	// The stranger and the 600 bytes fail at once; the short GET waits
	// for more bytes until the handshake timeout.
	if w.srv.Dropped() < 2 {
		t.Fatalf("dropped = %d", w.srv.Dropped())
	}
}

// A lane that breaks is joined again, with a new generation.
func TestBrokenLaneComesBack(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	for _, i := range []int{2, 0} {
		old := s.lanes[i].Load()
		old.conn.Close()
		waitFor(t, "lane back", func() bool {
			l := s.lanes[i].Load()
			return l != nil && l != old && l.up.Load()
		})
		if g := s.lanes[i].Load().gen; g <= old.gen {
			t.Fatalf("lane %d: generation %d after %d", i, g, old.gen)
		}
	}
	cliDev := testkit.NewDevice(64)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	for port := uint16(1); port <= 32; port++ {
		cliDev.In <- udp(clientAddr, lanHost, 300, uint32(port), port)
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(port) {
			t.Fatalf("tag %d", testkit.Tag(got))
		}
	}
}

// A join token works once: a recorded join does not open a lane again.
func TestJoinTokensAreSingleUse(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	tok := joinToken(&s.secret, 1, 0) // lane 1 used generation 0
	before := w.srv.Dropped()
	c, err := net.Dial("tcp", w.srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(tok[:])
	c.Write(make([]byte, maxHandshake+64)) // so a handshake read can finish and fail
	c.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := c.Read(make([]byte, 16)); n != 0 {
		t.Fatal("server answered a replayed join")
	}
	waitFor(t, "drop", func() bool { return w.srv.Dropped() > before })
	if w.srv.Dropped() == before {
		t.Fatal("the replayed join was not dropped")
	}
	if s.LanesUp() != DefaultLanes {
		t.Fatal("a replayed join cost the client a lane")
	}
}

// After a server restart the client notices within NoLaneFor and a new
// Dial works.
func TestServerRestart(t *testing.T) {
	old := noLaneFor
	noLaneFor = 1500 * time.Millisecond
	defer func() { noLaneFor = old }()
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	addr := w.srv.Addr().String()
	w.srv.Close()
	w.srv = w.listen(t, addr)
	start := time.Now()
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the client did not notice the restart")
	}
	t.Logf("noticed after %v", time.Since(start))
	s2 := w.dial(t, nil)
	waitFor(t, "lanes on the new server", func() bool { return s2.LanesUp() == DefaultLanes })
}

// A client that closes says goodbye, and the server ends the session at
// once.
func TestGoodbyeEndsServerSession(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	ss := (<-w.sessions).(*serverSession)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	s.Close()
	select {
	case <-ss.done:
	case <-time.After(2 * time.Second):
		t.Fatal("server kept the session")
	}
}

// A second handshake from the same device replaces its old session.
func TestNewHandshakeReplacesSession(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.dial(t, nil)
	ss1 := (<-w.sessions).(*serverSession)
	w.dial(t, nil)
	ss2 := (<-w.sessions).(*serverSession)
	select {
	case <-ss1.done:
	case <-time.After(2 * time.Second):
		t.Fatal("old session kept")
	}
	if ss2.closed() {
		t.Fatal("new session closed")
	}
}

func TestServerGrantsAtMostItsLanes(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.srv.Close()
	srv, err := Listen("127.0.0.1:0", Config{Key: w.srvKey, MaxLanes: 2, Device: func(pub mamba.Key) (auth.Device, bool) {
		return auth.Device{Name: "phone"}, true
	}}, w.ep)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	tgt := w.target()
	tgt.Lanes = 8
	s, err := Dial(context.Background(), tgt, &tunnel.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cs := s.(*clientSession)
	if len(cs.lanes) != 2 {
		t.Fatalf("%d lanes", len(cs.lanes))
	}
	waitFor(t, "2 lanes", func() bool { return cs.LanesUp() == 2 })
}

func TestPassthroughFrames(t *testing.T) {
	var secret [secretSize]byte
	secret[3] = 9
	s := newSealer(&secret, 0, 0, toClient)
	pkt := make([]byte, 600)
	for i := range pkt {
		pkt[i] = byte(i)
	}
	var wire []byte
	wire = s.sealSplit(wire, pkt, 40)
	wire = s.seal(wire, pkt[:100])
	wire = s.sealSplit(wire, pkt, 52)
	if len(wire) != 3*FrameOverhead+2+600+100+600 {
		t.Fatalf("wire is %d bytes", len(wire))
	}
	if !bytes.Equal(wire[lenSize+1+40+tagSize:lenSize+1+40+tagSize+560], pkt[40:]) {
		t.Fatal("passthrough payload was changed")
	}
	o := newOpener(&secret, 0, 0, toClient)
	r := bytes.NewReader(wire)
	for i, want := range [][]byte{pkt, pkt[:100], pkt} {
		got, err := o.readFrame(r, make([]byte, 0, bufSize))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("frame %d: %v", i, err)
		}
	}
	// The split byte and the headers are authenticated.
	for _, pos := range []int{2, 3, 20} {
		bad := bytes.Clone(wire)
		bad[pos] ^= 1
		if _, err := newOpener(&secret, 0, 0, toClient).readFrame(bytes.NewReader(bad), make([]byte, 0, bufSize)); err == nil {
			t.Fatalf("flip at %d not caught", pos)
		}
	}
}

// tlsPacket is a TCP packet of one TLS connection whose payload starts
// with a record header of type typ.
func tlsPacket(src, dst netip.Addr, sport, dport uint16, seq uint32, typ byte, n int) []byte {
	pay := make([]byte, 5+n)
	pay[0], pay[1], pay[2] = typ, 3, 3
	binary.BigEndian.PutUint16(pay[3:5], uint16(n))
	for i := 5; i < len(pay); i++ {
		pay[i] = byte(i * 7)
	}
	p := make([]byte, 40+len(pay))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, 6
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[20:22], sport)
	binary.BigEndian.PutUint16(p[22:24], dport)
	binary.BigEndian.PutUint32(p[24:28], seq)
	p[32] = 5 << 4
	p[33] = 0x18
	copy(p[40:], pay)
	return p
}

func TestPassthroughEndToEnd(t *testing.T) {
	w := newWorld(t, shape.Off)
	w.srv.Close()
	srv, err := Listen("127.0.0.1:0", Config{Key: w.srvKey, Passthrough: true, Device: func(pub mamba.Key) (auth.Device, bool) {
		return auth.Device{Name: "phone"}, pub == w.cliPub
	}}, w.ep)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	tgt := w.target()
	tgt.Passthrough = true
	sess, err := Dial(context.Background(), tgt, &tunnel.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	s := sess.(*clientSession)
	defer s.Close()
	ss := (<-w.sessions).(*serverSession)
	cliDev := testkit.NewDevice(256)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	cliDev.In <- tlsPacket(clientAddr, lanHost, 50000, 443, 1, 0x16, 200)
	recv(t, w.srvDev.Out)
	w.srvDev.In <- tlsPacket(lanHost, clientAddr, 443, 50000, 1, 0x16, 100)
	recv(t, cliDev.Out)
	for i := range 20 {
		up := tlsPacket(clientAddr, lanHost, 50000, 443, uint32(1000+i*2000), 0x17, 1000)
		cliDev.In <- bytes.Clone(up)
		if got := recv(t, w.srvDev.Out); !bytes.Equal(got, up) {
			t.Fatalf("up %d changed", i)
		}
		down := tlsPacket(lanHost, clientAddr, 443, 50000, uint32(9000+i*2000), 0x17, 1000)
		w.srvDev.In <- bytes.Clone(down)
		if got := recv(t, cliDev.Out); !bytes.Equal(got, down) {
			t.Fatalf("down %d changed", i)
		}
	}
	if s.Passed() != 20 || ss.Passed() != 20 {
		t.Fatalf("passed through: client %d, server %d; want 20 each", s.Passed(), ss.Passed())
	}
}

// A server that drops lane 0 right after message 2, before Dial has
// started the session, must not crash the client: the lane comes back.
func TestLaneZeroDropsRightAfterHandshake(t *testing.T) {
	w := newWorld(t, shape.Off)
	tg := w.target()
	me, err := dhKey(tg.Key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	nd := &net.Dialer{}
	raddr := netip.MustParseAddrPort(tg.Addr)
	s, err := handshake(ctx, nd, raddr, tg, me, DefaultLanes, nil, shape.Off)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	l0 := s.lanes[0].Load()
	l0.conn.Close()
	// readLoop ends, clears the slot and calls laneDown, all before start.
	select {
	case <-l0.done:
	case <-time.After(5 * time.Second):
		t.Fatal("lane 0 never ended")
	}
	waitFor(t, "lane 0 to rejoin", func() bool {
		l := s.lanes[0].Load()
		return l != nil && l != l0 && l.up.Load()
	})
	s.start()
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
}

// rejoin on a closed session starts nothing.
func TestRejoinAfterCloseIsIgnored(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	s.Close()
	// A lane that ended during the goodbye may still be winding down its
	// rejoin; it stops once it sees the session closed.
	idle := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, j := range s.joining {
			if j {
				return false
			}
		}
		return true
	}
	waitFor(t, "rejoins to stop", idle)
	for i := range s.lanes {
		s.rejoin(i)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, j := range s.joining {
		if j {
			t.Fatalf("lane %d started joining after close", i)
		}
	}
}

// Close says goodbye and waits a moment before it shuts the session; the
// server ends its side on the goodbye, so the client's lanes end in that
// moment. They must not dial again: that would open a TCP connection and
// send a join token for a session that is going away.
func TestCloseDoesNotRejoin(t *testing.T) {
	w := newWorld(t, shape.Off)
	var dials atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &tunnel.Dialer{Control: func(string, string, syscall.RawConn) error {
		dials.Add(1)
		return nil
	}}
	ss, err := Dial(ctx, w.target(), d)
	if err != nil {
		t.Fatal(err)
	}
	s := ss.(*clientSession)
	waitFor(t, "all lanes", func() bool { return s.LanesUp() == DefaultLanes })
	before := dials.Load()
	s.Close()
	time.Sleep(300 * time.Millisecond)
	if n := dials.Load() - before; n != 0 {
		t.Fatalf("%d connections dialed after Close", n)
	}
}

// A session that ended itself over a params change gives that reason on
// writes too, not only reads: tunnel.Pump reports whichever side fails
// first, and a caller that sees only "closed pipe" would not fetch the
// new parameters. A session closed for no reason still says closed.
func TestEndedSessionGivesReasonOnWrites(t *testing.T) {
	pkt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	c := newCore(1, shape.Policy{}, 0)
	c.fail(tunnel.ErrParamsChanged)
	c.shutdown()
	if _, err := c.WritePacket(pkt); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePacket: %v, want ErrParamsChanged", err)
	}
	if err := c.WritePackets([][]byte{pkt}); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePackets: %v, want ErrParamsChanged", err)
	}
	if _, err := c.ReadPacket(make([]byte, 1500)); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("ReadPacket: %v, want ErrParamsChanged", err)
	}
	// A later reason of another type neither panics nor replaces the first.
	c.fail(fmt.Errorf("later: %w", io.EOF))
	if _, err := c.WritePacket(pkt); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("after a second fail: %v, want ErrParamsChanged", err)
	}
	closed := newCore(1, shape.Policy{}, 0)
	closed.shutdown()
	if _, err := closed.WritePacket(pkt); !errors.Is(err, tunnel.ErrClosed) {
		t.Errorf("closed WritePacket: %v, want ErrClosed", err)
	}
}

// A handshake that is past message 2 when the server closes must not leave
// a session behind: nothing would ever end it, since the timers stop too.
func TestCloseEndsHandshakeInFlight(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	w := newWorld(t, shape.Off)
	w.srv.Close()
	w.afterReply = func() {
		close(entered)
		<-release
	}
	w.srv = w.listen(t, "127.0.0.1:0")
	// One lane: a join still in flight at Close would sit in silent() and
	// keep pending up for seconds.
	dialInBackground(t, w, 1)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("handshake never reached message 2")
	}
	w.srv.Close()
	close(release)
	waitFor(t, "handshakes to finish", func() bool { return len(w.srv.pending) == 0 })
	w.srv.mu.Lock()
	left := len(w.srv.byKey)
	w.srv.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d session(s) left after Close", left)
	}
	select {
	case s := <-w.sessions:
		ss := s.(*serverSession)
		select {
		case <-ss.done:
		case <-time.After(2 * time.Second):
			t.Fatal("session served after Close is still running")
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// Two handshakes from the same device that finish out of order: the one
// with the newer timestamp must keep the session, whichever one gets to
// the session table last.
func TestNewerHandshakeWinsWhenOlderFinishesLast(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	w := newWorld(t, shape.Off)
	w.srv.Close()
	w.afterReply = func() {
		if calls.Add(1) == 1 { // the older handshake waits for the newer one
			close(entered)
			<-release
		}
	}
	w.srv = w.listen(t, "127.0.0.1:0")
	dialInBackground(t, w, 1)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("older handshake never reached message 2")
	}
	w.dial(t, nil)
	newer := (<-w.sessions).(*serverSession)
	close(release)
	// The older handshake decides within microseconds of its release; its
	// client keeps redialing afterwards, so pending never drains to wait on.
	time.Sleep(300 * time.Millisecond)
	if newer.closed() {
		t.Fatal("older handshake replaced the newer session")
	}
	w.srv.mu.Lock()
	cur := w.srv.byKey[w.cliPub]
	w.srv.mu.Unlock()
	if cur != newer {
		t.Fatal("session table does not hold the newer session")
	}
}

// dialInBackground dials w's server without waiting, and keeps the client
// session open until the test ends.
func dialInBackground(t *testing.T, w *world, lanes int) {
	got := make(chan tunnel.Session, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		defer cancel()
		tg := w.target()
		tg.Lanes = lanes
		s, err := Dial(ctx, tg, &tunnel.Dialer{Shape: w.policy})
		if err != nil {
			s = nil
		}
		got <- s
	}()
	t.Cleanup(func() {
		cancel()
		if s := <-got; s != nil {
			s.Close()
		}
	})
}

// Close ends connections the server is still serving, such as one it keeps
// open in silent() after a bad handshake, instead of leaving them for up to
// 20 s.
func TestCloseEndsConnectionsBeingServed(t *testing.T) {
	w := newWorld(t, shape.Off)
	var conns []net.Conn
	// The first is long enough that any length the server decodes from it
	// is all there, so it always ends in silent(); the second leaves the
	// server waiting for the rest of a join token.
	for _, junk := range [][]byte{bytes.Repeat([]byte{0x16}, 34+maxHandshake+64), {0x16}} {
		c, err := net.Dial("tcp", w.srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(junk)
		conns = append(conns, c)
	}
	waitFor(t, "the bad handshake", func() bool { return w.srv.Dropped() >= 1 })
	waitFor(t, "both connections to be served", func() bool { return len(w.srv.pending) == 2 })
	w.srv.Close()
	for i, c := range conns {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		// EOF, or a reset where the server closed with bytes unread.
		n, err := c.Read(make([]byte, 64))
		var ne net.Error
		if n > 0 || err == nil || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("connection %d: read = %d, %v; want it closed by Close", i, n, err)
		}
	}
	waitFor(t, "pending to drain", func() bool { return len(w.srv.pending) == 0 })
}

// The server can end a session right after message 2, before Dial
// returns: here it sends parameters for another network on lane 0, which
// fails the session. Dial must report that, not return a dead session
// whose first read fails.
func TestDialReportsSessionThatFailedBeforeStart(t *testing.T) {
	w := newWorld(t, shape.Off)
	afterHandshake = func(s *clientSession) {
		p := s.params.Load()
		p.Addresses = []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}
		body, err := json.Marshal(p)
		if err != nil {
			t.Error(err)
			return
		}
		s.fromServer(updateMessage(1, body))
	}
	defer func() { afterHandshake = nil }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := Dial(ctx, w.target(), &tunnel.Dialer{})
	if err == nil {
		s.Close()
		t.Fatal("Dial returned a session that had already failed")
	}
	if !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Fatalf("Dial error = %v, want %v", err, tunnel.ErrParamsChanged)
	}
}
