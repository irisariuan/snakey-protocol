package cobra

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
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
	}}, w.ep)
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
