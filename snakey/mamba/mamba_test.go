package mamba

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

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
	srv          *Server
	srvDev       *testkit.Device
	srvPub       Key
	cliKey       Key
	cliPub       Key
	policy       shape.Policy
	sessionsSeen chan tunnel.Session
	listen       func(addr string) (*Server, error)
	passthrough  bool // for servers listened to from now on
	control      func(network, address string, c syscall.RawConn) error
	// lookupHook, if set, runs each time the server looks up a device's
	// parameters, before they are returned.
	lookupHook atomic.Pointer[func()]
}

func newWorld(t *testing.T, policy shape.Policy) *world {
	t.Helper()
	srvKey, srvPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cliKey, cliPub, _ := GenerateKey()
	dev := testkit.NewDevice(4096)
	router := tunnel.NewRouter(dev, nil)
	go router.Run()
	w := &world{srvDev: dev, srvPub: srvPub, cliKey: cliKey, cliPub: cliPub, policy: policy, sessionsSeen: make(chan tunnel.Session, 8)}
	ep := &tunnel.Endpoint{
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			if h := w.lookupHook.Load(); h != nil {
				(*h)()
			}
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.MustParsePrefix("192.168.50.0/24")},
				DNS:       []netip.Addr{gateway},
			}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    policy,
		Serve: func(s tunnel.Session) error {
			w.sessionsSeen <- s
			return router.Serve(s)
		},
	}
	w.listen = func(addr string) (*Server, error) {
		return Listen(addr, Config{Key: srvKey, Passthrough: w.passthrough, Control: w.control, Device: func(pub Key) (auth.Device, bool) {
			return auth.Device{Name: "phone"}, pub == cliPub
		}}, ep)
	}
	srv, err := w.listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	t.Cleanup(func() { w.srv.Close(); dev.Close() })
	return w
}

func (w *world) target() Target {
	return Target{Addr: w.srv.Addr().String(), ServerKey: w.srvPub, Key: w.cliKey}
}

func (w *world) dial(t *testing.T, early []byte) tunnel.Session {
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

func TestCarriesPacketsBothWays(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		w := newWorld(t, policy)
		s := w.dial(t, nil)
		p := s.Params()
		if len(p.Addresses) != 1 || p.Addresses[0].Addr() != clientAddr || len(p.Routes) != 2 || len(p.DNS) != 1 || p.MTU != tunnel.DefaultMTU ||
			len(p.Gateways) != 1 || p.Gateways[0] != gateway {
			t.Fatalf("params = %+v", p)
		}
		if s.Transport() != "mamba" {
			t.Fatalf("transport = %q", s.Transport())
		}
		cliDev := testkit.NewDevice(4096)
		go tunnel.Pump(context.Background(), cliDev, s)
		defer cliDev.Close()
		for i := range 100 {
			cliDev.In <- testkit.UDP4(clientAddr, lanHost, tunnel.DefaultMTU, uint32(i+1))
			got := recv(t, w.srvDev.Out)
			if len(got) != tunnel.DefaultMTU || testkit.Tag(got) != uint32(i+1) {
				t.Fatalf("up packet %d: %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
			w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 60+i, uint32(i+1000))
			got = recv(t, cliDev.Out)
			if len(got) != 60+i || testkit.Tag(got) != uint32(i+1000) {
				t.Fatalf("down packet %d: %d bytes, tag %d", i, len(got), testkit.Tag(got))
			}
		}
	}
}

func TestFirstPacketRidesInTheHandshake(t *testing.T) {
	w := newWorld(t, shape.Off)
	early := testkit.UDP4(clientAddr, lanHost, 200, 77)
	w.dial(t, early)
	got := recv(t, w.srvDev.Out)
	if testkit.Tag(got) != 77 || len(got) != 200 {
		t.Fatalf("early packet: %d bytes, tag %d", len(got), testkit.Tag(got))
	}
}

// udpSpy is a client-side socket that records what it sends, to test what
// a server does with a copy.
func sendRaw(t *testing.T, to net.Addr, msgs ...[]byte) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp", nil, to.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	for _, m := range msgs {
		c.Write(m)
	}
	return c
}

func expectSilence(t *testing.T, c *net.UDPConn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("server answered with %d bytes", n)
	}
}

func TestServerIsSilentToStrangers(t *testing.T) {
	w := newWorld(t, shape.Off)
	// Garbage, of the size of a message 1 and of a data packet.
	c := sendRaw(t, w.srv.Addr(), make([]byte, msg1Min+40), make([]byte, 60))
	expectSilence(t, c)
	// A real message 1 from a key the server does not know.
	strangerKey, _, _ := GenerateKey()
	s := &clientSession{server: w.srvPub, srvMac: newMacKey(w.srvPub)}
	s.me, _ = dhKey(strangerKey)
	_, msg, _, err := s.newInit(nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Write(msg)
	expectSilence(t, c)
	// A message 1 meant for another server (wrong server key).
	_, otherPub, _ := GenerateKey()
	s = &clientSession{server: otherPub, srvMac: newMacKey(otherPub)}
	s.me, _ = dhKey(w.cliKey)
	_, msg, _, _ = s.newInit(nil)
	c.Write(msg)
	expectSilence(t, c)
	if w.srv.Dropped() < 4 {
		t.Fatalf("dropped = %d, want at least 4", w.srv.Dropped())
	}
	select {
	case <-w.sessionsSeen:
		t.Fatal("a session started")
	default:
	}
}

func TestReplayedHandshakeIsRefused(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := &clientSession{server: w.srvPub, srvMac: newMacKey(w.srvPub)}
	s.me, _ = dhKey(w.cliKey)
	s.myMac = newMacKey(w.cliPub)
	early := testkit.UDP4(clientAddr, lanHost, 100, 5)
	_, msg, _, _ := s.newInit(early)
	c := sendRaw(t, w.srv.Addr(), msg)
	buf := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err != nil {
		t.Fatalf("no message 2: %v", err)
	}
	recv(t, w.srvDev.Out)
	// The same message again, from another address: an attacker who
	// recorded it.
	c2 := sendRaw(t, w.srv.Addr(), msg)
	expectSilence(t, c2)
	select {
	case p := <-w.srvDev.Out:
		t.Fatalf("replayed early packet delivered, tag %d", testkit.Tag(p))
	case <-time.After(200 * time.Millisecond):
	}
}

func TestOldTimestampKeepsEarlyPacketOut(t *testing.T) {
	// The server forgets timestamps when it restarts. A message 1 from
	// more than FreshFor ago still brings the session up, but its IP
	// packet is not passed on.
	freshFor = time.Nanosecond
	w := newWorld(t, shape.Off)
	freshFor = FreshFor
	w.dial(t, testkit.UDP4(clientAddr, lanHost, 100, 9))
	select {
	case p := <-w.srvDev.Out:
		t.Fatalf("stale early packet delivered, tag %d", testkit.Tag(p))
	case <-time.After(200 * time.Millisecond):
	}
}

func TestRekeyAndRoaming(t *testing.T) {
	w := newWorld(t, shape.Off)
	rekeyAfter = 1500 * time.Millisecond
	s := w.dial(t, nil).(*clientSession)
	rekeyAfter = RekeyAfter
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	first := s.cur.Load()
	deadline := time.Now().Add(6 * time.Second)
	for s.cur.Load() == first && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if s.cur.Load() == first {
		t.Fatal("no rekey")
	}
	for i := range 5 {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, uint32(i+1))
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(i+1) {
			t.Fatalf("after rekey: tag %d", testkit.Tag(got))
		}
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, uint32(i+50))
		if got := recv(t, cliDev.Out); testkit.Tag(got) != uint32(i+50) {
			t.Fatalf("after rekey down: tag %d", testkit.Tag(got))
		}
	}

	// The client moves to a new address: same keys, a packet from a new
	// socket. The server must accept it and answer there.
	nc, err := net.DialUDP("udp", nil, w.srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	k := s.cur.Load()
	nc.Write(k.seal(nil, atomic.AddUint64(&k.sendCtr, 1)-1, testkit.UDP4(clientAddr, lanHost, 100, 300)))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 300 {
		t.Fatalf("after roaming: tag %d", testkit.Tag(got))
	}
	w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, 301)
	buf := make([]byte, 2048)
	nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := nc.Read(buf)
	if err != nil {
		t.Fatalf("nothing at the new address: %v", err)
	}
	pt, err := k.recv.Decrypt(nil, decodeCounter(0, false, counterOf(buf)), buf[:HeaderSize], buf[HeaderSize:n])
	if err != nil || testkit.Tag(pt) != 301 {
		t.Fatalf("after roaming down: err %v", err)
	}
}

func TestSpoofedSourceIsDropped(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	s.WritePacket(testkit.UDP4(netip.MustParseAddr("10.99.0.9"), lanHost, 100, 1))
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 100, 2))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 2 {
		t.Fatalf("tag %d came through", testkit.Tag(got))
	}
}

func TestDecodeCounter(t *testing.T) {
	cases := []struct {
		largest uint64
		any     bool
		low     uint32
		want    uint64
	}{
		{0, false, 0, 0},
		{0, true, 1, 1},
		{0x7fff_fff0, true, 5, 0x8000_0005},
		{0x8000_0005, true, 0x7fff_fff0, 0x7fff_fff0},
		{0xffff_fff0, true, 5, 0x1_0000_0005},
		{0x1_0000_0005, true, 0x7fff_fff0, 0xffff_fff0},
		{0x5_0000_0000, true, 0x10, 0x5_0000_0010},
	}
	for _, c := range cases {
		if got := decodeCounter(c.largest, c.any, c.low); got != c.want {
			t.Errorf("decode(%#x, %#x) = %#x, want %#x", c.largest, c.low, got, c.want)
		}
	}
}

func TestWindow(t *testing.T) {
	var w window
	for _, n := range []uint64{0, 1, 5, 3, 3000} {
		if !w.fresh(n) {
			t.Fatalf("%d not fresh", n)
		}
		w.accept(n)
	}
	for _, n := range []uint64{0, 1, 5, 3000, 3000 - windowSize} {
		if w.fresh(n) {
			t.Fatalf("%d fresh again", n)
		}
	}
	if !w.fresh(2999) || !w.fresh(3000-windowSize+1) {
		t.Fatal("recent counters refused")
	}
}

func TestOverhead(t *testing.T) {
	// A data packet is exactly 20 bytes longer than what it carries.
	w := newWorld(t, shape.Off)
	k := w.dial(t, nil).(*clientSession).cur.Load()
	pkt := k.seal(nil, 7, make([]byte, 1000))
	if len(pkt) != 1000+Overhead || Overhead != 20 {
		t.Fatalf("data packet %d bytes for 1000", len(pkt))
	}
}

// TestBatchesKeepOrder pushes bursts through the batched path, with and
// without kernel offload, both ways, and checks that every packet arrives
// once and in order: the decryption on several cores must not reorder.
func TestBatchesKeepOrder(t *testing.T) {
	for _, noOff := range []bool{false, true} {
		srvKey, srvPub, _ := GenerateKey()
		cliKey, cliPub, _ := GenerateKey()
		dev := testkit.NewBatchDevice(8192)
		router := tunnel.NewRouter(dev, nil)
		go router.Run()
		ep := &tunnel.Endpoint{
			Lookup: func(auth.Device) (tunnel.Params, bool) {
				return tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
					Routes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}}, true
			},
			Serve: router.Serve,
		}
		srv, err := Listen("127.0.0.1:0", Config{Key: srvKey, NoOffload: noOff, Device: func(pub Key) (auth.Device, bool) {
			return auth.Device{Name: "phone"}, pub == cliPub
		}}, ep)
		if err != nil {
			t.Fatal(err)
		}
		tx, rx := srv.Offload()
		t.Logf("no_offload=%v: kernel GSO %v, GRO %v", noOff, tx, rx)
		if noOff && (tx || rx) {
			t.Fatal("offload on although turned off")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s, err := Dial(ctx, Target{Addr: srv.Addr().String(), ServerKey: srvPub, Key: cliKey, NoOffload: noOff}, &tunnel.Dialer{})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		cli := testkit.NewBatchDevice(8192)
		go tunnel.Pump(context.Background(), cli, s)

		check := func(name string, in, out chan []byte, src, dst netip.Addr) {
			const bursts, per = 8, 128
			next := uint32(1)
			for b := range bursts {
				for i := range per {
					in <- testkit.UDP4(src, dst, 1200, uint32(b*per+i+1))
				}
				for range per {
					got := recv(t, out)
					if tag := testkit.Tag(got); tag != next || len(got) != 1200 {
						t.Fatalf("%s (no_offload=%v): got tag %d (%d bytes), want %d", name, noOff, tag, len(got), next)
					}
					next++
				}
			}
		}
		check("up", cli.In, dev.Out, clientAddr, lanHost)
		check("down", dev.In, cli.Out, lanHost, clientAddr)
		s.Close()
		srv.Close()
		dev.Close()
		cli.Close()
	}
}

func TestControlAndLookupAreUsed(t *testing.T) {
	w := newWorld(t, shape.Off)
	var controlled, looked atomic.Int32
	d := &tunnel.Dialer{Shape: w.policy,
		Control: func(network, _ string, _ syscall.RawConn) error {
			if network[:3] == "udp" {
				controlled.Add(1)
			}
			return nil
		},
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			looked.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
	tg := w.target()
	_, port, _ := net.SplitHostPort(tg.Addr)
	tg.Addr = net.JoinHostPort("snakey.test", port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := Dial(ctx, tg, d)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if controlled.Load() == 0 || looked.Load() == 0 {
		t.Fatalf("Control called %d times, Lookup %d times", controlled.Load(), looked.Load())
	}
}

func TestRecoversFromServerRestart(t *testing.T) {
	// A restarted server has no session; the client notices that its
	// packets go unanswered and runs a new handshake on the same socket,
	// well before DeadAfter.
	w := newWorld(t, shape.Off)
	unansweredAfter = 500 * time.Millisecond
	s := w.dial(t, nil).(*clientSession)
	unansweredAfter = UnansweredAfter
	defer s.Close()
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, 1)
	recv(t, w.srvDev.Out)

	addr := w.srv.Addr().String()
	// A killed process says no goodbye (a clean stop does; see
	// TestServerCloseTellsClient).
	w.srv.mu.Lock()
	for _, ss := range w.srv.byKey {
		ss.noBye.Store(true)
	}
	w.srv.mu.Unlock()
	w.srv.Close()
	srv, err := w.listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	start := time.Now()
	for tag := uint32(2); ; tag++ {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, tag)
		select {
		case p := <-w.srvDev.Out:
			if testkit.Tag(p) < 2 {
				t.Fatalf("got tag %d", testkit.Tag(p))
			}
			if d := time.Since(start); d > 4*time.Second {
				t.Fatalf("recovered after %v", d)
			} else {
				t.Logf("recovered after %v", d)
			}
			// Answers reach the client under the new keys.
			w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, 77)
			if got := recv(t, cliDev.Out); testkit.Tag(got) != 77 {
				t.Fatalf("down: tag %d", testkit.Tag(got))
			}
			return
		case <-time.After(200 * time.Millisecond):
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("no recovery")
		}
	}
}

// TestPlainSockets runs Mamba with one datagram per call, as on Windows
// and macOS (x/net has no recvmsg/sendmsg on Windows).
func TestPlainSockets(t *testing.T) {
	plainSockets = true
	defer func() { plainSockets = false }()
	w := newWorld(t, shape.Off)
	s := w.dial(t, testkit.UDP4(clientAddr, lanHost, 100, 1))
	defer s.Close()
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 1 {
		t.Fatalf("early packet: tag %d", testkit.Tag(got))
	}
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	for i := range 50 {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, uint32(i+10))
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(i+10) {
			t.Fatalf("up: tag %d", testkit.Tag(got))
		}
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, uint32(i+100))
		if got := recv(t, cliDev.Out); testkit.Tag(got) != uint32(i+100) {
			t.Fatalf("down: tag %d", testkit.Tag(got))
		}
	}
}

// TestRepliesFromDialedAddress: a server on the wildcard address answers
// from the address the client dialed, not the one the kernel would pick
// for the way back. Here the client dials 127.0.0.2 and the route back to
// it (127.0.0.1) would choose 127.0.0.1 as the source, which the client's
// connected socket throws away: the same as a client at home dialing the
// router's public address and getting the answer from its LAN address.
//
// Sticky sources exist on Linux and Darwin only (sticky_other.go): a
// snakey server does not run on Windows (cmd/snakey does not build there).
func TestRepliesFromDialedAddress(t *testing.T) {
	if stickyOOB == 0 {
		t.Skip("no sticky source addresses on " + runtime.GOOS + ": servers run on Linux and macOS")
	}
	for _, plain := range []bool{false, true} {
		name := "batched"
		if plain {
			name = "plain"
		}
		t.Run(name, func(t *testing.T) {
			plainSockets = plain
			defer func() { plainSockets = false }()
			checkDialedAddress(t, "0.0.0.0:0", "127.0.0.2")
		})
	}
	t.Run("ipv6", func(t *testing.T) {
		if c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
			t.Skip("no IPv6 loopback")
		} else {
			c.Close()
		}
		checkDialedAddress(t, "[::]:0", "::1")
	})
}

func checkDialedAddress(t *testing.T, listen, dial string) {
	if dial == "127.0.0.2" {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}); err != nil {
			// Linux has all of 127/8 on lo; macOS needs an alias (CI
			// adds it).
			t.Skip("127.0.0.2 is not an address here")
		} else {
			c.Close()
		}
	}
	w := newWorld(t, shape.Off)
	w.srv.Close()
	srv, err := w.listen(listen)
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	port := srv.Addr().(*net.UDPAddr).Port
	if dial == "::1" {
		port = srv.socks[len(srv.socks)-1].conn.LocalAddr().(*net.UDPAddr).Port
	}
	tg := w.target()
	tg.Addr = net.JoinHostPort(dial, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s, err := Dial(ctx, tg, &tunnel.Dialer{Shape: shape.Off})
	if err != nil {
		t.Fatalf("dial %s: %v", tg.Addr, err)
	}
	defer s.Close()
	cliDev := testkit.NewDevice(4096)
	go tunnel.Pump(context.Background(), cliDev, s)
	defer cliDev.Close()
	for i := range 20 {
		cliDev.In <- testkit.UDP4(clientAddr, lanHost, 100, uint32(i+10))
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(i+10) {
			t.Fatalf("up: tag %d", testkit.Tag(got))
		}
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 100, uint32(i+100))
		if got := recv(t, cliDev.Out); testkit.Tag(got) != uint32(i+100) {
			t.Fatalf("down: tag %d", testkit.Tag(got))
		}
	}
	// A burst, so batched sends (and GSO where the kernel has it) carry
	// the source address too.
	tx, _ := srv.Offload()
	t.Logf("GSO %v", tx)
	const burst = 300
	go func() {
		for i := range burst {
			w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 1200, uint32(1000+i))
		}
	}()
	for range burst {
		recv(t, cliDev.Out)
	}
}

func TestSourceControlMessage(t *testing.T) {
	for _, l := range []local{
		{addr: netip.MustParseAddr("203.0.113.9"), ifindex: 3},
		{addr: netip.MustParseAddr("2001:db8::9"), ifindex: 3},
		{addr: netip.MustParseAddr("fe80::1"), ifindex: 3},
	} {
		oob := appendSource(make([]byte, 0, oobSize), l)
		if stickyOOB == 0 {
			if len(oob) != 0 {
				t.Fatal("control message on a system without one")
			}
			continue
		}
		if len(oob) == 0 {
			t.Fatalf("%v: no control message", l.addr)
		}
		if l.addr.Is6() {
			// IPV6_PKTINFO reads back the same way it is sent.
			got := localFrom(oob)
			want := l
			if !l.addr.IsLinkLocalUnicast() {
				want.ifindex = 0
			}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		}
	}
}

// TestByeEndsServerSession: a client that closes tells the server, which
// ends the session at once rather than after IdleAfter.
func TestByeEndsServerSession(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		w := newWorld(t, policy)
		s := w.dial(t, nil)
		var ss tunnel.Session
		select {
		case ss = <-w.sessionsSeen:
		case <-time.After(5 * time.Second):
			t.Fatal("no server session")
		}
		ended := make(chan struct{})
		go func() {
			buf := make([]byte, 2000)
			for {
				if _, err := ss.ReadPacket(buf); err != nil {
					close(ended)
					return
				}
			}
		}()
		s.Close()
		select {
		case <-ended:
		case <-time.After(3 * time.Second):
			t.Fatal("server session still open 3 s after the client closed")
		}
	}
}

// TestServerCloseTellsClient: a server that stops tells its clients that
// take updates, so they end at once rather than after UnansweredAfter of
// unanswered packets.
func TestServerCloseTellsClient(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, nil)
	var ss *serverSession
	select {
	case v := <-w.sessionsSeen:
		ss = v.(*serverSession)
	case <-time.After(5 * time.Second):
		t.Fatal("no server session")
	}
	// The client says it takes updates right after the handshake.
	for deadline := time.Now().Add(5 * time.Second); !ss.peerUpdates.Load(); {
		if time.Now().After(deadline) {
			t.Fatal("the client never said it takes updates")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ended := make(chan error, 1)
	go func() {
		buf := make([]byte, 2000)
		for {
			if _, err := s.ReadPacket(buf); err != nil {
				ended <- err
				return
			}
		}
	}()
	start := time.Now()
	w.srv.Close()
	select {
	case err := <-ended:
		if !errors.Is(err, ErrServerEnded) {
			t.Fatalf("client ended with %v, want ErrServerEnded", err)
		}
		if d := time.Since(start); d > UnansweredAfter/3 {
			t.Fatalf("client took %v to end", d)
		}
	case <-time.After(UnansweredAfter / 3):
		t.Fatal("client still up after the server closed")
	}
}
