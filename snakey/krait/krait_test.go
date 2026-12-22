package krait

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func init() { allowLoopback = true }

// stunServer answers Binding requests like a public STUN server.
func stunServer(t *testing.T) string {
	s, err := ListenSTUN("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.Addr().String()
}

type rig struct {
	url  string
	stun string
	srv  *Server
	t    Target
	got  chan []byte // packets the server received
	hits atomic.Int64
}

// newRig starts a meeting point, a STUN server and a Krait server that
// echoes every packet.
func newRig(t *testing.T) *rig {
	r := &rig{stun: stunServer(t), got: make(chan []byte, 100)}
	h := meet.Handler()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.hits.Add(1)
		h.ServeHTTP(w, q)
	}))
	t.Cleanup(hs.Close)
	r.url = hs.URL + "/some/where"
	sk, spub, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ck, cpub, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ep := &tunnel.Endpoint{
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}, true
		},
		Shape: shape.Off,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Serve: func(s tunnel.Session) error {
			b := make([]byte, 2000)
			for {
				n, err := s.ReadPacket(b)
				if err != nil {
					return err
				}
				r.got <- bytes.Clone(b[:n])
				if _, err := s.WritePacket(b[:n]); err != nil {
					return err
				}
			}
		},
	}
	r.srv, err = Listen(Config{Meet: r.url, STUN: []string{r.stun}, Key: sk,
		Device: func(k mamba.Key) (auth.Device, bool) { return auth.Device{Name: "phone"}, k == cpub }}, ep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.srv.Close() })
	r.t = Target{Meet: r.url, Room: r.srv.Room(), STUN: []string{r.stun}, ServerKey: spub, Key: ck}
	for end := time.Now().Add(5 * time.Second); !r.srv.Online(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server did not reach the meeting point")
		}
	}
	return r
}

func dialer() *tunnel.Dialer { return &tunnel.Dialer{Shape: shape.Off} }

func ipPacket(last byte) []byte {
	p := make([]byte, 60)
	p[0], p[3], p[59] = 0x45, 60, last
	copy(p[12:], []byte{10, 99, 0, 2, 10, 99, 0, 1})
	return p
}

func roundTrip(t *testing.T, s tunnel.Session, last byte) {
	t.Helper()
	want := ipPacket(last)
	if _, err := s.WritePacket(bytes.Clone(want)); err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	go func() {
		b := make([]byte, 2000)
		n, _ := s.ReadPacket(b)
		got <- b[:n]
	}()
	select {
	case b := <-got:
		if !bytes.Equal(b, want) {
			t.Fatalf("got %x, want %x", b, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet back")
	}
}

func TestCarriesPackets(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	d := dialer()
	d.Early = func() []byte { return ipPacket(1) }
	var guarded []netip.Addr
	d.Protect = func(a netip.Addr) error { guarded = append(guarded, a); return nil }
	s, err := Dial(ctx, r.t, d)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Transport() != "krait" || s.Underlay() == (netip.Addr{}) || strings.Contains(s.Peer(), r.t.Room) {
		t.Errorf("transport %q, underlay %v, peer %q", s.Transport(), s.Underlay(), s.Peer())
	}
	for _, a := range guarded {
		if a == s.Underlay() {
			guarded = nil
			break
		}
	}
	if guarded != nil {
		t.Errorf("the path's address %s was not kept outside the tunnel first", s.Underlay())
	}
	// The packet that waited comes first, then others both ways.
	if got := <-r.got; got[59] != 1 {
		t.Errorf("first packet %x", got)
	}
	b := make([]byte, 2000)
	if n, err := s.ReadPacket(b); err != nil || b[n-1] != 1 {
		t.Fatalf("early packet's echo: %x, %v", b[:n], err)
	}
	for i := range 20 {
		roundTrip(t, s, byte(i+2))
	}
	// The meeting point has no part in it any more.
	if n := r.hits.Load(); n != 2 {
		t.Errorf("%d requests at the meeting point, want 2", n)
	}
}

// An address to be skipped is not tried, and not guarded, on the server's
// word alone, but it is once the server's own checks come from it.
func TestSkip(t *testing.T) {
	r := newRig(t)
	var asked atomic.Int64
	r.t.Skip = func(netip.Addr) bool { asked.Add(1); return true }
	s, err := Dial(t.Context(), r.t, dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if asked.Load() == 0 {
		t.Error("Skip was not asked")
	}
	roundTrip(t, s, 1)
}

// Sockets bound by the target's own Control need no route: Protect stays
// out of it.
func TestOwnControl(t *testing.T) {
	r := newRig(t)
	var n atomic.Int64
	r.t.Control = func(string, string, syscall.RawConn) error { n.Add(1); return nil }
	d := dialer()
	d.Protect = func(a netip.Addr) error { t.Errorf("Protect(%s)", a); return nil }
	d.Control = func(string, string, syscall.RawConn) error { t.Error("the dialer's Control"); return nil }
	s, err := Dial(t.Context(), r.t, d)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s, 1)
	if n.Load() < 2 { // UDP, and the meeting point's TCP
		t.Errorf("called for %d sockets", n.Load())
	}
}

func TestDialsAgain(t *testing.T) {
	r := newRig(t)
	for i := range 3 {
		s, err := Dial(t.Context(), r.t, dialer())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, s, byte(i))
		s.Close()
	}
}

// Without a STUN server that answers, the local addresses still work.
func TestWithoutSTUN(t *testing.T) {
	r := newRig(t)
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	r.t.STUN = []string{silent.LocalAddr().String()}
	s, err := Dial(t.Context(), r.t, dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s, 1)
}

func TestUnknownDevice(t *testing.T) {
	r := newRig(t)
	r.t.Key, _, _ = mamba.GenerateKey()
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	if s, err := Dial(ctx, r.t, dialer()); err == nil {
		s.Close()
		t.Fatal("a device the server does not know got a session")
	}
	r.srv.mu.Lock()
	defer r.srv.mu.Unlock()
	if len(r.srv.lastTime)+len(r.srv.checks) != 0 {
		t.Error("the server started looking for a stranger")
	}
}

func TestWrongServerKey(t *testing.T) {
	r := newRig(t)
	_, r.t.ServerKey, _ = mamba.GenerateKey()
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	if s, err := Dial(ctx, r.t, dialer()); err == nil {
		s.Close()
		t.Fatal("connected to a server with another key")
	}
}

func TestServerAway(t *testing.T) {
	r := newRig(t)
	r.srv.Close()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	_, err := Dial(t.Context(), r.t, dialer())
	if err == nil || !strings.Contains(err.Error(), "not at the meeting point") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), r.t.Room) {
		t.Error("the error names the room")
	}
	if time.Since(start) > 2*time.Second {
		t.Error("a missing server took too long to notice")
	}
}

// A device that offers again at once (an app restarting) must not cost the
// server its place at the meeting point, nor must junk fill that up.
func TestManyOffers(t *testing.T) {
	r := newRig(t)
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	r.srv.stunMu.Lock() // answers wait for this one for 1.5 s
	r.srv.stun, r.srv.stunNext = []netip.AddrPort{silent.LocalAddr().(*net.UDPAddr).AddrPort()}, time.Now().Add(time.Hour)
	r.srv.stunMu.Unlock()
	me, _ := dhKey(r.t.Key)
	room, _ := roomURL(r.t.Meet, r.t.Room)
	var wg sync.WaitGroup
	for i := range 40 {
		_, msg, err := sealOffer(me, r.t.ServerKey, offer{creds: newCreds()})
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 1 {
			msg = make([]byte, 300)
		}
		wg.Go(func() { exchange(t.Context(), http.DefaultClient, room, msg) })
		time.Sleep(20 * time.Millisecond)
		if !r.srv.Online() {
			t.Fatalf("offline after %d offers", i+1)
		}
	}
	wg.Wait()
	if n := r.hits.Load(); n != 41 {
		t.Errorf("%d requests at the meeting point, want 41: the server connected again", n)
	}
	s, err := Dial(t.Context(), r.t, dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s, 1)
}

// A server whose resolver hangs answers devices all the same, however many
// come at once.
func TestServerResolverHangs(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	r := newRig(t)
	r.srv.stunMu.Lock()
	r.srv.stun, r.srv.stunNext = nil, time.Time{}
	r.srv.out.resolve = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		select {
		case <-ctx.Done():
		case <-release:
		}
		return nil, errors.New("no answer")
	}
	r.srv.stunMu.Unlock()
	start := time.Now()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { r.srv.stunServers(t.Context()) })
	}
	s, err := Dial(t.Context(), r.t, dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	wg.Wait()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

// With the resolver away, the names are waited for once, not one by one.
func TestSlowLookups(t *testing.T) {
	o := outside{resolve: func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(100 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}, guard: func(netip.Addr) error { return nil }}
	start := time.Now()
	got, all := o.stunAddrs(t.Context(), []string{"a:1", "b:2", "c:3", "d:4", "e:5"}, true, true)
	if !all || len(got) != 5 || got[4].Port() != 5 || time.Since(start) > 350*time.Millisecond {
		t.Errorf("%v after %v", got, time.Since(start))
	}
}

func TestUsableEdges(t *testing.T) {
	may := usable([]netip.Prefix{netip.MustParsePrefix("192.168.1.10/24"), netip.MustParsePrefix("9.9.9.10/24")}, []netip.Addr{netip.MustParseAddr("192.168.1.77")})
	for a, want := range map[string]bool{
		"192.168.1.20:5": true, "8.8.8.8:5": true, "192.168.1.255:5": false, "192.168.1.77:5": false,
		"192.168.2.1:5": false, "255.255.255.255:5": false, "224.0.0.1:5": false, "0.0.0.0:5": false, "8.8.8.8:0": false, "198.18.0.1:5": false, "9.9.9.255:5": false, "9.9.9.9:5": true,
	} {
		if may(netip.MustParseAddrPort(a)) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
}

// A device whose clock is far off is told no, so an offer recorded long
// ago is worth nothing after a restart either.
func TestOldOffer(t *testing.T) {
	r := newRig(t)
	me, _ := dhKey(r.t.Key)
	now := time.Now
	defer func() { clock = now }()
	clock = func() time.Time { return now().Add(-2 * clockOff) }
	_, msg, err := sealOffer(me, r.t.ServerKey, offer{creds: newCreds()})
	if err != nil {
		t.Fatal(err)
	}
	room, _ := roomURL(r.t.Meet, r.t.Room)
	if _, err := exchange(t.Context(), http.DefaultClient, room, msg); err == nil || !strings.Contains(err.Error(), "said no") {
		t.Fatalf("an offer from two hours ago: %v", err)
	}
}

// A recorded offer sent again gets no answer and starts nothing.
func TestOfferReplay(t *testing.T) {
	r := newRig(t)
	me, _ := dhKey(r.t.Key)
	_, msg, err := sealOffer(me, r.t.ServerKey, offer{creds: newCreds(), Candidates: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}})
	if err != nil {
		t.Fatal(err)
	}
	room, _ := roomURL(r.t.Meet, r.t.Room)
	if _, err := exchange(t.Context(), http.DefaultClient, room, msg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := exchange(ctx, http.DefaultClient, room, msg); err == nil {
		t.Fatal("a copy of an offer was answered")
	}
}

// The server's UDP port says nothing to strangers: not to a plain STUN
// request, nor to one with the wrong credentials.
func TestSilentToStrangers(t *testing.T) {
	r := newRig(t)
	s, err := Dial(t.Context(), r.t, dialer()) // an attempt is running
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), r.srv.Addrs()[0].Port())
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(newSTUN(bindingRequest, newTxID()).finish(""))
	m := newSTUN(bindingRequest, newTxID())
	m.add(attrUsername, []byte("abcd:efgh"))
	c.Write(m.finish("a password that is not it"))
	c.Write([]byte(vectorRequest))
	c.Write(make([]byte, 300))
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1500)); err == nil {
		t.Fatalf("the server answered a stranger with %d bytes", n)
	}
	roundTrip(t, s, 9)
}

// connList remembers the connections it accepted.
type connList struct {
	net.Listener
	mu  sync.Mutex
	all []net.Conn
}

func (l *connList) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.all = append(l.all, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *connList) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.all {
		c.Close()
	}
}

// The server comes back by itself when the meeting point restarts.
func TestMeetingPointRestart(t *testing.T) {
	r := newRig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	hs := &http.Server{Handler: meet.Handler()}
	conns := &connList{Listener: ln}
	go hs.Serve(conns)
	sk, _, _ := mamba.GenerateKey()
	srv, err := Listen(Config{Meet: "http://" + addr, STUN: []string{r.stun}, Key: sk,
		Device: func(mamba.Key) (auth.Device, bool) { return auth.Device{}, false }},
		&tunnel.Endpoint{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	until := func(want bool, what string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); srv.Online() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	until(true, "not online")
	hs.Close()
	conns.closeAll() // Close leaves the WebSockets alone
	until(false, "still online with no meeting point")
	if ln, err = net.Listen("tcp", addr); err != nil {
		t.Skip("the port was taken: ", err)
	}
	hs = &http.Server{Handler: meet.Handler()}
	go hs.Serve(ln)
	defer hs.Close()
	until(true, "not back after the meeting point was")
}

func TestUsable(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.7/24"), netip.MustParsePrefix("100.64.3.4/32")}
	may := usable(nets, []netip.Addr{netip.MustParseAddr("192.168.1.99")})
	for s, want := range map[string]bool{
		"8.8.8.8:5": true, "[2606:4700::1]:5": true, "192.168.1.20:5": true,
		"192.168.2.20:5": false, "10.0.0.1:5": false, "100.64.9.9:5": false, "8.8.8.8:0": false,
		"224.0.0.1:5": false, "255.255.255.255:5": false, "0.0.0.0:5": false, "[fe80::1]:5": false,
		"192.168.1.99:5": false, "169.254.1.1:5": false, "[fd00::1]:5": false,
	} {
		if got := may(netip.MustParseAddrPort(s)); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

func TestCheckMeet(t *testing.T) {
	for s, want := range map[string]bool{
		"https://meet.example.com": true, "https://example.com/a/b": true, "http://127.0.0.1:80": true,
		"http://192.168.1.2:8080": true, "http://meet.example.com": false, "http://8.8.8.8": false,
		"wss://meet.example.com": false, "https://u:p@example.com": false, "https://example.com?x=1": false, "": false, "example.com": false,
	} {
		if err := CheckMeet(s); (err == nil) != want {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// The sizes of both messages hide how many addresses are in them.
func TestOfferPadding(t *testing.T) {
	one := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")}
	a, _ := offer{Version: 1, creds: newCreds(), Candidates: one}.pack()
	b, _ := offer{Version: 1, creds: newCreds(), Candidates: append(one, one...)}.pack()
	if len(a) != padTo || len(b) != padTo {
		t.Errorf("sizes %d and %d", len(a), len(b))
	}
	if o, err := parseOffer(b); err != nil || len(o.Candidates) != 2 {
		t.Errorf("%+v, %v", o, err)
	}
}

// Recheck finds a dead connection to the meeting point well before the
// next ping would, and does not disturb one that works.
func TestRecheck(t *testing.T) {
	r := newRig(t)
	target, _ := url.Parse(r.url)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Between the server and the meeting point: a network that can go
	// silent. Nothing is closed, as after a sleep.
	var silent atomic.Pointer[atomic.Bool]
	var dials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target.Host)
			if err != nil {
				c.Close()
				return
			}
			dials.Add(1)
			dead := new(atomic.Bool)
			silent.Store(dead)
			pass := func(dst, src net.Conn) {
				defer dst.Close()
				b := make([]byte, 4096)
				for {
					n, err := src.Read(b)
					if err != nil {
						return
					}
					if !dead.Load() {
						dst.Write(b[:n])
					}
				}
			}
			go pass(up, c)
			go pass(c, up)
		}
	}()
	sk, _, _ := mamba.GenerateKey()
	srv, err := Listen(Config{Meet: "http://" + ln.Addr().String() + target.Path, STUN: []string{r.stun}, Key: sk,
		Device: func(mamba.Key) (auth.Device, bool) { return auth.Device{}, false }},
		&tunnel.Endpoint{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	until := func(ok func() bool, what string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	until(srv.Online, "not online")
	srv.Recheck()
	time.Sleep(200 * time.Millisecond)
	if !srv.Online() || dials.Load() != 1 {
		t.Fatalf("a working connection was given up (%d dials)", dials.Load())
	}
	silent.Load().Store(true)
	srv.Recheck()
	until(func() bool { return dials.Load() == 2 && srv.Online() }, "not back after a recheck")
}
