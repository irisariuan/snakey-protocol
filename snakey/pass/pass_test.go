package pass

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func pin(t *testing.T) string {
	t.Helper()
	_, _, p, err := auth.GenerateIdentity("x")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mambaPub(t *testing.T) string {
	t.Helper()
	_, pub, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub.String()
}

var router = auth.Device{Name: "router", Pin: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
var routerParams = tunnel.Params{
	Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
	Routes:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	DNS:       []netip.Addr{netip.MustParseAddr("10.99.0.1")},
}

func newBook(c *clock) *Book {
	return NewBook(Config{
		Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/29")},
		Taken:    func(a netip.Addr) bool { return a == netip.MustParseAddr("10.99.0.2") },
		Now:      c.now,
	})
}

func TestIssueUseRenewExpire(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := newBook(c)
	guest := pin(t)
	mk := mambaPub(t)
	g, err := b.Issue(router, routerParams, Request{Name: "phone", Pin: guest, MambaKey: mk})
	if err != nil {
		t.Fatal(err)
	}
	if got := g.Addresses[0].String(); got != "10.99.0.3/32" {
		t.Fatalf("address %s, want 10.99.0.3/32 (skips server and taken)", got)
	}
	dev, ok := b.Device(guest)
	if !ok {
		t.Fatal("guest not allowed")
	}
	k, _ := mamba.ParseKey(mk)
	if d2, ok := b.MambaDevice(k); !ok || d2 != dev {
		t.Fatal("Mamba lookup differs")
	}
	if _, ok := b.Device(router.Pin); ok {
		t.Fatal("unrelated pin allowed")
	}

	// Renewed but unused: ends at UseBy.
	for i := 0; i < 4; i++ {
		c.add(time.Minute)
		if got := b.Renew("router", []string{g.ID}); len(got) != 1 {
			t.Fatalf("renew %d: %v", i, got)
		}
	}
	c.add(time.Minute)
	if _, ok := b.Device(guest); ok {
		t.Fatal("unused pass outlived UseBy")
	}
	if ended := b.Sweep(); len(ended) != 1 || ended[0].ID != g.ID {
		t.Fatalf("sweep %v", ended)
	}

	// New pass, used, then lives as long as it is renewed.
	g, err = b.Issue(router, routerParams, Request{Name: "phone", Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ = b.Device(guest)
	p, ok := b.Params(dev)
	if !ok || p.Addresses[0] != g.Addresses[0] || p.Routes[0] != routerParams.Routes[0] || p.DNS[0] != routerParams.DNS[0] {
		t.Fatalf("params %+v", p)
	}
	b.begin(p.Addresses) // its session started (Serve)
	for i := 0; i < 10; i++ {
		c.add(time.Minute)
		b.Renew("router", []string{g.ID})
	}
	if _, ok := b.Device(guest); !ok {
		t.Fatal("used, renewed pass ended")
	}
	if got := b.Renew("someone else", []string{g.ID}); len(got) != 0 {
		t.Fatal("another issuer renewed it")
	}
	c.add(2 * time.Minute)
	if _, ok := b.Device(guest); ok {
		t.Fatal("pass outlived its lease")
	}
	if _, ok := b.Params(dev); ok {
		t.Fatal("params of ended pass")
	}
}

func TestIssueRules(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := newBook(c)
	if _, err := b.Issue(router, routerParams, Request{Pin: "nope"}); err != ErrBadPin {
		t.Fatalf("bad pin: %v", err)
	}
	if _, err := b.Issue(router, routerParams, Request{Pin: pin(t), MambaKey: "nope"}); err != ErrBadMamba {
		t.Fatalf("bad mamba: %v", err)
	}
	if _, err := b.Issue(router, routerParams, Request{Pin: router.Pin}); err != ErrKeyInUse {
		t.Fatalf("own pin: %v", err)
	}
	guest := pin(t)
	g1, err := b.Issue(router, routerParams, Request{Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	other := auth.Device{Name: "other", Pin: pin(t)}
	if _, err := b.Issue(other, routerParams, Request{Pin: guest}); err != ErrKeyInUse {
		t.Fatalf("other issuer, same guest: %v", err)
	}
	g2, err := b.Issue(router, routerParams, Request{Pin: guest})
	if err != nil || g2.ID == g1.ID {
		t.Fatalf("reissue: %v", err)
	}
	if len(b.List("router")) != 1 {
		t.Fatal("reissue kept the old pass")
	}
	// /29: .1 server, .2 taken, .3-.6 free, .7 broadcast. g2 holds one.
	for i := 0; i < 3; i++ {
		if _, err := b.Issue(router, routerParams, Request{Pin: pin(t)}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := b.Issue(router, routerParams, Request{Pin: pin(t)}); err != ErrFull {
		t.Fatalf("full: %v", err)
	}
	if g, ok := b.Cancel("router", g2.ID); !ok || g.ID != g2.ID {
		t.Fatal("cancel")
	}
	if _, ok := b.Device(guest); ok {
		t.Fatal("cancelled pass still allowed")
	}
	if n := len(b.CancelIssuer("router")); n != 3 {
		t.Fatalf("CancelIssuer ended %d", n)
	}
}

func TestKeyTaken(t *testing.T) {
	fixed := pin(t)
	b := NewBook(Config{
		Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")},
		KeyTaken: func(p string, _ mamba.Key) bool { return p == fixed },
	})
	if _, err := b.Issue(router, routerParams, Request{Pin: fixed}); err != ErrKeyInUse {
		t.Fatalf("fixed device's pin: %v", err)
	}
}

func TestToken(t *testing.T) {
	knock, _ := auth.NewKnockKey()
	tok := Token{ID: "abc", ServerPin: pin(t), QUICAddr: "h:1", KnockKey: knock.String(), MambaAddr: "h:2", MambaKey: mambaPub(t), UseBy: 10}
	s := tok.String()
	if !strings.HasPrefix(s, TokenPrefix) {
		t.Fatal(s)
	}
	got, err := ParseToken(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "abc" || got.MambaAddr != "h:2" || got.Version != 1 {
		t.Fatalf("%+v", got)
	}
	if !got.Expired(time.Unix(10, 0)) || got.Expired(time.Unix(9, 0)) {
		t.Fatal("Expired")
	}
	// Cobra alone is a way to reach the server; it needs the Mamba key.
	if got, err := ParseToken(Token{ID: "a", ServerPin: tok.ServerPin, CobraAddr: "h:3", MambaKey: tok.MambaKey}.String()); err != nil || got.CobraAddr != "h:3" {
		t.Fatalf("cobra only: %+v %v", got, err)
	}
	for _, bad := range []string{"x", TokenPrefix + "!!", Token{ID: "a", ServerPin: "x", MambaAddr: "h:2"}.String(), Token{ID: "a", ServerPin: tok.ServerPin, QUICAddr: "h:1"}.String(),
		Token{ID: "a", ServerPin: tok.ServerPin, CobraAddr: "h:3"}.String()} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestHTTP runs the service with a fake caller table keyed by the
// loopback source address.
func TestHTTP(t *testing.T) {
	c := &clock{t: time.Now()}
	b := newBook(c)
	may := true
	var ended []string
	var mu sync.Mutex
	who := func(a netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
		if !a.IsLoopback() {
			return auth.Device{}, tunnel.Params{}, false, false
		}
		return router, routerParams, may, true
	}
	srv := httptest.NewServer(Handler(b, who, func(g Grant) { mu.Lock(); ended = append(ended, g.ID); mu.Unlock() }))
	defer srv.Close()
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	cl := &Client{Gateway: ap.Addr(), Port: int(ap.Port())}
	ctx := context.Background()

	guest := pin(t)
	is, err := cl.Issue(ctx, Request{Name: "phone", Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	if is.LeaseSeconds != 120 || len(is.Addresses) != 1 {
		t.Fatalf("%+v", is)
	}
	ren, err := cl.Renew(ctx, []string{is.ID, "gone"})
	if err != nil || len(ren) != 1 || ren[0] != is.ID {
		t.Fatalf("renew %v %v", ren, err)
	}
	// Asking again for the same guest replaces the pass and ends the old
	// session.
	is2, err := cl.Issue(ctx, Request{Name: "phone", Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Cancel(ctx, is2.ID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(ended) != 2 || ended[0] != is.ID || ended[1] != is2.ID {
		t.Fatalf("ended %v", ended)
	}
	mu.Unlock()

	may = false
	if _, err := cl.Issue(ctx, Request{Pin: pin(t)}); err == nil || !strings.Contains(err.Error(), "may not issue") {
		t.Fatalf("not an issuer: %v", err)
	}
	// Bad body.
	resp, err := http.Post(srv.URL+PathIssue, "application/json", strings.NewReader("{"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestListenOnAddress(t *testing.T) {
	s, err := Listen([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, freePort(t), http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type fakeSession struct {
	tunnel.Session
	p tunnel.Params
}

func (f fakeSession) Params() tunnel.Params { return f.p }

func TestPassGraceAfterSession(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := newBook(c)
	guest := pin(t)
	g, err := b.Issue(router, routerParams, Request{Name: "phone", Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := b.Device(guest)
	p, ok := b.Params(dev)
	if !ok {
		t.Fatal("first use refused")
	}
	var ended []string
	inside := make(chan struct{})
	release := make(chan struct{})
	serve := b.Serve(func(s tunnel.Session) error {
		// While live, a re-handshake (Mamba) may look the device up again.
		if _, ok := b.Params(dev); !ok {
			t.Error("lookup inside the live session refused")
		}
		close(inside)
		<-release
		return nil
	}, func(g Grant) { ended = append(ended, g.ID) })
	done := make(chan struct{})
	go func() { serve(fakeSession{p: p}); close(done) }()
	<-inside
	close(release)
	<-done
	// The session ended: the pass stays good for the grace time, so the
	// guest can connect again with the same keys.
	if len(ended) != 0 {
		t.Fatalf("ended at once: %v", ended)
	}
	c.add(DefaultGrace - time.Second)
	if _, ok := b.Params(dev); !ok {
		t.Fatal("a reconnect inside the grace time was refused")
	}
	// It connects again and stays: the grace time no longer counts.
	inside2 := make(chan struct{})
	release2 := make(chan struct{})
	serve2 := b.Serve(func(tunnel.Session) error { close(inside2); <-release2; return nil }, nil)
	done2 := make(chan struct{})
	go func() { serve2(fakeSession{p: p}); close(done2) }()
	<-inside2
	c.add(DefaultGrace + time.Second)
	b.Renew("router", []string{g.ID})
	if _, ok := b.Device(guest); !ok {
		t.Fatal("the pass ended while its second session ran")
	}
	close(release2)
	<-done2
	// Gone for longer than the grace time: the pass ends, and Sweep
	// reports it so the server can close what is left.
	c.add(DefaultGrace)
	b.Renew("router", []string{g.ID})
	if _, ok := b.Device(guest); ok {
		t.Fatal("pass outlived the grace time")
	}
	if _, ok := b.Params(dev); ok {
		t.Fatal("a session after the grace time was allowed")
	}
	if got := b.Sweep(); len(got) != 1 || got[0].ID != g.ID {
		t.Fatalf("sweep after the grace time: %v", got)
	}
	// A lookup whose setup failed before the session started (Viper
	// proxy setup, Boa params frame) does not use the pass up.
	b.Issue(router, routerParams, Request{Pin: guest})
	dev, _ = b.Device(guest)
	b.Params(dev)
	if _, ok := b.Params(dev); !ok {
		t.Fatal("a failed setup used the pass up")
	}
	// A fixed device's session passes through.
	called := false
	b.Serve(func(tunnel.Session) error { called = true; return nil }, nil)(fakeSession{p: routerParams})
	if !called {
		t.Fatal("fixed device not served")
	}
}

// Passes removed inside Issue (replaced) or Renew/List (expired) are
// still handed to Sweep, so their sessions get closed.
func TestSweepReportsDropped(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := newBook(c)
	guest, other := pin(t), pin(t)
	g1, _ := b.Issue(router, routerParams, Request{Pin: guest})
	g2, err := b.Issue(router, routerParams, Request{Pin: guest}) // replaces g1
	if err != nil || g2.ID == g1.ID {
		t.Fatal(err)
	}
	if got := b.Sweep(); len(got) != 1 || got[0].ID != g1.ID {
		t.Fatalf("replaced: %v", got)
	}
	g3, _ := b.Issue(router, routerParams, Request{Pin: other})
	c.add(3 * time.Minute) // g2 and g3 not renewed: expired
	b.Renew("router", []string{g3.ID})
	b.List("")
	got := b.Sweep()
	if len(got) != 2 {
		t.Fatalf("expired: %v", got)
	}
	if len(b.Sweep()) != 0 {
		t.Fatal("handed out twice")
	}
}

func TestLongName(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := newBook(c)
	name := strings.Repeat("a", 63) + "éé"
	g, err := b.Issue(router, routerParams, Request{Pin: pin(t), Name: name})
	if err != nil || !utf8.ValidString(g.Name) || len(g.Name) > 64 {
		t.Fatalf("%q %v", g.Name, err)
	}
}

func TestGateways(t *testing.T) {
	p := tunnel.Params{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.98.0.7/32")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.98.0.0/24")},
		DNS:       []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.98.0.53")},
	}
	got := fmt.Sprint(Gateways(p))
	if got != "[10.98.0.53 10.98.0.1]" {
		t.Fatalf("guesses %s", got)
	}
	p.Gateways = []netip.Addr{netip.MustParseAddr("10.98.0.254")}
	if got := fmt.Sprint(Gateways(p)); got != "[10.98.0.254 10.98.0.53 10.98.0.1]" {
		t.Fatalf("with gateway %s", got)
	}
}

// With no grace a pass ends with its session, at once.
func TestPassNoGrace(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := NewBook(Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}, Now: c.now, Grace: -1})
	guest := pin(t)
	g, err := b.Issue(router, routerParams, Request{Pin: guest})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := b.Device(guest)
	p, _ := b.Params(dev)
	var ended []string
	b.Serve(func(tunnel.Session) error { return nil }, func(g Grant) { ended = append(ended, g.ID) })(fakeSession{p: p})
	if len(ended) != 1 || ended[0] != g.ID {
		t.Fatalf("ended %v", ended)
	}
	if _, ok := b.Params(dev); ok {
		t.Fatal("second session allowed")
	}
}

// TestClientSkipsProxy checks that the default pass client talks to the
// gateway directly. Go's default transport would send a request to any
// non-loopback address through HTTP_PROXY: outside the tunnel, in
// plaintext, and answered by the proxy instead of the server. The proxy
// settings are read once per process, so the check runs in a child
// process with HTTP_PROXY set.
func TestClientSkipsProxy(t *testing.T) {
	if os.Getenv("SNAKEY_PASS_PROXY_CHILD") == "1" {
		gw := netip.MustParseAddrPort(os.Getenv("SNAKEY_PASS_GW"))
		cl := &Client{Gateway: gw.Addr(), Port: int(gw.Port())}
		if err := cl.Cancel(context.Background(), "x"); err != nil {
			t.Fatal(err)
		}
		return
	}
	// The gateway needs an address that is not loopback (loopback is
	// never proxied): any of this machine's own.
	var local netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				local = ip.Unmap()
				break
			}
		}
	}
	if !local.IsValid() {
		t.Skip("no non-loopback IPv4 address on this machine")
	}
	var proxied, direct atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.Write([]byte(`{}`))
	}))
	defer proxy.Close()
	ln, err := net.Listen("tcp", netip.AddrPortFrom(local, 0).String())
	if err != nil {
		t.Skipf("cannot listen on %s: %v", local, err)
	}
	gw := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		w.Write([]byte(`{}`))
	}))
	gw.Listener.Close()
	gw.Listener = ln
	gw.Start()
	defer gw.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestClientSkipsProxy$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		"SNAKEY_PASS_PROXY_CHILD=1",
		"SNAKEY_PASS_GW="+ln.Addr().String(),
		"HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL,
		"NO_PROXY=", "no_proxy=",
		// Go ignores HTTP_PROXY when this is set (CGI).
		"REQUEST_METHOD=",
	)
	out, err := cmd.CombinedOutput()
	if proxied.Load() != 0 {
		t.Fatalf("the request went through HTTP_PROXY (%d times)", proxied.Load())
	}
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if direct.Load() != 1 {
		t.Fatalf("gateway got %d requests", direct.Load())
	}
}

// TestClientRefusesRedirects checks that the pass client never follows a
// redirect: it talks only to the server's tunnel address, and a 307 or 308
// would send the request body (the guest's pin and Mamba key) on to any
// address, outside the tunnel and in plaintext.
func TestClientRefusesRedirects(t *testing.T) {
	var hits int32
	var mu sync.Mutex
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Write([]byte(`{"id":"x","renewed":["x"]}`))
	}))
	defer elsewhere.Close()
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, code)
		}))
		ap := netip.MustParseAddrPort(gw.Listener.Addr().String())
		for _, hc := range []*http.Client{nil, {Timeout: 5 * time.Second}} {
			cl := &Client{Gateway: ap.Addr(), Port: int(ap.Port()), HTTP: hc}
			if _, err := cl.Issue(context.Background(), Request{Name: "phone", Pin: "p"}); err == nil {
				t.Fatalf("%d: Issue followed a redirect", code)
			}
			if _, err := cl.Renew(context.Background(), []string{"x"}); err == nil {
				t.Fatalf("%d: Renew followed a redirect", code)
			}
			if hc != nil && hc.CheckRedirect != nil {
				t.Fatal("the caller's client was changed")
			}
		}
		gw.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("the redirect target got %d requests", hits)
	}
}
