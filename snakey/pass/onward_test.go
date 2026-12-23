package pass

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// link is a client's way to a service: it calls it as the device at from.
type link struct {
	h    http.Handler
	from string
	cut  bool
}

func (l *link) RoundTrip(r *http.Request) (*http.Response, error) {
	if l.cut {
		return nil, errors.New("cut")
	}
	w := httptest.NewRecorder()
	r.RemoteAddr = l.from + ":1000"
	l.h.ServeHTTP(w, r)
	return w.Result(), nil
}

// chain is device ─ a ─ b ─ c. Each server knows the one before it as
// 10.99.0.2, and may[i] says whether it lets that one issue passes.
type chain struct {
	may   [3]bool
	links [3]*link // to a, b, c
	s     [3]*Service
	why   [3]error // instead of the next server
	now   time.Time
	ended []string
}

func newChain() *chain {
	c := &chain{may: [3]bool{true, true, true}, now: time.Unix(1e9, 0)}
	asker := []string{"dev", "a", "b"}
	for i := 2; i >= 0; i-- {
		s := &Service{Name: string(rune('a' + i)), Kind: "server"}
		s.Book = NewBook(Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}, Now: func() time.Time { return c.now },
			Taken: func(a netip.Addr) bool {
				return a == netip.MustParseAddr("10.99.0.2") || a == netip.MustParseAddr("10.99.0.9")
			}})
		s.Ended = func(g Grant) { c.ended = append(c.ended, s.Name+g.Name) }
		s.Who = func(src netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
			switch src.String() {
			case "10.99.0.2":
				return auth.Device{Name: asker[i]}, tunnel.Params{}, c.may[i], true
			case "10.99.0.9":
				return auth.Device{Name: "other"}, tunnel.Params{}, true, true
			}
			return auth.Device{}, tunnel.Params{}, false, false
		}
		if i < 2 {
			on := c.links[i+1]
			s.Next = func(auth.Device) (*Onward, error) {
				if c.why[i] != nil {
					return nil, c.why[i]
				}
				return &Onward{Name: "next", Client: &Client{Gateway: netip.MustParseAddr("10.99.0.1"), HTTP: &http.Client{Transport: on}},
					Token: Token{ServerPin: pinN(i + 1), WSURL: "wss://" + string(rune('a'+i+1)), MambaAddr: "m:1", MambaKey: keyN(1)},
					Rule:  hop.Rule{Own: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24"), netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(i), 0}), 24)}}}, nil
			}
		}
		c.s[i] = s
		c.links[i] = &link{h: s.Handler(), from: "10.99.0.2"}
	}
	return c
}

func (c *chain) client() *Client {
	return &Client{Gateway: netip.MustParseAddr("10.99.0.1"), HTTP: &http.Client{Transport: c.links[0]}}
}

var pins, keys = map[int]string{}, map[int]string{}

func pinN(n int) string {
	if pins[n] == "" {
		_, _, pins[n], _ = auth.GenerateIdentity("x")
	}
	return pins[n]
}

func keyN(n int) string {
	if keys[n] == "" {
		_, pub, _ := mamba.GenerateKey()
		keys[n] = pub.String()
	}
	return keys[n]
}

func held(s *Service) int { return len(s.Book.List("")) }

func TestOnward(t *testing.T) {
	c := newChain()
	cl, ctx := c.client(), t.Context()
	req := Request{Name: "phone", Pin: pinN(10), MambaKey: keyN(10), Hops: MaxHops, NotHere: true}
	is, err := cl.Issue(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseToken(is.Token)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ServerPin != pinN(2) || tok.WSURL != "wss://c" || tok.ID != is.ID || tok.Version != 2 || len(tok.Through) != 2 || tok.Grace != 30 {
		t.Errorf("token %+v", tok)
	}
	// What a skipped server has itself is not sent to the last one.
	for a, want := range map[string]bool{"1.1.1.1": true, "192.168.0.5": false, "192.168.1.5": false, "192.168.2.5": true, "10.99.0.1": false} {
		if tok.Carries(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
	if held(c.s[0]) != 0 || held(c.s[1]) != 0 || held(c.s[2]) != 1 {
		t.Error("the pass is not at the last server alone")
	}

	// Renewals reach it; the lease does not run out.
	for range 5 {
		c.now = c.now.Add(time.Minute)
		if ids, err := cl.Renew(ctx, []string{is.ID, "nothing"}); err != nil || !slices.Equal(ids, []string{is.ID}) {
			t.Fatalf("renewed %v, %v", ids, err)
		}
		c.s[2].Book.byID[is.ID].Used, c.s[2].Book.byID[is.ID].Live = true, true
	}
	// Nobody else can renew, cancel or replace it.
	other := &Client{Gateway: cl.Gateway, HTTP: &http.Client{Transport: &link{h: c.links[0].h, from: "10.99.0.9"}}}
	if ids, _ := other.Renew(ctx, []string{is.ID}); len(ids) != 0 {
		t.Error("another device renewed it")
	}
	other.Cancel(ctx, is.ID)
	if _, err := other.Issue(ctx, req); err == nil {
		t.Error("another device replaced it")
	}
	odd := req
	odd.Pin, odd.MambaKey = pinN(11), odd.MambaKey+"\n"
	if _, err := other.Issue(ctx, odd); err == nil {
		t.Error("another device took its Mamba key")
	}
	// A missed round is no end, a missed lease is.
	c.links[2].cut = true
	c.now = c.now.Add(time.Minute)
	if ids, _ := cl.Renew(ctx, []string{is.ID}); len(ids) != 1 {
		t.Error("ended at the first missed round")
	}
	c.now = c.now.Add(2 * time.Minute)
	if ids, _ := cl.Renew(ctx, []string{is.ID}); len(ids) != 0 {
		t.Error("goes on without the server it is for")
	}
	c.links[2].cut = false

	// The same guest again: one pass, and cancelling reaches it.
	first, _ := cl.Issue(ctx, req)
	is, err = cl.Issue(ctx, req)
	if err != nil || first.ID == is.ID || held(c.s[2]) != 1 || len(c.s[0].passes) != 1 {
		t.Errorf("%v; %d passes, %d remembered", err, held(c.s[2]), len(c.s[0].passes))
	}
	cl.Cancel(ctx, is.ID)
	for i := 0; held(c.s[2]) != 0; i++ {
		if i == 200 {
			t.Fatal("not cancelled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Without a Mamba key, no Mamba.
	req.MambaKey = ""
	is, _ = cl.Issue(ctx, req)
	if tok, err := ParseToken(is.Token); err != nil || tok.MambaAddr != "" || tok.MambaKey != "" {
		t.Errorf("%v %+v", err, tok)
	}
}

func TestOnwardRefused(t *testing.T) {
	ctx := context.Background()
	req := Request{Name: "phone", Pin: pinN(10), Hops: MaxHops, NotHere: true}
	where := func(c *chain, req Request) (string, Why) {
		is, err := c.client().Issue(ctx, req)
		if err != nil {
			var no *Refusal
			if !errors.As(err, &no) {
				t.Fatal(err)
			}
			return "", no.End
		}
		for i, s := range c.s {
			if held(s) == 1 {
				return string(rune('a' + i)), is.End
			}
		}
		t.Fatal("no pass anywhere")
		return "", ""
	}
	for _, x := range []struct {
		name string
		set  func(*chain, *Request)
		at   string
		why  Why
	}{
		{"all", func(*chain, *Request) {}, "c", WhyLast},
		{"c refuses b", func(c *chain, _ *Request) { c.may[2] = false }, "b", WhyRefused},
		{"b refuses a", func(c *chain, _ *Request) { c.may[1] = false }, "", WhyRefused},
		{"b refuses a, a will do", func(c *chain, r *Request) { c.may[1], r.NotHere = false, false }, "a", WhyRefused},
		{"a refuses", func(c *chain, _ *Request) { c.may[0] = false }, "", ""},
		{"one hop", func(_ *chain, r *Request) { r.Hops = 1 }, "b", ""},
		{"an older caller", func(_ *chain, r *Request) { r.Hops, r.NotHere = 0, false }, "a", ""},
		{"no session with c", func(c *chain, _ *Request) { c.why[1] = WhyDown }, "b", WhyDown},
		{"b is gone", func(c *chain, _ *Request) { c.links[1].cut = true }, "", WhyUnknown},
		{"mixed", func(c *chain, _ *Request) { c.why[0] = WhyMixed }, "", WhyMixed},
	} {
		c, r := newChain(), req
		x.set(c, &r)
		if at, why := where(c, r); at != x.at || why != x.why {
			t.Errorf("%s: a pass at %q, %q", x.name, at, why)
		}
	}
	// An older next server answers without a token, for itself.
	c := newChain()
	c.links[1].h = Handler(c.s[1].Book, c.s[1].Who, nil)
	if is, err := c.client().Issue(ctx, req); err != nil || held(c.s[1]) != 1 {
		t.Error(err)
	} else if tok, err := ParseToken(is.Token); err != nil || tok.WSURL != "wss://b" || len(tok.Through) != 1 {
		t.Errorf("%v %+v", err, tok)
	}
	// What a serves itself changes: the token is out of date.
	is, _ := c.client().Issue(ctx, req)
	before := c.s[0].Next
	c.s[0].Next = func(d auth.Device) (*Onward, error) {
		o, err := before(d)
		o.Rule.Own = append(o.Rule.Own, netip.MustParsePrefix("172.20.0.0/16"))
		return o, err
	}
	if ids, _ := c.client().Renew(ctx, []string{is.ID}); len(ids) != 0 {
		t.Error("a pass goes on with a token that is out of date")
	}
	c.s[0].Next = before
	// The way changes: the pass there ends.
	is, _ = c.client().Issue(ctx, req)
	c.why[0] = WhyLast
	if ids, _ := c.client().Renew(ctx, []string{is.ID}); len(ids) != 0 {
		t.Error("the pass outlives the way it is for")
	}
}

// A device holds only so many passes that go on, however fast it asks, and a
// request that got none does not count.
func TestMaxOnward(t *testing.T) {
	c := newChain()
	c.s[0].MaxOnward = 2
	ask := func(n int) error {
		_, err := c.client().Issue(t.Context(), Request{Name: "x", Pin: pinN(n), Hops: 8, NotHere: true})
		return err
	}
	c.links[1].cut = true
	for range 4 {
		if ask(20) == nil {
			t.Fatal("a pass without the next server")
		}
	}
	c.links[1].cut = false
	for n := range 6 {
		pinN(20 + n) // the map is not for several at once
	}
	var wg sync.WaitGroup
	for n := range 6 {
		wg.Go(func() { ask(20 + n) })
	}
	wg.Wait()
	if n := len(c.s[0].passes); n == 0 || n > 2 || len(c.s[0].asking) != 0 {
		t.Errorf("%d passes, asking %v", n, c.s[0].asking)
	}
	for n := range 6 {
		ask(20 + n)
	}
	if n := len(c.s[0].passes); n != 2 {
		t.Errorf("%d passes", n)
	}
}

func TestPathNamesAreClean(t *testing.T) {
	c := newChain()
	c.s[2].Name = "c\x1b[2J\n" + string(make([]byte, 100))
	if path, err := c.client().Path(t.Context(), MaxHops); err != nil || path[2].Name != "c[2J" {
		t.Errorf("%v %+v", err, path)
	}
}

func TestPath(t *testing.T) {
	c := newChain()
	c.may[2] = false
	path, err := c.client().Path(t.Context(), MaxHops)
	want := []PathHop{{Name: "a", Kind: "server", Asker: "dev", Passes: true}, {Name: "b", Kind: "server", Asker: "a", Passes: true}, {Name: "c", Kind: "server", Asker: "b", End: WhyLast}}
	if err != nil || !slices.Equal(path, want) || Reach(path) != 1 {
		t.Errorf("%v %+v, reach %d", err, path, Reach(path))
	}
	if path, _ := c.client().Path(t.Context(), 1); len(path) != 2 || path[1].End != WhyFar {
		t.Errorf("one hop: %+v", path)
	}
	c = newChain()
	c.may[0] = false // may still ask
	c.links[1].cut = true
	path, err = c.client().Path(t.Context(), MaxHops)
	if err != nil || len(path) != 1 || path[0].End != WhyUnknown || path[0].Passes || Reach(path) != 0 {
		t.Errorf("%v %+v", err, path)
	}
	c.links[0].from = "10.99.0.77"
	if _, err := c.client().Path(t.Context(), MaxHops); err == nil {
		t.Error("answered a stranger")
	}
}

// Reach says what a pass request really gets.
func TestReach(t *testing.T) {
	for n := range 8 {
		c := newChain()
		for i := range c.may {
			c.may[i] = n>>i&1 == 1
		}
		path, err := c.client().Path(t.Context(), MaxHops)
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		if is, err := c.client().Issue(t.Context(), Request{Name: "phone", Pin: pinN(10), Hops: MaxHops, NotHere: true}); err == nil {
			tok, err := ParseToken(is.Token)
			if err != nil {
				t.Fatal(err)
			}
			got = len(tok.Through)
		}
		if Reach(path) != got {
			t.Errorf("may %v: a pass skips %d servers, Reach says %d", c.may, got, Reach(path))
		}
	}
}
