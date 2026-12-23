package pass

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// MaxHops is how many servers further on a request can go.
const MaxHops = 8

// Service is a server's pass service. In a chain of servers (package hop)
// it also gets passes for the servers further on:
//
//	device ──▶ server A ──▶ server B ──▶ server C
//
// The device asks A for a pass with Request.Hops. A asks B with its own
// session there, B asks C, and C books the pass for the device's keys. B
// makes the token for C, because B knows how to reach it, and A hands it on
// to the device, which then has a session with C and skips A and B. Each
// server needs the right to issue passes at the next one (may_issue), as
// the device needs it at A. Where a server says no, the pass is for the one
// before it.
//
// Renewals and cancellations take the same way. A pass that is not renewed,
// whatever the reason, ends with its lease at the server it is for.
type Service struct {
	Book *Book
	Who  Caller
	// Ended is called with each pass that a request cancels or replaces;
	// see Handler.
	Ended func(Grant)

	// Next returns this server's way to the server that dev's traffic
	// goes on to. The error, if it is a Why, tells the reason there is
	// none. Nil means that this server passes nothing on.
	Next func(dev auth.Device) (*Onward, error)
	// Name and Kind ("server" or "router") describe this server to its
	// devices (Client.Path).
	Name, Kind string
	// MaxOnward is how many passes for servers further on one device may
	// hold here; 0 means as many as the book gives one device. They all
	// count as this server's own at the next one, which has a limit too.
	MaxOnward int

	mu     sync.Mutex
	asking map[string]int // passes being asked for, by device
	passes map[string]*onwardPass
	paths  map[string]*pathSeen
}

// Onward is a server's way to its next one.
type Onward struct {
	// Name tells the ways of one server apart.
	Name string
	// Client asks the next server's pass service. Its HTTP client must
	// go through the session with that server.
	Client *Client
	// Token says how to reach the next server; the pass's own fields
	// (ID, UseBy, Grace) are filled in.
	Token Token
	// Rule says what goes there.
	Rule hop.Rule
}

// onwardPass is a pass at a server further on that this one renews.
type onwardPass struct {
	issuer string
	pin    string
	mamba  mamba.Key
	way    string
	rule   hop.Rule // as the guest was told
	client *Client
	// renewed is when the server it is for last confirmed it.
	renewed time.Time
}

// Why says why a chain ends for passes, or for what is known of it.
type Why string

const (
	WhyLast    Why = "last"    // the server passes nothing on
	WhyDown    Why = "down"    // it has no connection to its next server
	WhyRefused Why = "refused" // the next server gives this one no passes
	WhyUnknown Why = "unknown" // the next server does not say (an older one)
	WhyMixed   Why = "mixed"   // the device's traffic goes several ways
	WhyOther   Why = "other"   // the next step is a tunnel of another kind
	WhyFar     Why = "far"     // more than MaxHops servers
	WhyFull    Why = "full"    // too many passes, or no free address
)

func (w Why) Error() string { return "pass: " + w.String() }

// String is a sentence for people.
func (w Why) String() string {
	switch w {
	case WhyLast:
		return "this server passes nothing on"
	case WhyDown:
		return "there is no connection to the next server"
	case WhyRefused:
		return "the next server does not let this one hand out passes"
	case WhyUnknown:
		return "the next server does not answer; it may be an older version"
	case WhyMixed:
		return "traffic goes several ways from here"
	case WhyOther:
		return "from here on it is a tunnel of another kind"
	case WhyFar:
		return "the chain is too long"
	case WhyFull:
		return "the next server has no room for another pass"
	}
	return string(w)
}

// PathHop is one server on the way of a device's traffic.
type PathHop struct {
	Name string `json:"name,omitempty"`
	Kind string `json:"kind,omitempty"`
	// Asker is what this server calls the device or server before it, and
	// Passes whether that one may get passes here: without, nobody can go
	// straight to this server or, past it, to one after it.
	Asker  string `json:"asker,omitempty"`
	Passes bool   `json:"passes"`
	// End is why the list ends here, on its last entry.
	End Why `json:"end,omitempty"`
}

// Reach returns which server of path a device's direct session can be with
// at most, by its place there: it skips that many servers. Each server on
// the way there and that one itself must give passes to the one before it.
// 0: no server can be skipped.
func Reach(path []PathHop) int {
	n := 0
	for n < len(path) && path[n].Passes {
		n++
	}
	return max(n-1, 0)
}

// clean makes a server's words fit to show: one short line without control
// characters.
func (h PathHop) clean() PathHop {
	line := func(s string) string {
		s = strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, s)
		if r := []rune(s); len(r) > 64 {
			s = string(r[:64])
		}
		return s
	}
	h.Name, h.Kind, h.Asker, h.End = line(h.Name), line(h.Kind), line(h.Asker), Why(line(string(h.End)))
	return h
}

type pathBody struct {
	Hops int `json:"hops"`
}

type pathAnswer struct {
	Path []PathHop `json:"path"`
}

// pathSeen keeps what the next server said for a moment: every device asks
// for it, and the answer is the same.
type pathSeen struct {
	mu   sync.Mutex
	at   time.Time
	path []PathHop
	end  Why
}

const pathFresh = 5 * time.Second

// timeFor is how long a server waits for its next one. Each one waits less
// than the one before it, so an answer still gets back.
func timeFor(hops int) time.Duration {
	return 500*time.Millisecond + time.Duration(hops)*750*time.Millisecond
}

// way returns the way on for dev, or why there is none.
func (s *Service) way(dev auth.Device) (*Onward, Why) {
	if s.Next == nil {
		return nil, WhyLast
	}
	o, err := s.Next(dev)
	if err != nil {
		var w Why
		if errors.As(err, &w) {
			return nil, w
		}
		return nil, WhyDown
	}
	return o, ""
}

func whyOf(err error) Why {
	var r *Refusal
	if !errors.As(err, &r) {
		return WhyUnknown
	}
	switch r.Status {
	case http.StatusForbidden:
		return WhyRefused
	case http.StatusServiceUnavailable:
		return WhyFull
	case http.StatusConflict:
		return WhyRefused
	}
	return WhyUnknown
}

// issueOnward gets a pass from a server further on. A Why means there is
// none.
func (s *Service) issueOnward(ctx context.Context, dev auth.Device, req Request) (Issued, Why) {
	if req.Hops <= 0 {
		return Issued{}, WhyFar
	}
	if !auth.ValidPin(req.Pin) {
		return Issued{}, WhyRefused // the book says what is wrong
	}
	var mk mamba.Key
	if req.MambaKey != "" {
		k, err := mamba.ParseKey(req.MambaKey)
		if err != nil {
			return Issued{}, WhyRefused
		}
		mk, req.MambaKey = k, k.String()
	}
	hops := min(req.Hops, MaxHops)
	o, why := s.way(dev)
	if why != "" {
		return Issued{}, why
	}
	if why := s.mayPass(dev, req.Pin, mk); why != "" {
		return Issued{}, why
	}
	defer func() { // it counts as a pass by now, or there is none
		s.mu.Lock()
		if s.asking[dev.Name]--; s.asking[dev.Name] <= 0 {
			delete(s.asking, dev.Name)
		}
		s.mu.Unlock()
	}()
	// A caller that hangs up must not leave a pass there that nobody counts.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeFor(hops))
	defer cancel()
	ask := req
	ask.Hops, ask.NotHere = hops-1, false
	is, err := o.Client.Issue(ctx, ask)
	if err != nil {
		return Issued{}, whyOf(err)
	}
	// These come from servers further on.
	is.LeaseSeconds = min(max(is.LeaseSeconds, 30), 600)
	is.GraceSeconds = min(max(is.GraceSeconds, 0), 300)
	t := o.Token
	if is.Token != "" {
		if t, err = ParseToken(is.Token); err != nil {
			s.giveBack(o.Client, is.ID)
			return Issued{}, WhyUnknown
		}
	} else {
		t.UseBy = is.UseBy.Unix()
		if req.MambaKey == "" {
			t.MambaAddr, t.CobraAddr, t.MambaKey = "", "", ""
		}
	}
	t.ID, t.Grace = is.ID, is.GraceSeconds
	t.Through = append([]hop.Rule{o.Rule}, t.Through...)
	is.Token = t.String()
	if _, err := ParseToken(is.Token); err != nil || len(is.ID) < 16 {
		// For example, a way there that a token cannot say (Krait).
		s.giveBack(o.Client, is.ID)
		return Issued{}, WhyUnknown
	}
	s.keep(dev, req.Pin, mk, o, is.ID)
	return is, ""
}

// mayPass is what Book.Issue checks, for passes that go on. If it says yes,
// the pass counts in s.asking.
func (s *Service) mayPass(dev auth.Device, pin string, mk mamba.Key) Why {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, now := s.asking[dev.Name], s.Book.cfg.Now()
	for id, p := range s.passes {
		switch {
		case now.Sub(p.renewed) > s.Book.Lease():
			delete(s.passes, id)
		case p.issuer == dev.Name:
			if p.pin != pin {
				n++
			}
		case p.pin == pin || p.mamba != mamba.Key{} && p.mamba == mk:
			return WhyRefused // another device's guest
		}
	}
	if n >= cmp.Or(s.MaxOnward, s.Book.cfg.MaxPerIssuer) {
		return WhyFull
	}
	if s.asking == nil {
		s.asking = map[string]int{}
	}
	s.asking[dev.Name]++
	return ""
}

// keep remembers a pass that went on, in place of any other that this
// guest had.
func (s *Service) keep(dev auth.Device, pin string, mk mamba.Key, o *Onward, id string) {
	s.mu.Lock()
	for old, p := range s.passes {
		if p.issuer == dev.Name && p.pin == pin {
			delete(s.passes, old)
			if p.way != o.Name {
				// Its server does not know that it was replaced.
				s.giveBack(p.client, old)
			}
		}
	}
	if s.passes == nil {
		s.passes = map[string]*onwardPass{}
	}
	s.passes[id] = &onwardPass{issuer: dev.Name, pin: pin, mamba: mk, way: o.Name, rule: o.Rule, client: o.Client, renewed: s.Book.cfg.Now()}
	s.mu.Unlock()
	for _, g := range s.Book.List(dev.Name) {
		if g.Pin != pin {
			continue
		}
		if g, ok := s.Book.Cancel(dev.Name, g.ID); ok && s.Ended != nil {
			s.Ended(g)
		}
	}
}

// giveBack cancels a pass at the next server, in the background.
func (s *Service) giveBack(c *Client, id string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeFor(MaxHops))
		defer cancel()
		c.Cancel(ctx, id)
	}()
}

// renewOnward renews those of a device's passes that are for servers
// further on, and returns the ones that go on living.
func (s *Service) renewOnward(ctx context.Context, dev auth.Device, ids []string) (alive []string) {
	type batch struct {
		c   *Client
		ids []string
	}
	asks := map[string]*batch{}
	s.mu.Lock()
	for _, id := range ids {
		if p := s.passes[id]; p != nil && p.issuer == dev.Name {
			b := asks[p.way]
			if b == nil {
				b = &batch{c: p.client}
				asks[p.way] = b
			}
			if !slices.Contains(b.ids, id) {
				b.ids = append(b.ids, id)
			}
		}
	}
	s.mu.Unlock()
	if len(asks) == 0 {
		return nil
	}
	o, why := s.way(dev)
	for way, b := range asks {
		if why != WhyDown && (why != "" || o.Name != way) {
			// The device's traffic goes another way now, so must this.
			s.mu.Lock()
			for _, id := range b.ids {
				delete(s.passes, id)
				s.giveBack(b.c, id)
			}
			s.mu.Unlock()
			continue
		}
		var ok []string
		err := error(why)
		if why == "" {
			rctx, cancel := context.WithTimeout(ctx, timeFor(MaxHops))
			ok, err = b.c.Renew(rctx, b.ids)
			cancel()
		}
		now := s.Book.cfg.Now()
		var no *Refusal
		s.mu.Lock()
		for _, id := range b.ids {
			p := s.passes[id]
			switch {
			case p == nil:
			case why == "" && !p.rule.Equal(o.Rule):
				// What goes past this server changed: the guest needs
				// a new token.
				delete(s.passes, id)
				s.giveBack(b.c, id)
			case slices.Contains(ok, id):
				p.renewed = now
				alive = append(alive, id)
			case err != nil && !errors.As(err, &no) && now.Sub(p.renewed) < s.Book.Lease():
				// No answer: the lease covers a missed round or two.
				alive = append(alive, id)
			default:
				delete(s.passes, id)
			}
		}
		s.mu.Unlock()
	}
	return alive
}

func (s *Service) cancelOnward(dev auth.Device, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.passes[id]; p != nil && p.issuer == dev.Name {
		delete(s.passes, id)
		s.giveBack(p.client, id)
	}
}

// path is this server and those further on, as dev sees them.
func (s *Service) path(ctx context.Context, dev auth.Device, may bool, hops int) []PathHop {
	me := PathHop{Name: s.Name, Kind: s.Kind, Asker: dev.Name, Passes: may}
	o, why := s.way(dev)
	if why == "" && hops <= 0 {
		why = WhyFar
	}
	if why != "" {
		me.End = why
		return []PathHop{me}
	}
	more, why := s.pathOnward(ctx, o, min(hops, MaxHops)-1)
	me.End = why
	return append([]PathHop{me}, more...)
}

func (s *Service) pathOnward(ctx context.Context, o *Onward, hops int) ([]PathHop, Why) {
	s.mu.Lock()
	if s.paths == nil {
		s.paths = map[string]*pathSeen{}
	}
	key := o.Name + "\x00" + strconv.Itoa(hops)
	c := s.paths[key]
	if c == nil {
		c = &pathSeen{}
		s.paths[key] = c
	}
	s.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) < pathFresh {
		return c.path, c.end
	}
	// Others wait for the answer too, so it does not end with this caller.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeFor(hops+1))
	defer cancel()
	path, err := o.Client.Path(ctx, hops)
	if len(path) > hops+1 {
		path = path[:hops+1]
	}
	c.path, c.end = path, ""
	if err != nil || len(path) == 0 {
		c.path, c.end = nil, WhyUnknown
	}
	c.at = time.Now()
	return c.path, c.end
}
