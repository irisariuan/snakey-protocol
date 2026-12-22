package krait

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Config is what a Krait server needs besides the shared tunnel.Endpoint.
type Config struct {
	// Meet is the meeting point's URL.
	Meet string
	// STUN are the servers asked for this server's public address,
	// host:port. Empty means DefaultSTUN.
	STUN []string
	// Listen is the UDP address to use. Empty means any free port.
	Listen string
	// Key is the server's Mamba private key.
	Key mamba.Key
	// Device, NoOffload and Passthrough are as in mamba.Config.
	Device      func(pub mamba.Key) (auth.Device, bool)
	NoOffload   bool
	Passthrough bool
	// Control, if set, is called for every socket the server opens, UDP
	// and TCP, as net.ListenConfig.Control.
	Control func(network, address string, c syscall.RawConn) error
	// Lookup, if set, replaces the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

const (
	// checksFor is how long a server goes on checking after its answer.
	checksFor = 8 * time.Second
	// answerIn is how long making and sending an answer may take.
	answerIn = 8 * time.Second
	// maxOffers is how many offers are answered at once, maxChecks how
	// many devices are checked at once.
	maxOffers = 16
	maxChecks = 256
	// clockOff is how far a device's clock may be from the server's. It
	// bounds how old a recorded offer can be after a restart, when the
	// server no longer knows which it has seen; and how long a device
	// whose clock was ahead stays locked out.
	clockOff = time.Hour
	// stunKeep is how long the STUN servers' addresses are kept.
	stunKeep = 5 * time.Minute
	// stunRetry is how long until the next try if one was not found, and
	// stunWait how long an attempt waits for the lookup.
	stunRetry = 30 * time.Second
	stunWait  = time.Second
	// pingEvery keeps the connection to the meeting point open, and
	// notices when it is gone.
	pingEvery = 30 * time.Second
	pingWait  = 10 * time.Second
	// recheckWait is how long the meeting point has to answer after
	// Recheck.
	recheckWait = 3 * time.Second
	// retryMost is the longest wait before the meeting point is tried
	// again.
	retryMost = 20 * time.Second
)

// Server is a Krait server.
type Server struct {
	cfg  Config
	ep   *tunnel.Endpoint
	me   noise.DHKey
	room string
	ms   *mamba.Server
	out  outside
	ask  asker

	online  atomic.Bool
	recheck chan struct{}   // holds one: Recheck was called
	ctx     context.Context // until Close
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	slots   chan struct{}

	stunMu   sync.Mutex
	stun     []netip.AddrPort
	stunNext time.Time     // when to look them up again
	stunBusy chan struct{} // a lookup is running; closed when done

	mu sync.Mutex
	// checks holds each device's running attempt, lastTime the time of
	// its newest offer.
	checks   map[mamba.Key]*attempt
	lastTime map[mamba.Key]int64
}

type attempt struct {
	key    mamba.Key
	theirs []netip.AddrPort // the device's addresses
	c      *checker
	ctx    context.Context
	cancel context.CancelFunc
}

// Listen starts a Krait server: it waits at the meeting point until Close,
// connecting again whenever the connection breaks.
func Listen(cfg Config, ep *tunnel.Endpoint) (*Server, error) {
	s, err := listenServer(cfg, ep)
	if err != nil {
		return nil, fmt.Errorf("krait: %w", err)
	}
	return s, nil
}

func listenServer(cfg Config, ep *tunnel.Endpoint) (*Server, error) {
	if cfg.Device == nil {
		return nil, errors.New("no device lookup")
	}
	me, err := dhKey(cfg.Key)
	if err != nil {
		return nil, err
	}
	if cfg.STUN, err = stunOrDefault(cfg.STUN); err != nil {
		return nil, err
	}
	room, err := roomURL(cfg.Meet, Room(cfg.Key))
	if err != nil {
		return nil, err
	}
	if cfg.Listen == "" {
		cfg.Listen = ":0"
	}
	// The dialer only looks names up here (it remembers the last answer
	// for when the resolver is away).
	d := &tunnel.Dialer{Lookup: cfg.Lookup}
	s := &Server{
		cfg: cfg, ep: ep, me: me, room: room,
		out:      outside{d.Resolve, func(netip.Addr) error { return nil }, cfg.Control},
		slots:    make(chan struct{}, maxOffers),
		recheck:  make(chan struct{}, 1),
		checks:   map[mamba.Key]*attempt{},
		lastTime: map[mamba.Key]int64{},
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.ms, err = mamba.Listen(cfg.Listen, mamba.Config{
		Key: cfg.Key, Device: cfg.Device, NoOffload: cfg.NoOffload, Passthrough: cfg.Passthrough,
		Control: cfg.Control, Transport: "krait", Stray: s.stray,
	}, ep)
	if err != nil {
		s.cancel()
		return nil, err
	}
	s.wg.Go(func() { s.wait(s.ctx) })
	return s, nil
}

// Room is the room the server waits in.
func (s *Server) Room() string { return Room(s.cfg.Key) }

// Online reports whether the server is at the meeting point now, so that
// devices can find it.
func (s *Server) Online() bool { return s.online.Load() }

// Recheck looks at once whether the connection to the meeting point still
// works, and connects again if not. For after a sleep, or when a network
// is back: the server notices by itself, but only after a while. Sessions
// go on.
func (s *Server) Recheck() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}

// Addrs are the addresses of the server's UDP sockets.
func (s *Server) Addrs() []netip.AddrPort { return s.ms.Addrs() }

// Close ends the server and its sessions.
func (s *Server) Close() error {
	s.cancel()
	err := s.ms.Close()
	s.wg.Wait()
	return err
}

// stray takes the STUN messages that arrive on the Mamba socket.
func (s *Server) stray(pkt []byte, from netip.AddrPort, reply func([]byte)) bool {
	if !isSTUN(pkt) {
		return false
	}
	m, ok := parseSTUN(pkt)
	if !ok || s.ask.handle(m, from) {
		return true
	}
	var c *checker
	s.mu.Lock()
	for _, a := range s.checks {
		if a.c.owns(m, from) {
			c = a.c
			break
		}
	}
	s.mu.Unlock()
	if c != nil {
		c.handle(m, from, reply)
	}
	return true // STUN is never Mamba; strangers get no answer
}

// wait keeps the server at the meeting point.
func (s *Server) wait(ctx context.Context) {
	log := s.ep.Logger()
	hc := s.out.client()
	defer hc.CloseIdleConnections()
	wait := time.Second
	said := ""
	for {
		start := time.Now()
		err := s.attend(ctx, hc)
		s.online.Store(false)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			wait, said = time.Second, ""
		}
		if msg := err.Error(); msg != said { // not the same line every minute
			log.Warn("krait: not at the meeting point; trying again", "err", err)
			said = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-s.recheck:
			wait = time.Second
			continue
		case <-time.After(wait/2 + rand.N(wait)):
		}
		wait = min(2*wait, retryMost)
	}
}

// attend connects to the meeting point and answers offers until the
// connection breaks.
func (s *Server) attend(ctx context.Context, hc *http.Client) error {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	ws, rsp, err := websocket.Dial(dctx, s.room, &websocket.DialOptions{
		HTTPClient:      hc,
		HTTPHeader:      http.Header{"Authorization": {"Bearer " + roomSecret(s.cfg.Key).String()}},
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		if rsp != nil {
			return fmt.Errorf("the meeting point answered %d", rsp.StatusCode)
		}
		return withoutURL(err)
	}
	// Attempts already answered go on if this connection breaks.
	server := ctx
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	defer ws.CloseNow()
	ws.SetReadLimit(meet.IDSize + meet.MaxMessage)
	s.online.Store(true)
	s.ep.Logger().Info("krait: waiting at the meeting point")
	s.wg.Go(func() { s.stunServers(ctx) }) // so that the first device need not wait for it
	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			limit := pingWait
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-s.recheck:
				limit = recheckWait
			}
			pctx, pcancel := context.WithTimeout(ctx, limit)
			err := ws.Ping(pctx)
			pcancel()
			if err != nil {
				cancel()
				return
			}
		}
	}()
	for {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageBinary || len(b) < meet.IDSize {
			continue
		}
		// Every message gets an answer, if only an empty one ("no"):
		// one left open would hold a place at the meeting point, of
		// which there are few, and anyone may send one.
		say := func(answer []byte) error {
			// With a limit of its own: a write cut short closes the
			// connection, for all devices.
			wctx, cancel := context.WithTimeout(server, 10*time.Second)
			defer cancel()
			return ws.Write(wctx, websocket.MessageBinary, append(b[:meet.IDSize:meet.IDSize], answer...))
		}
		select {
		case s.slots <- struct{}{}:
		default:
			say(nil)
			continue
		}
		s.wg.Go(func() {
			at := s.answer(server, b[meet.IDSize:], say)
			<-s.slots
			if at != nil {
				s.check(at)
			}
		})
	}
}

// stunServers returns the STUN servers' addresses. One lookup serves all
// attempts, now and then, and none waits long for it: without an answer the
// last known addresses are used, or none.
func (s *Server) stunServers(ctx context.Context) []netip.AddrPort {
	s.stunMu.Lock()
	if s.stunBusy == nil && time.Now().After(s.stunNext) {
		done := make(chan struct{})
		s.stunBusy = done
		s.wg.Go(func() {
			port4, port6 := s.ports()
			got, all := s.out.stunAddrs(s.ctx, s.cfg.STUN, port4 != 0, port6 != 0)
			s.stunMu.Lock()
			defer s.stunMu.Unlock()
			keep := stunKeep
			if !all {
				keep = stunRetry
			}
			if len(got) > 0 {
				s.stun = got
			}
			s.stunNext = time.Now().Add(keep)
			s.stunBusy = nil
			close(done)
		})
	}
	busy := s.stunBusy
	s.stunMu.Unlock()
	if busy != nil {
		select {
		case <-busy:
		case <-ctx.Done():
		case <-time.After(stunWait):
		}
	}
	s.stunMu.Lock()
	defer s.stunMu.Unlock()
	return s.stun
}

// ports are the server's UDP ports, 0 for an IP version it does not have.
func (s *Server) ports() (port4, port6 uint16) {
	for _, a := range s.ms.Addrs() {
		if a.Addr().Is4() {
			port4 = a.Port()
		} else {
			port6 = a.Port()
		}
	}
	return port4, port6
}

// reachable is nets, without those the server does not listen on.
func (s *Server) reachable(nets []netip.Prefix) []netip.Prefix {
	addrs := s.ms.Addrs()
	return slices.DeleteFunc(slices.Clone(nets), func(n netip.Prefix) bool {
		return !slices.ContainsFunc(addrs, func(a netip.AddrPort) bool {
			return a.Addr() == n.Addr() || a.Addr().IsUnspecified() && a.Addr().Is4() == n.Addr().Is4()
		})
	})
}

// answer handles one offer: it answers with the server's addresses. The
// attempt it returns is to be checked, which opens the way for the device;
// nil if the offer was refused.
func (s *Server) answer(server context.Context, msg []byte, say func([]byte) error) *attempt {
	hs, key, theirs, err := openOffer(s.me, msg)
	if err != nil {
		say(nil) // not from a device
		return nil
	}
	var p tunnel.Params
	dev, ok := s.cfg.Device(key)
	if ok {
		p, ok = s.ep.Params(dev)
	}
	if off := time.Since(time.Unix(0, theirs.Time)); ok && off.Abs() > clockOff {
		s.ep.Logger().Warn("krait: refused a device whose clock is wrong, or a copy of an old message", "device", dev.Name, "off", off.Round(time.Minute))
		ok = false
	}
	if !ok {
		say(nil)
		return nil
	}
	// Not a path inside the tunnel itself.
	skip := append([]netip.Addr{}, s.ep.Gateways...)
	for _, a := range p.Addresses {
		skip = append(skip, a.Addr().Unmap())
	}
	nets := localNets(skip, s.cfg.Control)
	mine := newCreds()
	at := &attempt{key: key, theirs: theirs.Candidates,
		c: newChecker(mine, theirs.creds, false, func(b []byte, to netip.AddrPort) { s.ms.WriteTo(b, to) }, usable(nets, skip))}
	at.ctx, at.cancel = context.WithCancel(server)

	s.mu.Lock()
	old := s.checks[key]
	if theirs.Time <= s.lastTime[key] || old == nil && len(s.checks) >= maxChecks {
		s.mu.Unlock()
		at.cancel()
		say(nil) // a copy of an old offer, or too many at once
		return nil
	}
	s.lastTime[key] = theirs.Time
	if old != nil {
		old.cancel()
	}
	s.checks[key] = at
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(at.ctx, answerIn)
	defer cancel()
	port4, port6 := s.ports()
	seen := s.ask.ask(ctx, s.stunServers(ctx), at.c.send)
	out, err := sealAnswer(hs, offer{creds: mine, Candidates: candidates(s.reachable(nets), port4, port6, seen)})
	if err != nil || ctx.Err() != nil {
		say(nil) // the device made a newer offer, most likely
		s.drop(at)
		return nil
	}
	if err := say(out); err != nil {
		s.drop(at)
		return nil
	}
	s.ep.Logger().Debug("krait: a device is looking for a path", "device", dev.Name, "addresses", len(theirs.Candidates))
	return at
}

// check runs an attempt's checks.
func (s *Server) check(at *attempt) {
	defer s.drop(at)
	ctx, cancel := context.WithTimeout(at.ctx, checksFor)
	defer cancel()
	for _, ap := range at.theirs {
		at.c.add(ap, false)
	}
	at.c.run(ctx)
}

// drop ends an attempt.
func (s *Server) drop(at *attempt) {
	at.cancel()
	s.mu.Lock()
	if s.checks[at.key] == at {
		delete(s.checks, at.key)
	}
	s.mu.Unlock()
}
