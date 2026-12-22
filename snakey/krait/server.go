package krait

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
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
	// checksFor is how long a server goes on checking after an offer.
	checksFor = 8 * time.Second
	// maxOffers is how many offers are worked on at once.
	maxOffers = 16
	// pingEvery keeps the connection to the meeting point open, and
	// notices when it is gone.
	pingEvery = 30 * time.Second
	pingWait  = 10 * time.Second
	// retryMost is the longest wait before the meeting point is tried
	// again.
	retryMost = time.Minute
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

	online atomic.Bool
	cancel context.CancelFunc
	wg     sync.WaitGroup
	slots  chan struct{}

	mu sync.Mutex
	// checks holds each device's running attempt, lastTime the time of
	// its newest offer.
	checks   map[mamba.Key]*attempt
	lastTime map[mamba.Key]int64
}

type attempt struct {
	c      *checker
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
		checks:   map[mamba.Key]*attempt{},
		lastTime: map[mamba.Key]int64{},
	}
	s.ms, err = mamba.Listen(cfg.Listen, mamba.Config{
		Key: cfg.Key, Device: cfg.Device, NoOffload: cfg.NoOffload, Passthrough: cfg.Passthrough,
		Control: cfg.Control, Transport: "krait", Stray: s.stray,
	}, ep)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Go(func() { s.wait(ctx) })
	return s, nil
}

// Room is the room the server waits in.
func (s *Server) Room() string { return Room(s.cfg.Key) }

// Online reports whether the server is at the meeting point now, so that
// devices can find it.
func (s *Server) Online() bool { return s.online.Load() }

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
	s.mu.Lock()
	var all [maxOffers]*checker
	n := 0
	for _, a := range s.checks {
		if n < len(all) {
			all[n] = a.c
			n++
		}
	}
	s.mu.Unlock()
	for _, c := range all[:n] {
		if c.handle(m, from, reply) {
			break
		}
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
		return err
	}
	// Attempts already answered go on if this connection breaks.
	server := ctx
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	defer ws.CloseNow()
	ws.SetReadLimit(meet.IDSize + meet.MaxMessage)
	s.online.Store(true)
	s.ep.Logger().Info("krait: waiting at the meeting point")
	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			pctx, pcancel := context.WithTimeout(ctx, pingWait)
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
		select {
		case s.slots <- struct{}{}:
		default:
			continue // busy: the device tries again
		}
		s.wg.Go(func() {
			defer func() { <-s.slots }()
			s.answer(server, ws, b[:meet.IDSize], b[meet.IDSize:])
		})
	}
}

// answer handles one offer: it answers with the server's addresses and
// checks the device's, which opens the way for the device.
func (s *Server) answer(ctx context.Context, ws *websocket.Conn, id, msg []byte) {
	hs, key, theirs, err := openOffer(s.me, msg)
	if err != nil {
		return // not from a device: say nothing
	}
	dev, ok := s.cfg.Device(key)
	if !ok {
		return
	}
	p, ok := s.ep.Params(dev)
	if !ok {
		return
	}
	// Not a path inside the tunnel itself.
	skip := append([]netip.Addr{}, s.ep.Gateways...)
	for _, a := range p.Addresses {
		skip = append(skip, a.Addr().Unmap())
	}
	nets := localNets(skip)
	mine := newCreds()
	c := newChecker(mine, theirs.creds, false, func(b []byte, to netip.AddrPort) { s.ms.WriteTo(b, to) }, usable(nets, skip))
	ctx, cancel := context.WithTimeout(ctx, checksFor)
	defer cancel()
	at := &attempt{c, cancel}

	s.mu.Lock()
	if theirs.Time <= s.lastTime[key] {
		s.mu.Unlock()
		return // a copy of an old offer
	}
	s.lastTime[key] = theirs.Time
	if old := s.checks[key]; old != nil {
		old.cancel()
	}
	s.checks[key] = at
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.checks[key] == at {
			delete(s.checks, key)
		}
		s.mu.Unlock()
	}()

	var port4, port6 uint16
	for _, a := range s.ms.Addrs() {
		if a.Addr().Is4() {
			port4 = a.Port()
		} else {
			port6 = a.Port()
		}
	}
	seen := s.ask.ask(ctx, s.out.stunAddrs(ctx, s.cfg.STUN, port4 != 0, port6 != 0), c.send)
	out, err := sealAnswer(hs, offer{creds: mine, Candidates: candidates(nets, port4, port6, seen)})
	if err != nil {
		return
	}
	if err := ws.Write(ctx, websocket.MessageBinary, append(id[:len(id):len(id)], out...)); err != nil {
		return
	}
	s.ep.Logger().Debug("krait: a device is looking for a path", "device", dev.Name, "addresses", len(theirs.Candidates))
	for _, ap := range theirs.Candidates {
		c.add(ap, false)
	}
	c.run(ctx)
}
