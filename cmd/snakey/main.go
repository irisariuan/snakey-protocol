// Command snakey is the standalone snakey program. It runs as a server or
// as a client and creates the keys both need.
//
//	snakey setup [server|client]          set a server or a device up, step by step
//	snakey device add|remove|list|invite  manage a server's devices
//	snakey keygen -name NAME [-dir DIR]   create a key pair, print its pin
//	snakey knockkey                       create a knock key for the fast path
//	snakey server -config FILE            run a server
//	snakey client -config FILE            run a client
//
// See docs/USAGE.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "knockkey":
		err = knockkey()
	case "setup":
		err = setup(os.Args[2:])
	case "device":
		err = device(os.Args[2:])
	case "server":
		err = server(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snakey:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  snakey setup [server|client] [-dir DIR]  set a server or a device up, step by step
  snakey device add|remove|list|invite [-dir DIR] [-name NAME]
  snakey keygen -name NAME [-dir DIR]
  snakey knockkey
  snakey server -config FILE
  snakey client -config FILE`)
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", "label for the key pair, also the file name")
	dir := fs.String("dir", ".", "directory to write NAME.crt and NAME.key into")
	fs.Parse(args)
	if *name == "" || *name != filepath.Base(*name) {
		return errors.New("keygen needs -name, a plain name without slashes")
	}
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(*name)
	if err != nil {
		return err
	}
	certPath := filepath.Join(*dir, *name+".crt")
	keyPath := filepath.Join(*dir, *name+".key")
	// O_EXCL: never overwrite an existing key.
	if err := writeNew(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(certPath, certPEM, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s\npin: %s\n", certPath, keyPath, pin)
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func knockkey() error {
	k, err := auth.NewKnockKey()
	if err != nil {
		return err
	}
	fmt.Println(k)
	return nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func server(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	path := fs.String("config", "", "server config file (JSON)")
	fs.Parse(args)
	var c serverConfig
	dir, err := loadConfig(*path, &c)
	if err != nil {
		return err
	}
	id, err := c.Identity.load(dir)
	if err != nil {
		return err
	}
	pin, err := auth.IdentityPin(id)
	if err != nil {
		return err
	}
	mtu, err := checkMTU(c.MTU)
	if err != nil {
		return err
	}
	allow, lookup, gateways, routes, err := c.build()
	if err != nil {
		return err
	}
	if c.QUICListen == "" && c.WSListen == "" {
		return errors.New("neither quic_listen nor ws_listen is set")
	}
	log := slog.Default()

	dev, err := tun.Open(c.TUN, mtu)
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.Configure(tun.Settings{MTU: mtu, Addresses: c.Addresses}); err != nil {
		return err
	}
	router := tunnel.NewRouter(dev, log)
	ep := &tunnel.Endpoint{
		Identity: id,
		Allow:    allow,
		Lookup:   lookup,
		Gateways: gateways,
		MTU:      mtu,
		Shape:    c.Shape.policy(),
		Serve:    router.Serve,
		Log:      log,
	}
	log.Info("snakey server", "pin", pin, "tun", dev.Name(), "mtu", mtu, "routes", routes, "devices", len(c.Devices))

	errc := make(chan error, 3)
	go func() { errc <- router.Run() }()

	if c.QUICListen != "" {
		knock, err := auth.ParseKnockKey(c.KnockKey)
		if err != nil {
			return fmt.Errorf("quic_listen needs knock_key: %w", err)
		}
		fast, err := transport.ListenFast(c.QUICListen, knock, ep)
		if err != nil {
			return err
		}
		defer fast.Close()
		log.Info("fast path listening", "udp", fast.Addr().String())
	}
	if c.WSListen != "" {
		if len(c.WSPath) < 2 || c.WSPath[0] != '/' {
			return errors.New("ws_listen needs ws_path, starting with /")
		}
		ln, err := net.Listen("tcp", c.WSListen)
		if err != nil {
			return err
		}
		hs := &http.Server{
			Handler:           cdn.Handler(c.WSPath, ep),
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		if c.WSTLS {
			// Outer TLS with the server's own key and no client
			// certificate; the device proves itself in the inner
			// session.
			ln = tls.NewListener(ln, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{id},
				NextProtos:   []string{"http/1.1"},
			})
		}
		defer hs.Close()
		go func() { errc <- hs.Serve(ln) }()
		log.Info("websocket listening", "tcp", ln.Addr().String(), "tls", c.WSTLS)
	}

	ctx, stop := signalContext()
	defer stop()
	select {
	case <-ctx.Done():
		log.Info("stopping")
		return nil
	case err := <-errc:
		return err
	}
}

func client(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	path := fs.String("config", "", "client config file (JSON)")
	fs.Parse(args)
	var c clientConfig
	dir, err := loadConfig(*path, &c)
	if err != nil {
		return err
	}
	id, err := c.Identity.load(dir)
	if err != nil {
		return err
	}
	mtu, err := checkMTU(c.MTU)
	if err != nil {
		return err
	}
	log := slog.Default()
	d := &tunnel.Dialer{Identity: id, ServerPin: c.ServerPin, Shape: c.Shape.policy(), Log: log}

	byName := map[string]transport.Target{}
	if c.QUIC != nil {
		knock, err := auth.ParseKnockKey(c.QUIC.KnockKey)
		if err != nil {
			return fmt.Errorf("quic: %w", err)
		}
		byName["quic"] = transport.Target{Fast: &transport.FastTarget{Addr: c.QUIC.Addr, ServerName: c.QUIC.ServerName, Knock: knock, MTU: mtu}}
	}
	if c.WS != nil {
		t := &cdn.Target{URL: c.WS.URL}
		if c.WS.PinOuter {
			if t.OuterTLS, err = auth.PinOnlyTLS(c.ServerPin, ""); err != nil {
				return err
			}
			t.OuterTLS.NextProtos = []string{"http/1.1"}
		}
		byName["ws"] = transport.Target{WS: t}
	}
	order := c.Transports
	if len(order) == 0 {
		order = []string{"quic", "ws"}
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[name]; ok {
			targets = append(targets, t)
		} else if len(c.Transports) > 0 {
			return fmt.Errorf("transport %q is listed but not configured", name)
		}
	}
	if len(targets) == 0 {
		return errors.New("no transport configured: set quic or ws")
	}

	ctx, stop := signalContext()
	defer stop()
	r := &clientRunner{cfg: c, targets: targets, dialer: d, log: log}
	defer r.close()
	d.Protect = r.protect
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		woke, err := r.runOnce(ctx)
		if ctx.Err() != nil {
			break
		}
		if woke {
			// Just back from sleep: the old session is gone for
			// certain, so dial again at once.
			log.Info("woke from sleep, reconnecting")
			backoff = time.Second
			continue
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Warn("tunnel down, retrying", "in", backoff, "blocking", r.dev != nil && !c.NoKillSwitch, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	log.Info("stopping")
	return nil
}

// clientRunner keeps the tunnel interface across sessions. While no
// session is up the interface and its routes stay in place and packets
// sent into it go nowhere, so traffic meant for the tunnel cannot slip out
// through the normal network during a reconnect.
type clientRunner struct {
	cfg     clientConfig
	targets []transport.Target
	dialer  *tunnel.Dialer
	log     *slog.Logger

	mu      sync.Mutex
	dev     *tun.Device
	held    *heldDevice
	applied tunnel.Params
}

// protect keeps a server address reachable outside the tunnel while the
// tunnel's routes are in place.
func (r *clientRunner) protect(a netip.Addr) error {
	r.mu.Lock()
	dev := r.dev
	r.mu.Unlock()
	if dev == nil || r.cfg.NoRoutes {
		return nil
	}
	return dev.Protect(a)
}

func (r *clientRunner) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dev != nil {
		r.dev.Close()
		r.dev = nil
	}
}

func sameParams(a, b tunnel.Params) bool {
	return a.MTU == b.MTU && slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Routes, b.Routes)
}

// device returns the interface for a session, reusing the one that is up
// when the server's parameters have not changed.
func (r *clientRunner) device(s tunnel.Session) (*tun.Device, error) {
	p := s.Params()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dev != nil && sameParams(r.applied, p) {
		return r.dev, nil
	}
	if r.dev != nil {
		r.dev.Close()
		r.dev = nil
	}
	dev, err := tun.Open(r.cfg.TUN, p.MTU)
	if err != nil {
		return nil, err
	}
	set := tun.Settings{MTU: p.MTU, Addresses: p.Addresses}
	if !r.cfg.NoRoutes {
		set.Routes = p.Routes
		set.Keep = s.Underlay()
	}
	if err := dev.Configure(set); err != nil {
		dev.Close()
		return nil, err
	}
	r.dev, r.held, r.applied = dev, hold(dev), p
	return dev, nil
}

// runOnce brings a session up and runs it until it ends. woke reports that
// it ended because the machine came back from sleep.
func (r *clientRunner) runOnce(ctx context.Context) (woke bool, err error) {
	s, err := transport.Dial(ctx, r.targets, r.dialer, 0)
	if err != nil {
		return false, err
	}
	defer s.Close()
	dev, err := r.device(s)
	if err != nil {
		return false, err
	}
	p := s.Params()
	r.log.Info("tunnel up", "transport", s.Transport(), "server", s.Peer(), "tun", dev.Name(),
		"addresses", p.Addresses, "routes", p.Routes, "dns", p.DNS, "mtu", p.MTU)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wokeFlag atomic.Bool
	go watchWake(sctx, time.Now, wakeTick, func(gap time.Duration) {
		// A sleep shorter than the session's idle limit may have left
		// the session alive; anything longer has not.
		if gap >= wakeGap {
			wokeFlag.Store(true)
			cancel()
		}
	})
	r.mu.Lock()
	held := r.held
	r.mu.Unlock()
	err = tunnel.Pump(sctx, held.view(sctx), s)
	if r.cfg.NoKillSwitch {
		// The interface goes away with the session, and its routes
		// with it.
		r.close()
	}
	return wokeFlag.Load(), err
}

const (
	wakeTick = 2 * time.Second
	// wakeGap is how long the machine must have been stopped for the
	// session to be given up without waiting for it to time out. It is
	// below the transports' idle limits (45 s and 60 s), so a session
	// that could still be alive is left alone only when it surely is.
	wakeGap = 30 * time.Second
)

// watchWake calls onGap whenever the wall clock moved much further between
// two ticks than the tick itself, which is what a suspended machine or a
// stopped process looks like afterwards. gap is the time unaccounted for.
func watchWake(ctx context.Context, now func() time.Time, tick time.Duration, onGap func(gap time.Duration)) {
	t := time.NewTicker(tick)
	defer t.Stop()
	// Round(0) drops the monotonic reading: the monotonic clock does not
	// advance while a machine is suspended, the wall clock does.
	last := now().Round(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := now().Round(0)
		if gap := cur.Sub(last) - tick; gap > 3*tick {
			onGap(gap)
		}
		last = cur
	}
}
