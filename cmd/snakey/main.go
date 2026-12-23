// Command snakey is the standalone snakey program. It runs as a server or
// as a client and creates the keys both need.
//
//	snakey setup [server|client]          set a server or a device up, step by step
//	snakey device [list|show|add|remove|rename|address|invite]  manage a server's devices (menu without a command)
//	snakey next [show|set|off]            pass devices' traffic on to another server
//	snakey keygen -name NAME [-dir DIR]   create a key pair, print its pin
//	snakey knockkey                       create a knock key for Viper (the HTTP/3 path)
//	snakey meet [-listen ADDR] …          Krait's meeting point
//	snakey mambakey                       create a Mamba key pair
//	snakey server -config FILE            run a server
//	snakey client -config FILE            run a client
//	snakey service install|uninstall|restart|status server|client
//	                                      run a server or client as a system service
//	snakey upgrade [-check]               replace this program with the latest release
//	snakey version                        print the version
//
// See docs/USAGE.md.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	// SNAKEY_CPUPROFILE=DIR writes a CPU profile per process into DIR,
	// for measuring where time goes (bench/run.sh, go tool pprof).
	if dir := os.Getenv("SNAKEY_CPUPROFILE"); dir != "" {
		f, perr := os.Create(filepath.Join(dir, fmt.Sprintf("%s-%d.pprof", os.Args[1], os.Getpid())))
		if perr == nil && pprof.StartCPUProfile(f) == nil {
			defer func() { pprof.StopCPUProfile(); f.Close() }()
		}
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "knockkey":
		err = knockkey()
	case "meet":
		err = meetCmd(os.Args[2:])
	case "mambakey":
		err = mambakey()
	case "setup":
		err = setup(os.Args[2:])
	case "device":
		err = device(os.Args[2:])
	case "server":
		err = server(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	case "next":
		err = nextCmd(os.Args[2:])
	case "path":
		err = pathCmd(os.Args[2:])
	case "pass":
		err = passCmd(os.Args[2:])
	case "service":
		err = service(os.Args[2:])
	case "upgrade":
		err = upgrade(os.Args[2:])
	case "version", "-version", "--version":
		err = printVersion()
	default:
		usage()
	}
	if err != nil {
		pprof.StopCPUProfile()
		fmt.Fprintln(os.Stderr, "snakey:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  snakey setup [server|client] [-dir DIR]  set a server or a device up, step by step
  snakey device [list|show|add|remove|rename|address|invite] [NAME] [-dir DIR]   (snakey device help)
  snakey keygen -name NAME [-dir DIR]
  snakey knockkey
  snakey mambakey
  snakey meet [-listen ADDR] [-cert FILE -key FILE] [-stun ADDR] [-room ROOM]…   Krait's meeting point
  snakey server -config FILE
  snakey client -config FILE
  snakey path -config FILE                which servers this machine's traffic passes
  snakey next [show|set|off] [-dir DIR]   pass devices' traffic on to another server (snakey next help)
  snakey pass issue|client ...   short-lived access for another device (snakey pass help)
  snakey service install server|client [-config FILE]   start at boot (systemd, launchd)
  snakey service uninstall|restart|status server|client
  snakey upgrade [-check] [-version TAG] [-force] [-no-restart]
  snakey version`)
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

func mambakey() error {
	priv, pub, err := mamba.GenerateKey()
	if err != nil {
		return err
	}
	fmt.Printf("private: %s\npublic:  %s\n", priv, pub)
	return nil
}

// systemChange is held while the program changes a setting of the
// system that would be wrong if left half done, such as the DNS servers
// of some network services but not others. A second Ctrl-C waits for it.
var systemChange sync.Mutex

// signalContext ends at the first Ctrl-C or SIGTERM, so the program can
// clean up. A second one ends the program at once, for a clean-up that
// hangs, but not in the middle of a change to the system's DNS (each
// command has a time limit, so that wait is bounded). The system's DNS is
// then left as snakey set it, and is put back at the next start from the
// backup file. Routes on the interface go with it; host routes outside it
// (the pin to the server, blackhole routes) stay until removed by hand or
// a reboot.
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			signal.Stop(sig)
			close(done)
			cancel()
		})
	}
	go func() {
		select {
		case <-sig:
		case <-done:
			return
		}
		cancel()
		select {
		case <-sig:
		case <-done:
			return
		}
		slog.Warn("second signal: quitting without finishing the clean-up")
		if !systemChange.TryLock() {
			// Each command has a limit, but a macOS DNS change runs one
			// or two per network service: say why nothing happens yet.
			slog.Warn("waiting for the change to the system's DNS under way to finish")
			systemChange.Lock()
		}
		os.Exit(1)
	}()
	return ctx, stop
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
	allow, _, gateways, routes, err := c.build()
	if err != nil {
		return err
	}
	live := &liveServer{path: *path, dir: dir, base: baseOf(&c), allow: allow, log: slog.Default()}
	st, _, err := newState(&c, dir)
	if err != nil {
		return err
	}
	live.cur.Store(st)
	now := func() *serverConfig { return live.state().cfg }
	if c.QUICListen == "" && c.WSListen == "" && c.MambaListen == "" && c.CobraListen == "" && c.Krait == nil {
		return errors.New("none of quic_listen, mamba_listen, cobra_listen, krait and ws_listen is set")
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
	if c.Next != nil {
		if live.next, err = newNextHop(&c, dir, router.Deliver, log); err != nil {
			return err
		}
		live.next.next.MTU = router.MTU
		router.Onward = live.next.next.Take
	}
	book, err := c.passBook(now)
	if err != nil {
		return err
	}
	allow.SetExtra(book.Device)
	ended := func(g pass.Grant) {
		log.Info("pass ended", "id", g.ID, "guest", g.Name, "issuer", g.Issuer)
		router.Kick(g.Addresses)
	}
	ep := &tunnel.Endpoint{
		Identity: id,
		Allow:    allow,
		Lookup: func(d auth.Device) (tunnel.Params, bool) {
			if p, ok := live.lookup(d); ok {
				return p, true
			}
			p, ok := book.Params(d)
			if ok && live.next != nil {
				// A pass has what was known when it was issued.
				p = live.next.params(p)
			}
			return p, ok
		},
		Invite:   live.invite,
		Gateways: gateways,
		MTU:      mtu,
		Shape:    c.Shape.policy(),
		// A guest's pass ends with its session.
		Serve: book.Serve(router.Serve, ended),
		Log:   log,
	}
	live.ep = ep
	if live.next != nil {
		live.next.changed = func() { ep.Refresh() }
		nctx, stopNext := context.WithCancel(context.Background())
		var running sync.WaitGroup
		running.Go(func() { live.next.run(nctx) })
		defer running.Wait()
		defer stopNext()
	}
	log.Info("snakey server", "pin", pin, "tun", dev.Name(), "mtu", mtu, "routes", routes, "devices", len(c.Devices))
	if c.Passthrough {
		log.Warn("passthrough is on: already encrypted payloads cross Mamba, Cobra and Krait without a second encryption")
	}

	errc := make(chan error, 3)
	go func() { errc <- router.Run() }()

	stopBook := make(chan struct{})
	defer close(stopBook)
	go book.Run(stopBook, ended)
	service := &pass.Service{Book: book, Who: passCaller(now, live.lookup), Ended: ended, Name: c.Name, Kind: "server"}
	if service.Name == "" {
		service.Name, _ = os.Hostname()
	}
	if live.next != nil {
		service.Next = live.next.onward
	}
	if ps, err := pass.Listen(gateways, c.PassPort, service.Handler()); err != nil {
		if c.issuers() > 0 {
			return err
		}
		log.Warn("devices cannot ask which servers their traffic passes", "err", err)
	} else {
		defer ps.Close()
		log.Info("pass service listening", "port", cmp.Or(c.PassPort, pass.DefaultPort), "issuers", c.issuers())
	}

	if c.QUICListen != "" {
		knock, err := auth.ParseKnockKey(c.KnockKey)
		if err != nil {
			return fmt.Errorf("quic_listen needs knock_key: %w", err)
		}
		cc, err := transport.ParseCongestion(c.Congestion)
		if err != nil {
			return err
		}
		fast, err := transport.ListenFast(c.QUICListen, knock, ep, cc)
		if err != nil {
			return err
		}
		defer fast.Close()
		log.Info("Viper (HTTP/3) listening", "udp", fast.Addr().String(), "congestion", cc.String())
	}
	if c.MambaListen != "" {
		key, err := mamba.ParseKey(c.MambaKey)
		if err != nil {
			return fmt.Errorf("mamba_listen needs mamba_key: %w", err)
		}
		ms, err := mamba.Listen(c.MambaListen, mamba.Config{Key: key, NoOffload: c.MambaNoOffload, Passthrough: c.Passthrough, Device: func(pub mamba.Key) (auth.Device, bool) {
			if d, ok := live.mambaDevice(pub); ok {
				return d, true
			}
			return book.MambaDevice(pub)
		}}, ep)
		if err != nil {
			return err
		}
		defer ms.Close()
		pub, _ := mamba.PublicKey(key)
		gso, gro := ms.Offload()
		log.Info("Mamba listening", "udp", ms.Addr().String(), "key", pub.String(), "devices", len(live.state().mamba), "gso", gso, "gro", gro)
	}
	if c.CobraListen != "" {
		key, err := mamba.ParseKey(c.MambaKey)
		if err != nil {
			return fmt.Errorf("cobra_listen needs mamba_key: %w", err)
		}
		cs, err := cobra.Listen(c.CobraListen, cobra.Config{Key: key, MaxLanes: c.CobraLanes, Congestion: c.CobraCongestion, Passthrough: c.Passthrough,
			Device: func(pub mamba.Key) (auth.Device, bool) {
				if d, ok := live.mambaDevice(pub); ok {
					return d, true
				}
				return book.MambaDevice(pub)
			}}, ep)
		if err != nil {
			return err
		}
		defer cs.Close()
		log.Info("Cobra listening", "tcp", cs.Addr().String(), "devices", len(live.state().mamba), "congestion", c.CobraCongestion)
	}
	if c.Krait != nil {
		key, err := mamba.ParseKey(c.MambaKey)
		if err != nil {
			return fmt.Errorf("krait needs mamba_key: %w", err)
		}
		ks, err := krait.Listen(krait.Config{Meet: c.Krait.Meet, STUN: c.Krait.STUN, Listen: c.Krait.Listen, Key: key,
			NoOffload: c.MambaNoOffload, Passthrough: c.Passthrough,
			Device: func(pub mamba.Key) (auth.Device, bool) {
				if d, ok := live.mambaDevice(pub); ok {
					return d, true
				}
				return book.MambaDevice(pub)
			}}, ep)
		if err != nil {
			return err
		}
		defer ks.Close()
		log.Info("Krait on: no port has to be open", "meet", c.Krait.Meet, "room", ks.Room(), "udp", fmt.Sprint(ks.Addrs()), "devices", len(live.state().mamba))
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
		log.Info("Boa (WebSocket) listening", "tcp", ln.Addr().String(), "tls", c.WSTLS)
	}

	ctx, stop := signalContext()
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			log.Info("stopping")
			if live.announce() {
				// Give the devices a moment to take the new invite
				// (Mamba confirms within a round trip).
				time.Sleep(time.Second)
			}
			return nil
		case <-hup:
			if err := live.reload(); err != nil {
				log.Warn("reload failed; the server keeps its devices", "err", err)
			}
		case err := <-errc:
			return err
		}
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

	ctx, stop := signalContext()
	defer stop()
	r := &clientRunner{cfg: c, dialer: d, log: log, configPath: *path, mtu: mtu,
		statePath: statePathOf(*path)}
	if r.targets, err = r.targetsOf(&c); err != nil {
		return err
	}
	defer r.close()
	d.Protect = r.protect
	d.Early = r.early
	if !c.NoServerDNS && !c.NoRoutes {
		r.dns = &systemDNS{backup: strings.TrimSuffix(*path, filepath.Ext(*path)) + ".dns-backup.json", iface: c.TUN}
		// A client that was killed left its DNS settings in place.
		if err := r.dns.restore(); err != nil {
			log.Warn("could not restore the DNS settings from last run", "err", err)
		}
	}
	if err := r.block(ctx); err != nil {
		return err
	}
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

// clientRunner keeps the tunnel interface for as long as the client runs:
// the kill switch. The interface and its routes are put in place before
// the first connection and stay through every reconnect. While no session
// is up, packets sent into the interface go nowhere, so traffic meant for
// the tunnel cannot slip out through the normal network.
type clientRunner struct {
	cfg        clientConfig
	statePath  string
	configPath string
	mtu        int
	targets    []transport.Target // under mu once the client runs
	dialer     *tunnel.Dialer
	log        *slog.Logger

	// openTUN creates the tunnel interface; nil means tun.Open. Tests
	// put a fake interface here.
	openTUN func(name string, mtu int) (tunDevice, error)

	guest *guestKeys // for passes (fastHop)

	mu      sync.Mutex
	dev     tunDevice
	held    *heldDevice
	applied tun.Settings
	// dirty says a change to the interface failed part way: it may hold
	// more than applied, so the next apply runs even for applied.
	dirty bool
	// dropWait and dropNext space out retries of a failed restore of
	// the system's DNS (dropUnroutedDNS).
	dropWait time.Duration
	dropNext time.Time
	// protected are the addresses passed to Protect on this interface.
	protected []netip.Addr
	dns       *systemDNS // nil when the system's DNS is left alone
}

// tunDevice is what the client uses of its tunnel interface: a
// *tun.Device, or a fake one in tests.
type tunDevice interface {
	tunnel.Device
	Name() string
	Configure(tun.Settings) error
	Protect(netip.Addr) error
	DropPinsExcept(keep netip.Addr)
}

// clientState is what a client remembers between runs, so that the next
// start can block the right traffic, and find its server, before it has
// spoken to the server.
type clientState struct {
	Addresses []netip.Prefix          `json:"addresses"`
	Routes    []netip.Prefix          `json:"routes"`
	MTU       int                     `json:"mtu"`
	Servers   map[string][]netip.Addr `json:"servers,omitempty"`
	// Gateways are the server's own tunnel addresses, for snakey path.
	Gateways []netip.Addr `json:"gateways,omitempty"`
	// DNS are the server's DNS servers, put in place at the next start
	// together with the kill switch.
	DNS []netip.Addr `json:"dns,omitempty"`
}

var (
	all4 = netip.MustParsePrefix("0.0.0.0/0")
	all6 = netip.MustParsePrefix("::/0")
)

func statePathOf(config string) string {
	return strings.TrimSuffix(config, filepath.Ext(config)) + ".state.json"
}

func readState(config string, st *clientState) error {
	b, err := os.ReadFile(statePathOf(config))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, st)
}

// settings turns session parameters into interface settings. When all
// IPv4 traffic goes through the tunnel, the interface also takes the IPv6
// the server does not route, where it is dropped (by this client, or by the
// server if it gave the device an IPv6 address): otherwise IPv6 would
// quietly bypass a tunnel that is meant to carry everything. That is so
// without the kill switch too, for as long as the tunnel, and its
// interface, is up.
func (r *clientRunner) settings(p tunnel.Params, keep netip.Addr) tun.Settings {
	set := tun.Settings{MTU: p.MTU, Addresses: p.Addresses}
	if r.cfg.NoRoutes {
		return set
	}
	set.Routes = withoutKeep(p.Routes, keep)
	set.Keep = keep
	if len(unrouted(p.Routes, all4)) == 0 {
		set.Block = unrouted(p.Routes, all6)
	}
	return set
}

// unrouted returns what of all (a default route) routes leaves to the
// normal network, as far as default routes go: all, one half of it, or
// nothing. Narrower routes do not count; they win over the result anyway.
func unrouted(routes []netip.Prefix, all netip.Prefix) []netip.Prefix {
	half := func(first byte) netip.Prefix {
		b := all.Addr().AsSlice()
		b[0] = first
		a, _ := netip.AddrFromSlice(b)
		return netip.PrefixFrom(a, 1)
	}
	has := func(p netip.Prefix) bool {
		return slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Masked() == p })
	}
	low, high := half(0), half(0x80)
	switch {
	case has(all) || has(low) && has(high):
		return nil
	case has(low):
		return []netip.Prefix{high}
	case has(high):
		return []netip.Prefix{low}
	}
	return []netip.Prefix{all}
}

// withoutKeep leaves out a host route for keep, the address the tunnel
// itself runs to: it would take the place of the pin that keeps that
// address outside the tunnel (both are the same host route), so the
// tunnel would run into itself, and a reconnect that pins it again would
// send what the route was for, such as lookups to a DNS server on the
// server's own address, over the normal network. Wider routes that
// contain keep are fine: the pin is more specific.
func withoutKeep(routes []netip.Prefix, keep netip.Addr) []netip.Prefix {
	if !keep.IsValid() {
		return routes
	}
	keep = keep.Unmap()
	host := netip.PrefixFrom(keep, keep.BitLen())
	if !slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Masked() == host }) {
		return routes
	}
	return slices.DeleteFunc(slices.Clone(routes), func(r netip.Prefix) bool { return r.Masked() == host })
}

func withRoutes(p tunnel.Params, routes []netip.Prefix) tunnel.Params {
	p.Routes = routes
	return p
}

// sameSettings reports whether b changes nothing on an interface that
// has a. Keep counts: a session over a new underlay address with the same
// routes still needs Configure to pin that address outside the tunnel
// (Protect at the dial does it too, but only when its check sees the
// address going into the tunnel).
func sameSettings(a, b tun.Settings) bool {
	return a.MTU == b.MTU && slices.Equal(a.Addresses, b.Addresses) &&
		slices.Equal(a.Routes, b.Routes) && slices.Equal(a.Block, b.Block) &&
		a.Keep == b.Keep
}

// apply puts settings on the interface, creating it if needed. An
// interface that is already up is changed in place, so there is no moment
// without it. If the change fails, that interface stays, with what it had
// before (tun.Configure adds the new routes before it removes old ones),
// so the kill switch is never taken down by a change that did not work:
// only an interface this call created is closed again.
func (r *clientRunner) apply(set tun.Settings) (tunDevice, error) {
	dev, _, err := r.applyNew(set)
	return dev, err
}

// applyNew is apply that also returns the interface's holder when this
// call created the interface, and nil when it already existed.
func (r *clientRunner) applyNew(set tun.Settings) (tunDevice, *heldDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dev != nil && !r.dirty && sameSettings(r.applied, set) {
		return r.dev, nil, nil
	}
	var created *heldDevice
	if r.dev == nil {
		open := r.openTUN
		if open == nil {
			open = openTUN
		}
		dev, err := open(r.cfg.TUN, set.MTU)
		if err != nil {
			return nil, nil, err
		}
		created = hold(dev)
		r.dev, r.held, r.protected = dev, created, nil
	}
	if err := r.dev.Configure(set); err != nil {
		if created != nil {
			r.dev.Close()
			r.dev, r.held = nil, nil
		} else {
			r.dirty = true
		}
		return nil, nil, err
	}
	r.applied, r.dirty = set, false
	return r.dev, created, nil
}

func openTUN(name string, mtu int) (tunDevice, error) {
	dev, err := tun.Open(name, mtu)
	if err != nil {
		return nil, err // not a typed nil in the interface
	}
	return dev, nil
}

// block brings the kill switch up before the first connection. A client
// that has connected before blocks what its tunnel carried last time. A
// client that never has cannot know that yet, so it blocks everything
// until the server tells it.
func (r *clientRunner) block(ctx context.Context) error {
	if r.cfg.NoKillSwitch || r.cfg.NoRoutes {
		return nil
	}
	var st clientState
	if b, err := os.ReadFile(r.statePath); err == nil {
		json.Unmarshal(b, &st)
	}
	for host, addrs := range st.Servers {
		r.dialer.Prime(host, addrs)
	}
	// Look the server up while the system's resolver is still reachable:
	// once everything is blocked it may not be.
	for _, t := range r.targets {
		for _, host := range targetHosts(t) {
			if host != "" {
				r.dialer.Resolve(ctx, host)
			}
		}
	}
	set := tun.Settings{MTU: tunnel.DefaultMTU, Block: []netip.Prefix{all4, all6}}
	what := "all traffic (first run: the tunnel's routes are not known yet)"
	if len(st.Routes) > 0 && st.MTU > 0 {
		set = r.settings(tunnel.Params{Addresses: st.Addresses, Routes: st.Routes, MTU: st.MTU}, netip.Addr{})
		what = "the traffic the tunnel carried last time"
	}
	dev, err := r.apply(set)
	if err != nil {
		return fmt.Errorf("kill switch: %w", err)
	}
	r.log.Info("kill switch on before connecting", "tun", dev.Name(), "blocking", what)
	// The server's DNS from last time, so lookups made before the
	// tunnel is up do not go to the local resolver either; but only if
	// the routes just put in place take it into the tunnel (where it is
	// blocked until a session is up), not over the normal network.
	// Prefixes the kill switch blocks count too: lookups there go
	// nowhere. Servers that would go over the normal network are left
	// out; if none is left, the system's own DNS stays.
	if len(set.Routes) == 0 {
		r.setDNS(st.DNS)
	} else {
		r.setDNS(dnsCovered(st.DNS, st.Addresses, slices.Concat(set.Routes, set.Block), r.pinned(netip.Addr{})))
	}
	return nil
}

// targetHosts are the hosts a transport looks up when it dials.
func targetHosts(t transport.Target) []string {
	hostOf := func(addr string) string {
		host, _, _ := net.SplitHostPort(addr)
		return host
	}
	urlHost := func(s string) string {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	switch {
	case t.Fast != nil:
		return []string{hostOf(t.Fast.Addr)}
	case t.WS != nil:
		return []string{urlHost(t.WS.URL)}
	case t.Mamba != nil:
		return []string{hostOf(t.Mamba.Addr)}
	case t.Cobra != nil:
		return []string{hostOf(t.Cobra.Addr)}
	case t.Krait != nil:
		return t.Krait.Hosts()
	}
	return nil
}

func (r *clientRunner) saveState(p tunnel.Params) {
	if r.cfg.NoKillSwitch || r.cfg.NoRoutes {
		return
	}
	st := clientState{Addresses: p.Addresses, Routes: p.Routes, MTU: p.MTU, Servers: r.dialer.Known(), DNS: p.DNS, Gateways: p.Gateways}
	if err := writeJSON(r.statePath, st, 0o600); err != nil {
		r.log.Warn("could not save the client state", "err", err)
	}
}

// dropPins removes the routes kept outside the tunnel for every address
// but keep (none when keep is the zero Addr).
func (r *clientRunner) dropPins(keep netip.Addr) {
	r.mu.Lock()
	dev := r.dev
	if dev != nil {
		// Those addresses go back into the tunnel: pinned must no
		// longer count them as outside it.
		keep = keep.Unmap()
		r.protected = slices.DeleteFunc(r.protected, func(a netip.Addr) bool { return a != keep })
	}
	r.mu.Unlock()
	if dev != nil {
		dev.DropPinsExcept(keep)
	}
}

// targetsOf builds the config's transports for this client.
func (r *clientRunner) targetsOf(c *clientConfig) ([]transport.Target, error) {
	targets, err := c.targets(r.mtu)
	for _, t := range targets {
		if t.Krait != nil {
			t.Krait.Skip = r.usedForDNS
		}
	}
	return targets, err
}

// usedForDNS reports whether a is a DNS server in use through the tunnel.
func (r *clientRunner) usedForDNS(a netip.Addr) bool {
	return slices.ContainsFunc(r.dns.nowOrNil(), func(d netip.Addr) bool { return d.Unmap() == a.Unmap() })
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
	a = a.Unmap()
	err := dev.Protect(a)
	// Its pin, if Protect added one, stays until dropPins: pinned must
	// know of it. Recorded after the pin, so a dropPins running at the
	// same time can only leave an address listed that is no longer
	// pinned (a DNS server there goes unused), never the other way.
	r.mu.Lock()
	if r.dev == dev && !slices.Contains(r.protected, a) {
		r.protected = append(r.protected, a)
	}
	r.mu.Unlock()
	r.dropPinnedDNS(a)
	return err
}

// dropPinnedDNS stops using a DNS server on a, an address just pinned
// outside the tunnel (a dial to it, say at a reconnect): lookups to it
// would go out over the normal network until the next session is up.
func (r *clientRunner) dropPinnedDNS(a netip.Addr) {
	now := r.dns.nowOrNil()
	keep := slices.DeleteFunc(slices.Clone(now), func(d netip.Addr) bool { return d.Unmap() == a })
	if len(keep) == len(now) {
		return
	}
	r.log.Warn("not using a DNS server on an address of the server: lookups would go outside the tunnel", "dns", a)
	var err error
	if len(keep) > 0 {
		err = r.dns.set(keep)
	} else {
		err = r.restoreDNSErr()
	}
	if err != nil {
		// up and follow try again (dropUnroutedDNS).
		r.log.Warn("could not change the system's DNS", "err", err)
	}
}

// early hands the newest packet waiting in the interface to a transport
// that can send it inside its handshake.
func (r *clientRunner) early() []byte {
	r.mu.Lock()
	held := r.held
	r.mu.Unlock()
	if held == nil {
		return nil
	}
	return held.newest()
}

func (r *clientRunner) close() {
	r.restoreDNS()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dev != nil {
		r.dev.Close()
		r.dev, r.held, r.protected = nil, nil, nil
	}
}

// runOnce brings a session up and runs it until it ends. woke reports that
// it ended because the machine came back from sleep.
func (r *clientRunner) runOnce(ctx context.Context) (woke bool, err error) {
	r.mu.Lock()
	targets := r.targets
	r.dialer.ServerPin = r.cfg.ServerPin // a saved invite may have changed it
	r.mu.Unlock()
	s, err := transport.Dial(ctx, targets, r.dialer, 0)
	if err != nil {
		// Every address tried kept a route outside the tunnel; none is
		// in use. The next try adds back what it dials.
		r.dropPins(netip.Addr{})
		return false, err
	}
	defer s.Close()
	return r.serve(ctx, s, r.up)
}

// up puts a new session's settings in place: the interface and its
// routes, the server's DNS, its invite. It returns the interface's name,
// and its holder when up created the interface (nil when it already
// existed).
func (r *clientRunner) up(s tunnel.Session, p tunnel.Params) (string, *heldDevice, error) {
	dev, created, err := r.applyNew(r.settings(p, s.Underlay()))
	if err != nil {
		// The interface may stay (the kill switch), but this session
		// ends: the routes its dial kept outside the tunnel go, as
		// closing the interface used to remove them.
		r.dropPins(netip.Addr{})
		return "", nil, err
	}
	if u := s.Underlay(); u.IsValid() {
		// Routes kept outside the tunnel for addresses this client
		// tried but does not use now (failed attempts, an old server
		// or CDN address) go: only the session's own one stays.
		r.dropPins(u)
	}
	inPlace := withoutKeep(p.Routes, s.Underlay())
	pinned := r.pinned(s.Underlay())
	r.saveState(withRoutes(p, inPlace))
	if dnsRouted(p.DNS, p, inPlace, pinned) {
		r.setDNS(p.DNS)
	} else {
		r.log.Warn("not using the server's DNS: it is on an address of the server itself, which the tunnel runs to outside the tunnel, so lookups would go out unprotected; the system's own resolver stays", "dns", p.DNS)
	}
	// pinned again: a dial running meanwhile may have pinned the DNS
	// server's address after the check above.
	r.dropUnroutedDNS(p, inPlace, r.pinned(s.Underlay()))
	r.takeInvite(p.Invite)
	return dev.Name(), created, nil
}

// serve runs an established session until it ends. up puts the session's
// settings in place (runOnce passes r.up).
//
// The session's view of the interface is taken before anything says the
// tunnel is up: before its routes and DNS are put in place and before the
// "tunnel up" line. Taking a view discards what queued up while there was
// no session, and a packet sent once the routes point into the tunnel, or
// in answer to the log line, must not be among those. An interface that
// up has only just created (up returns its holder) holds nothing from
// before the session, so its view discards nothing.
func (r *clientRunner) serve(ctx context.Context, s tunnel.Session, up func(tunnel.Session, tunnel.Params) (string, *heldDevice, error)) (woke bool, err error) {
	p := s.Params()
	var v4, v6 bool
	for _, a := range p.Addresses {
		v4 = v4 || a.Addr().Is4()
		v6 = v6 || a.Addr().Is6()
	}
	// follow is waited for before returning: one still applying this
	// session's settings could pin its server again after the next
	// session dropped it.
	var following sync.WaitGroup
	defer following.Wait()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	r.mu.Lock()
	held := r.held
	r.mu.Unlock()
	var view tunnel.Device
	if held != nil {
		view = held.view(sctx, v4, v6, true)
	}
	name, created, err := up(s, p)
	if err != nil {
		return false, err
	}
	switch {
	case created != nil:
		view = created.view(sctx, v4, v6, false)
	case view == nil:
		// Not expected: there was no interface, and up did not create
		// one. Whatever is there now may hold packets from before the
		// session.
		r.mu.Lock()
		held = r.held
		r.mu.Unlock()
		if held == nil {
			return false, errors.New("the tunnel interface is gone")
		}
		view = held.view(sctx, v4, v6, true)
	}
	r.log.Info("tunnel up", "protocol", transport.ProtocolName(s.Transport()), "transport", s.Transport(), "server", s.Peer(), "tun", name,
		"addresses", p.Addresses, "routes", p.Routes, "dns", p.DNS, "mtu", p.MTU)

	if r.cfg.FastHop {
		var f *fastHop
		if f, view = newFastHop(r, s, p, view); f != nil {
			following.Go(func() { f.run(sctx) })
		}
	}
	following.Add(1)
	go func() {
		defer following.Done()
		r.follow(sctx, s, p)
	}()
	var wokeFlag atomic.Bool
	go watchWake(sctx, time.Now, wakeTick, func(gap time.Duration) {
		// A sleep shorter than the session's idle limit may have left
		// the session alive; anything longer has not.
		if gap >= wakeGap {
			wokeFlag.Store(true)
			cancel()
		}
	})
	err = tunnel.Pump(sctx, view, s)
	if r.cfg.NoKillSwitch {
		// The interface goes away with the session, and its routes
		// with it; follow must be done first, or it could open it
		// again.
		cancel()
		following.Wait()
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

// setDNS points the system at the server's DNS servers.
func (r *clientRunner) setDNS(servers []netip.Addr) {
	if r.dns == nil || len(servers) == 0 {
		return
	}
	r.mu.Lock()
	if r.dev != nil {
		r.dns.iface = r.dev.Name()
	}
	r.mu.Unlock()
	if slices.Equal(r.dns.nowOrNil(), servers) {
		return
	}
	if err := r.dns.set(servers); err != nil {
		r.log.Warn("could not switch the system to the server's DNS", "err", err)
		return
	}
	r.log.Info("system DNS switched to the server's", "dns", servers)
}

func (r *clientRunner) restoreDNS() {
	if err := r.restoreDNSErr(); err != nil {
		r.log.Warn("could not restore the DNS settings", "err", err)
	}
}

func (r *clientRunner) restoreDNSErr() error {
	if r.dns == nil || r.dns.nowOrNil() == nil {
		return nil
	}
	if err := r.dns.restore(); err != nil {
		return err
	}
	r.log.Info("system DNS restored")
	return nil
}

// followRetry is how long follow waits before it tries again routes it
// could not apply; the wait doubles with each failure, up to 30 s.
var followRetry = time.Second

// follow applies what the server changes during the session: routes and
// DNS (and DNS that comes later than the session, as on the fast path,
// where it arrives in its own message), and a new invite.
func (r *clientRunner) follow(ctx context.Context, s tunnel.Session, seen tunnel.Params) {
	w, watchable := s.(tunnel.Watchable)
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	routes := seen.Routes // the routes the interface has
	// Routes that could not be applied are tried again, less and less
	// often: each try runs a command per route.
	var failed []netip.Prefix
	var retry time.Duration // 0: failed holds nothing
	var nextTry time.Time
	for {
		var changed <-chan struct{}
		if watchable {
			changed = w.Changed()
		}
		p := s.Params()
		if ctx.Err() != nil {
			// The session is over: what it says no longer applies.
			return
		}
		// retry > 0: the last try failed, and the interface may hold
		// part of it even if the server is back to the routes it has.
		switch {
		case retry == 0 && slices.Equal(p.Routes, routes):
		case retry > 0 && slices.Equal(p.Routes, failed) && time.Now().Before(nextTry):
			// Not yet time for the next try.
		default:
			if _, err := r.apply(r.settings(p, s.Underlay())); err != nil {
				// The interface keeps the routes it had.
				if retry == 0 || !slices.Equal(p.Routes, failed) {
					r.log.Warn("could not apply the server's new routes; keeping the old ones and trying again", "err", err)
					retry = 0
				}
				retry = min(max(2*retry, followRetry), 30*time.Second)
				failed, nextTry = p.Routes, time.Now().Add(retry)
			} else {
				r.log.Info("the server changed the routes", "routes", p.Routes)
				routes, retry = p.Routes, 0
			}
		}
		inPlace, pinned := withoutKeep(routes, s.Underlay()), r.pinned(s.Underlay())
		// The server's DNS is used only once the routes that take it
		// through the tunnel are in place: before, lookups would go to
		// it over the normal network. (The server routes its DNS
		// servers; see withHosts.)
		if r.dns != nil && len(p.DNS) > 0 && !slices.Equal(p.DNS, r.dns.nowOrNil()) &&
			dnsRouted(p.DNS, p, inPlace, pinned) {
			r.setDNS(p.DNS)
		}
		// After the set: a DNS server that took over needs no restore
		// first, and one that could not be set is still dropped.
		// pinned again: a dial running meanwhile may have pinned the
		// DNS server's address after the check above.
		r.dropUnroutedDNS(p, inPlace, r.pinned(s.Underlay()))
		if p.Invite != seen.Invite {
			r.takeInvite(p.Invite)
		}
		if !slices.Equal(p.Routes, seen.Routes) || !slices.Equal(p.DNS, seen.DNS) {
			// Without the route to the server's own address, so that
			// the next start does not block it either.
			r.saveState(withRoutes(p, withoutKeep(p.Routes, s.Underlay())))
		}
		seen = p
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-t.C:
		}
	}
}

// dropUnroutedDNS stops using a DNS server that is no longer taken into
// the tunnel by the routes in place (from last run, or before the server
// changed its routes or stopped sending DNS): lookups would otherwise go
// to it over the normal network. The servers still covered stay; if none
// is, the system's own DNS comes back. A prefix the kill switch blocks
// counts as covered (lookups there go nowhere). A DNS server the session
// itself announces without routing it (an older server) is left alone,
// as setDNS would put it back anyway. A DNS server on an address pinned
// outside the tunnel is never kept.
func (r *clientRunner) dropUnroutedDNS(p tunnel.Params, inPlace []netip.Prefix, pinned []netip.Addr) {
	now := r.dns.nowOrNil()
	r.mu.Lock()
	covered := slices.Concat(inPlace, r.applied.Block)
	r.mu.Unlock()
	var keep []netip.Addr
	for _, a := range now {
		if !slices.Contains(pinned, a.Unmap()) && (inTunnel(a, p.Addresses, covered) ||
			(slices.Contains(p.DNS, a) && !inTunnel(a, p.Addresses, p.Routes))) {
			keep = append(keep, a)
		}
	}
	if len(keep) == len(now) {
		// Nothing to drop: a wait from an earlier failure no longer
		// applies.
		r.mu.Lock()
		r.dropWait, r.dropNext = 0, time.Time{}
		r.mu.Unlock()
		return
	}
	// A change that failed is tried again less and less often: each try
	// runs commands.
	r.mu.Lock()
	wait := time.Now().Before(r.dropNext)
	r.mu.Unlock()
	if wait {
		return
	}
	var err error
	if len(keep) > 0 {
		err = r.dns.set(keep)
	} else {
		err = r.restoreDNSErr()
		if err != nil && r.dns.nowOrNil() == nil {
			// Restored; only the backup file could not be removed.
			r.log.Warn("could not remove the DNS backup file", "err", err)
			err = nil
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.log.Warn("some of the server's DNS servers were no longer reached through the tunnel; stopped using them",
			"dns", now, "kept", keep, "routes", inPlace)
		r.dropWait, r.dropNext = 0, time.Time{}
		return
	}
	if r.dropWait == 0 {
		r.log.Warn("the server's DNS is no longer reached through the tunnel, and it could not be changed; trying again", "dns", now, "err", err)
	}
	r.dropWait = min(max(2*r.dropWait, followRetry), 30*time.Second)
	r.dropNext = time.Now().Add(r.dropWait)
}

// pinned lists the addresses kept outside the tunnel: the one the session
// runs to and every one Protect pinned on this interface since the last
// dropPins. An address of the server not dialled yet is still reached
// through the tunnel; a dial to it pins it and drops a DNS server on it
// (dropPinnedDNS).
func (r *clientRunner) pinned(underlay netip.Addr) []netip.Addr {
	var out []netip.Addr
	if underlay.IsValid() {
		out = append(out, underlay.Unmap())
	}
	r.mu.Lock()
	for _, a := range r.protected {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	r.mu.Unlock()
	return out
}

// dnsCovered returns the servers of dns that routes, or the networks of
// addrs, take into the tunnel, leaving out any pinned outside it.
func dnsCovered(dns []netip.Addr, addrs, routes []netip.Prefix, pinned []netip.Addr) []netip.Addr {
	var in []netip.Addr
	for _, a := range dns {
		if !slices.Contains(pinned, a.Unmap()) && inTunnel(a, addrs, routes) {
			in = append(in, a)
		}
	}
	return in
}

// dnsRouted reports whether the DNS servers the session wants to go
// through the tunnel do so with the routes in place. A DNS server the
// session's routes do not take into the tunnel either is not held back:
// waiting would not change where its lookups go. A DNS server on a pinned
// address (one of the server's own, which the tunnel runs to) never goes
// through the tunnel, whatever the routes: the pin is more specific.
func dnsRouted(dns []netip.Addr, p tunnel.Params, inPlace []netip.Prefix, pinned []netip.Addr) bool {
	for _, a := range dns {
		if slices.Contains(pinned, a.Unmap()) {
			return false
		}
		if inTunnel(a, p.Addresses, p.Routes) && !inTunnel(a, p.Addresses, inPlace) {
			return false
		}
	}
	return true
}

// inTunnel reports whether routes, or the networks of the interface's own
// addresses, send a into the tunnel.
// An IPv4-mapped address counts both ways, as the route for it may be
// written either way; a zone is dropped (Contains never matches one).
func inTunnel(a netip.Addr, addrs, routes []netip.Prefix) bool {
	a = a.WithZone("")
	for _, b := range []netip.Addr{a, a.Unmap()} {
		for _, r := range routes {
			if r.Contains(b) {
				return true
			}
		}
		for _, p := range addrs {
			if p.Masked().Contains(b) {
				return true
			}
		}
	}
	return false
}

// takeInvite saves the server's current invite into the config file, so
// that changed ports, protocols or keys reach this device, and uses it for
// the next connection.
func (r *clientRunner) takeInvite(line string) {
	if line == "" || r.cfg.NoInviteUpdates {
		return
	}
	inv, err := parseInvite(line)
	if err != nil {
		r.log.Warn("the server sent an invite this program cannot read", "err", err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := r.cfg
	if !next.applyInvite(inv) {
		return
	}
	targets, err := r.targetsOf(&next)
	if err != nil {
		r.log.Warn("the server's new invite leaves this device no way in; keeping the config", "err", err)
		return
	}
	if err := writeJSONAtomic(r.configPath, next, 0o600); err != nil {
		r.log.Warn("could not save the server's new invite", "err", err)
		return
	}
	r.cfg, r.targets = next, targets
	r.log.Info("saved the server's new invite: the next connection uses it", "config", r.configPath)
}
