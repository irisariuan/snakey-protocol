//go:build linux || darwin

// Package tun opens the operating system's TUN interface and sets its
// addresses and routes. It is used by the snakey program; an application
// that has its own packet source (a phone's VPN API, a userspace network
// stack) implements tunnel.Device itself and does not need this package.
package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// offset is the room kept in front of each packet for the headers the
// operating system's TUN interface needs (10 bytes on Linux, 4 on macOS).
const offset = 16

// Device is an operating system TUN interface as a tunnel.Device.
type Device struct {
	dev  wgtun.Device
	name string

	rmu   sync.Mutex
	bufs  [][]byte
	sizes []int
	next  int
	count int

	wmu   sync.Mutex
	wbuf  []byte
	wbufs [][]byte // for WriteBatch, made on first use
	wlist [][]byte

	cmu     sync.Mutex
	pmu     sync.Mutex              // serializes the routes that keep servers outside the tunnel
	pins    map[netip.Addr]pinRoute // the routes it added for servers
	closed  bool                    // set by Close, under pmu
	cleanup map[string]func()
	// linkLocal: the interface was given an IPv6 link-local address of
	// its own to hold IPv6 routes (macOS). Only Configure uses it.
	linkLocal bool

	// What Configure applied last, so the next call can change it in
	// place: new routes are added before old ones are removed, and the
	// interface never stops covering what both have in common.
	addrs  []netip.Prefix
	routes []netip.Prefix
	// excluded are exact tunnel routes for pinned addresses that
	// Configure left out; under pmu, like the writes of routes.
	excluded []netip.Prefix
}

// pinRoute is a route the device added to keep a server outside the
// tunnel.
type pinRoute struct {
	gateway, iface string
	onLink         bool      // a cloning route on the interface, not a host route
	viaDefault     bool      // through the system's default route, which it follows
	checked        time.Time // last checked against the network by Protect
}

// dropCleanup forgets the undo for key, once the route is gone.
func (d *Device) dropCleanup(key string) {
	d.cmu.Lock()
	defer d.cmu.Unlock()
	delete(d.cleanup, key)
}

// addCleanup records how to undo a route outside the device, once per key.
func (d *Device) addCleanup(key string, undo func()) {
	d.cmu.Lock()
	defer d.cmu.Unlock()
	if d.cleanup == nil {
		d.cleanup = make(map[string]func())
	}
	d.cleanup[key] = undo
}

// undoExcept undoes and forgets what was recorded under the keys that
// start with prefix, except keep's.
func (d *Device) undoExcept(prefix string, keep []string) {
	d.cmu.Lock()
	defer d.cmu.Unlock()
	for key, undo := range d.cleanup {
		if strings.HasPrefix(key, prefix) && !slices.Contains(keep, key) {
			undo()
			delete(d.cleanup, key)
		}
	}
}

// keepTried records, when Configure fails part way, what it had already
// put in place on top of what the device had, so that a later Configure
// neither adds it twice nor leaves it behind.
func keepTried(had, added []netip.Prefix) []netip.Prefix {
	out := append([]netip.Prefix(nil), had...)
	for _, p := range added {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// keepTriedAddrs is keepTried for interface addresses, which are one per
// address: one added with a new prefix length takes the old one's place.
func keepTriedAddrs(had, added []netip.Prefix) []netip.Prefix {
	out := slices.DeleteFunc(append([]netip.Prefix(nil), had...), func(h netip.Prefix) bool {
		return slices.ContainsFunc(added, func(a netip.Prefix) bool { return a.Addr() == h.Addr() })
	})
	return append(out, added...)
}

// Open creates a TUN interface. name may be empty to let the system pick
// (on macOS it must be "utun" or "utunN").
func Open(name string, mtu int) (*Device, error) {
	if name == "" {
		name = defaultName
	}
	dev, err := wgtun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: creating %s: %w", name, err)
	}
	real, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, err
	}
	// The kernel may hand over one large TCP segment that the library
	// splits into up to BatchSize packets, each at most one MTU.
	n := dev.BatchSize()
	d := &Device{dev: dev, name: real, bufs: make([][]byte, n), sizes: make([]int, n), wbuf: make([]byte, offset+65535)}
	for i := range d.bufs {
		d.bufs[i] = make([]byte, offset+max(mtu, 1500)+64)
	}
	return d, nil
}

// Name returns the interface name.
func (d *Device) Name() string { return d.name }

func (d *Device) Read(b []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for d.next >= d.count {
		n, err := d.dev.Read(d.bufs, d.sizes, offset)
		if err != nil {
			if errors.Is(err, wgtun.ErrTooManySegments) {
				continue
			}
			return 0, err
		}
		d.next, d.count = 0, n
	}
	i := d.next
	d.next++
	return copy(b, d.bufs[i][offset:offset+d.sizes[i]]), nil
}

// ReadBatch reads the packets of one read from the interface (the kernel
// may hand over a large TCP segment that becomes many packets).
func (d *Device) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for d.next >= d.count {
		n, err := d.dev.Read(d.bufs, d.sizes, offset)
		if err != nil {
			if errors.Is(err, wgtun.ErrTooManySegments) {
				continue
			}
			return 0, err
		}
		d.next, d.count = 0, n
	}
	n := 0
	for ; n < len(bufs) && d.next < d.count; n++ {
		sizes[n] = copy(bufs[n], d.bufs[d.next][offset:offset+d.sizes[d.next]])
		d.next++
	}
	return n, nil
}

// WriteBatch writes packets in one call. On Linux the library joins TCP
// and UDP packets of one flow into large segments for the kernel (GRO),
// which needs room in the buffers: each is 64 KiB.
func (d *Device) WriteBatch(pkts [][]byte) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	if d.wbufs == nil {
		d.wbufs = make([][]byte, len(d.bufs))
		for i := range d.wbufs {
			d.wbufs[i] = make([]byte, offset+65535)
		}
		d.wlist = make([][]byte, 0, len(d.bufs))
	}
	for len(pkts) > 0 {
		k := min(len(pkts), len(d.wbufs))
		d.wlist = d.wlist[:0]
		for i, p := range pkts[:k] {
			if len(p) > len(d.wbufs[i])-offset {
				return errors.New("tun: packet too large")
			}
			n := copy(d.wbufs[i][offset:], p)
			d.wlist = append(d.wlist, d.wbufs[i][:offset+n])
		}
		if _, err := d.dev.Write(d.wlist, offset); err != nil {
			return err
		}
		pkts = pkts[k:]
	}
	return nil
}

func (d *Device) Write(b []byte) (int, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	if len(b) > len(d.wbuf)-offset {
		return 0, errors.New("tun: packet too large")
	}
	n := copy(d.wbuf[offset:], b)
	if _, err := d.dev.Write([][]byte{d.wbuf[:offset+n]}, offset); err != nil {
		return 0, err
	}
	return n, nil
}

// Close removes the routes this device added outside itself and closes
// the interface, which removes its own addresses and routes.
func (d *Device) Close() error {
	// pmu first, as when a pin is added: a Protect still running for a
	// dial must not add a route after the cleanups ran.
	d.pmu.Lock()
	d.closed = true
	d.pins = nil
	d.cmu.Lock()
	for _, undo := range d.cleanup {
		undo()
	}
	d.cleanup = nil
	d.cmu.Unlock()
	d.pmu.Unlock()
	return d.dev.Close()
}

// Settings is what Configure applies to the interface.
type Settings struct {
	MTU int
	// Addresses are the interface's own addresses. A prefix shorter
	// than a host prefix also makes that network on-link.
	Addresses []netip.Prefix
	// Routes are sent into the tunnel.
	Routes []netip.Prefix
	// Block are routes that exist only so that traffic is dropped
	// rather than sent over the normal network. They are treated like
	// Routes, except that IPv6 ones are skipped without an error on a
	// system that has no IPv6 at all.
	Block []netip.Prefix
	// Keep is an address that must stay reachable outside the tunnel
	// even if a route covers it: the server's outer address, seen from a
	// client. The zero value means none.
	Keep netip.Addr
}

// splitDefault replaces a default route by two half routes, so that the
// system's own default route is left in place and takes over again when
// the tunnel goes away.
func splitDefault(routes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		r = r.Masked()
		if r.Bits() != 0 {
			out = append(out, r)
			continue
		}
		if r.Addr().Is4() {
			out = append(out, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
		} else {
			out = append(out, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
		}
	}
	return out
}

func covers(routes []netip.Prefix, a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, r := range routes {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// CommandTimeout is how long one ip, route or ifconfig command may take.
// A command that hangs would otherwise hold the client's route changes
// and its shutdown with it.
var CommandTimeout = 15 * time.Second

// Command returns a command that is killed after CommandTimeout. The
// caller must call the returned cancel once the command is done.
func Command(name string, args ...string) (*exec.Cmd, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), CommandTimeout)
	cmd := exec.CommandContext(ctx, name, args...)
	// A child the command left running may keep its output open: stop
	// waiting for that shortly after the command itself was killed.
	cmd.WaitDelay = 2 * time.Second
	return cmd, cancel
}

func run(name string, args ...string) error {
	cmd, cancel := Command(name, args...)
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func output(name string, args ...string) (string, error) {
	cmd, cancel := Command(name, args...)
	defer cancel()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}
