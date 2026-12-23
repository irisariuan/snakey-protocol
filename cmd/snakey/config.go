package main

import (
	"cmp"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

type identityConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

func (c identityConfig) load(dir string) (tls.Certificate, error) {
	if c.Cert == "" || c.Key == "" {
		return tls.Certificate{}, errors.New("identity needs cert and key")
	}
	return tls.LoadX509KeyPair(rel(dir, c.Cert), rel(dir, c.Key))
}

// rel resolves a path from the config file relative to the config file.
func rel(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

type shapeConfig struct {
	// Off turns start-of-connection padding off.
	Off bool `json:"off,omitempty"`
	// Packets, MaxChaff and MaxPad override the defaults when not zero.
	Packets  int `json:"packets,omitempty"`
	MaxChaff int `json:"max_chaff,omitempty"`
	MaxPad   int `json:"max_pad,omitempty"`
}

func (c shapeConfig) policy() shape.Policy {
	if c.Off {
		return shape.Off
	}
	p := shape.Default
	if c.Packets > 0 {
		p.Packets = c.Packets
	}
	if c.MaxChaff > 0 {
		p.MaxChaff = c.MaxChaff
	}
	if c.MaxPad > 0 {
		p.MaxPad = c.MaxPad
	}
	return p
}

type deviceConfig struct {
	Name string `json:"name"`
	Pin  string `json:"pin"`
	// MambaKey is the device's Mamba public key. Empty keeps the device
	// off Mamba.
	MambaKey string `json:"mamba_key,omitempty"`
	// Addresses are the device's tunnel addresses, one per IP version.
	Addresses []netip.Addr `json:"addresses"`
	// MayIssue lets the device ask this server for passes: short-lived
	// access for another device (package pass). Off by default.
	MayIssue bool `json:"may_issue,omitempty"`
}

// kraitServerConfig turns Krait on: devices find this server through a
// meeting point, so no port has to be open or forwarded.
type kraitServerConfig struct {
	// Meet is the meeting point's URL, https://… (snakey meet, or the
	// Cloudflare one in snakey/krait/meet/worker).
	Meet string `json:"meet"`
	// STUN are the servers that tell a machine its public address,
	// host:port. Empty means stun.cloudflare.com:3478. Devices get this
	// list in their invite.
	STUN []string `json:"stun,omitempty"`
	// Listen is the UDP address Krait uses, e.g. ":7444". Empty means
	// any free port, which is fine: nothing has to know it.
	Listen string `json:"listen,omitempty"`
}

func (k *kraitServerConfig) check() error {
	if err := krait.CheckMeet(k.Meet); err != nil {
		return fmt.Errorf("krait: %w", err)
	}
	for _, s := range k.STUN {
		if err := krait.CheckSTUN(s); err != nil {
			return fmt.Errorf("krait: %w", err)
		}
	}
	return nil
}

type serverConfig struct {
	// Name is what devices are told this server is called, where they
	// show the servers on their way. Empty means the machine's name.
	Name     string         `json:"name,omitempty"`
	Identity identityConfig `json:"identity"`
	// KnockKey is the secret of the fast path's knock (snakey knockkey).
	KnockKey string `json:"knock_key,omitempty"`
	// QUICListen is the UDP address of the fast path, e.g. ":443".
	// Empty turns the fast path off.
	QUICListen string `json:"quic_listen,omitempty"`
	// Congestion is the congestion control for downloads on the fast
	// path: "none" (default, like WireGuard) or "bbr".
	Congestion string `json:"congestion,omitempty"`
	// MambaListen is the UDP address of Mamba, e.g. ":7443". Empty
	// turns Mamba off.
	MambaListen string `json:"mamba_listen,omitempty"`
	// MambaKey is the server's Mamba private key (snakey mambakey).
	MambaKey string `json:"mamba_key,omitempty"`
	// MambaNoOffload turns off UDP offload on Mamba (the kernel joining
	// datagrams: GSO and GRO, Linux only). Offload is on by default
	// where the kernel supports it.
	MambaNoOffload bool `json:"mamba_no_offload,omitempty"`
	// CobraListen is the TCP address of Cobra, e.g. ":7443". Cobra uses
	// the Mamba keys, so it needs mamba_key (mamba_listen may be empty).
	// Empty turns Cobra off.
	CobraListen string `json:"cobra_listen,omitempty"`
	// CobraLanes is the most TCP connections one device may use at once
	// (0 = 16).
	CobraLanes int `json:"cobra_lanes,omitempty"`
	// CobraCongestion is the kernel's congestion control for what the
	// server sends on Cobra, such as "bbr" (Linux only; a kernel
	// without it keeps its default).
	CobraCongestion string `json:"cobra_congestion,omitempty"`
	// Krait lets devices connect with no port open or forwarded. It uses
	// the Mamba keys, so it needs mamba_key (mamba_listen may be empty).
	Krait *kraitServerConfig `json:"krait,omitempty"`
	// Passthrough, on Mamba, Cobra and Krait, encrypts only the headers of
	// packets whose payload is already encrypted end to end (TLS after
	// its handshake, QUIC short headers) and sends their payload as it
	// is. Off by default. It saves CPU, but those payload bytes look the
	// same inside the tunnel as after it, so someone watching both ends
	// can match them; the tunnel no longer checks them either (the
	// application's TLS or QUIC does).
	Passthrough bool `json:"passthrough,omitempty"`
	// WSListen is the TCP address of the WebSocket transport, e.g.
	// "127.0.0.1:8443" behind a Cloudflare Tunnel. Empty turns it off.
	WSListen string `json:"ws_listen,omitempty"`
	// WSPath is the path of the WebSocket. Make it long and random.
	WSPath string `json:"ws_path,omitempty"`
	// WSTLS serves the WebSocket over TLS with the server's own key,
	// for use without a CDN. Leave false behind a CDN or a tunnel that
	// already provides the outer TLS.
	WSTLS bool `json:"ws_tls,omitempty"`
	// TUN is the interface name. Empty lets the system pick.
	TUN string `json:"tun,omitempty"`
	// Addresses are the server's own tunnel addresses with the tunnel
	// network's prefix length, e.g. "10.99.0.1/24".
	Addresses []netip.Prefix `json:"addresses"`
	// Routes are the networks devices reach through the tunnel. Empty
	// means the tunnel network only.
	Routes []netip.Prefix `json:"routes,omitempty"`
	DNS    []netip.Addr   `json:"dns,omitempty"`
	MTU    int            `json:"mtu,omitempty"`
	Shape  shapeConfig    `json:"shape,omitzero"`
	// PassPort is the TCP port of the pass service on the server's
	// tunnel addresses (0 = 7444). It also tells devices which servers
	// their traffic passes.
	PassPort int `json:"pass_port,omitempty"`
	// PassGrace is how many seconds a pass stays good after its guest's
	// session ended, so the guest can connect again after a network
	// change or a short outage (0 = 30; -1 = none: the pass ends with
	// the session).
	PassGrace int `json:"pass_grace,omitempty"`

	// Next is the server this one passes its devices' traffic on to.
	Next *nextConfig `json:"next,omitempty"`

	Devices []deviceConfig `json:"devices"`
}

type quicClientConfig struct {
	Addr       string `json:"addr"`
	ServerName string `json:"server_name,omitempty"`
	KnockKey   string `json:"knock_key"`
	// Congestion is the congestion control for uploads on the fast
	// path: "none" (default, like WireGuard) or "bbr".
	Congestion string `json:"congestion,omitempty"`
}

type mambaClientConfig struct {
	Addr string `json:"addr"`
	// ServerKey is the server's Mamba public key.
	ServerKey string `json:"server_key"`
	// Key is this device's Mamba private key.
	Key string `json:"key"`
	// NoOffload turns off UDP offload (GSO and GRO, Linux only). On by
	// default where the kernel supports it.
	NoOffload bool `json:"no_offload,omitempty"`
}

type cobraClientConfig struct {
	Addr string `json:"addr"`
	// ServerKey and Key are the Mamba keys. Empty takes them from the
	// mamba block.
	ServerKey string `json:"server_key,omitempty"`
	Key       string `json:"key,omitempty"`
	// Lanes is how many TCP connections to use (0 = 4).
	Lanes int `json:"lanes,omitempty"`
	// Congestion is the kernel's congestion control for uploads, such
	// as "bbr" (Linux only).
	Congestion string `json:"congestion,omitempty"`
}

type kraitClientConfig struct {
	// Meet is the meeting point's URL and Room the server's room there.
	Meet string `json:"meet"`
	Room string `json:"room"`
	// STUN are the servers that tell this device its public address,
	// host:port. Empty means stun.cloudflare.com:3478.
	STUN []string `json:"stun,omitempty"`
	// ServerKey and Key are the Mamba keys. Empty takes them from the
	// mamba block.
	ServerKey string `json:"server_key,omitempty"`
	Key       string `json:"key,omitempty"`
	// NoOffload is as in the mamba block.
	NoOffload bool `json:"no_offload,omitempty"`
}

type wsClientConfig struct {
	URL string `json:"url"`
	// PinOuter checks the outer TLS against server_pin instead of the
	// public certificate authorities. Use it with a server that sets
	// ws_tls, never with a CDN.
	PinOuter bool `json:"pin_outer,omitempty"`
}

type clientConfig struct {
	Identity identityConfig `json:"identity"`
	// ServerPin is the pin of the server's key.
	ServerPin string `json:"server_pin"`
	// Transports is the order to try. Each protocol has a config name
	// and a snake name, and either works: "mamba", "krait", "cobra",
	// "quic" or "viper", "ws" or "boa". Empty means every configured one,
	// in the order Mamba, Krait, Cobra, Viper, Boa.
	Transports []string           `json:"transports,omitempty"`
	QUIC       *quicClientConfig  `json:"quic,omitempty"`
	WS         *wsClientConfig    `json:"ws,omitempty"`
	Mamba      *mambaClientConfig `json:"mamba,omitempty"`
	Cobra      *cobraClientConfig `json:"cobra,omitempty"`
	Krait      *kraitClientConfig `json:"krait,omitempty"`
	TUN        string             `json:"tun,omitempty"`
	MTU        int                `json:"mtu,omitempty"`
	Shape      shapeConfig        `json:"shape,omitzero"`
	// NoRoutes leaves the routing table alone: the interface gets its
	// address and nothing else.
	NoRoutes bool `json:"no_routes,omitempty"`
	// NoKillSwitch removes the interface and its routes whenever the
	// tunnel is down. By default they stay, so traffic meant for the
	// tunnel is dropped, not sent over the normal network, until the
	// tunnel is back.
	NoKillSwitch bool `json:"no_kill_switch,omitempty"`
	// NoServerDNS leaves the system's DNS settings alone. By default,
	// while the client runs, the system uses the DNS servers the server
	// announces, reached through the tunnel, so lookups do not go to the
	// local network's resolver. Ignored with no_routes.
	NoServerDNS bool `json:"no_server_dns,omitempty"`
	// Passthrough, on Mamba, Cobra and Krait, encrypts only the headers of
	// packets whose payload is already encrypted end to end (TLS after
	// its handshake, QUIC short headers) and sends their payload as it
	// is. Off by default. It saves CPU, but those payload bytes look the
	// same inside the tunnel as after it, so someone watching both ends
	// can match them; the tunnel no longer checks them either (the
	// application's TLS or QUIC does).
	Passthrough bool `json:"passthrough,omitempty"`
	// NoInviteUpdates keeps this file as it is. By default, a server
	// that sends its current invite (its addresses, ports, protocols and
	// keys) has it saved here when it differs, so the device follows the
	// server's changes.
	NoInviteUpdates bool `json:"no_invite_updates,omitempty"`
	// FastHop connects straight to the last server too, when the one
	// configured here passes traffic on to others and each lets the one
	// before it hand out passes. New connections then skip the servers
	// between.
	FastHop bool `json:"fast_hop,omitempty"`
}

func loadConfig(path string, v any) (dir string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return filepath.Dir(path), nil
}

func checkMTU(mtu int) (int, error) {
	if mtu == 0 {
		return tunnel.DefaultMTU, nil
	}
	// 1372 keeps the fast path's QUIC packets within a 1500-byte
	// Ethernet path with IPv6 underneath (1372 + 80 + 48).
	if mtu < 576 || mtu > 1372 {
		return 0, fmt.Errorf("mtu %d is outside 576..1372", mtu)
	}
	return mtu, nil
}

// build turns the server config into the pieces the transports use.
func (c *serverConfig) build() (allow *auth.AllowList, lookup func(auth.Device) (tunnel.Params, bool), gateways []netip.Addr, routes []netip.Prefix, err error) {
	if len(c.Addresses) == 0 {
		return nil, nil, nil, nil, errors.New("addresses is empty")
	}
	var nets []netip.Prefix
	for _, a := range c.Addresses {
		gateways = append(gateways, a.Addr())
		nets = append(nets, a.Masked())
	}
	routes = c.Routes
	if len(routes) == 0 {
		routes = nets
	}
	var devs []auth.Device
	byPin := map[string]tunnel.Params{}
	used := map[netip.Addr]string{}
	for _, g := range gateways {
		used[g] = "the server"
	}
	for _, d := range c.Devices {
		if d.Name == "" {
			return nil, nil, nil, nil, errors.New("a device has no name")
		}
		if len(d.Addresses) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("device %q has no address", d.Name)
		}
		p := tunnel.Params{Routes: withHosts(routes, c.DNS), DNS: c.DNS}
		for _, a := range d.Addresses {
			if who, dup := used[a]; dup {
				return nil, nil, nil, nil, fmt.Errorf("device %q: address %s is already used by %s", d.Name, a, who)
			}
			inside := false
			for _, n := range nets {
				inside = inside || n.Contains(a)
			}
			if !inside {
				return nil, nil, nil, nil, fmt.Errorf("device %q: address %s is outside the tunnel network", d.Name, a)
			}
			used[a] = "device " + d.Name
			p.Addresses = append(p.Addresses, netip.PrefixFrom(a, a.BitLen()))
		}
		devs = append(devs, auth.Device{Name: d.Name, Pin: d.Pin})
		byPin[d.Pin] = p
	}
	allow, err = auth.NewAllowList(devs)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if _, err := c.mambaDevices(); err != nil {
		return nil, nil, nil, nil, err
	}
	if c.Krait != nil {
		if err := c.Krait.check(); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	lookup = func(d auth.Device) (tunnel.Params, bool) {
		p, ok := byPin[d.Pin]
		return p, ok
	}
	return allow, lookup, gateways, routes, nil
}

// mambaDevices maps each device's Mamba public key to the device, in the
// form the allow list knows it.
func (c *serverConfig) mambaDevices() (map[mamba.Key]auth.Device, error) {
	m := map[mamba.Key]auth.Device{}
	for _, d := range c.Devices {
		if d.MambaKey == "" {
			continue
		}
		k, err := mamba.ParseKey(d.MambaKey)
		if err != nil {
			return nil, fmt.Errorf("device %q: mamba_key: %w", d.Name, err)
		}
		if other, dup := m[k]; dup {
			return nil, fmt.Errorf("devices %q and %q have the same mamba_key", other.Name, d.Name)
		}
		m[k] = auth.Device{Name: d.Name, Pin: d.Pin}
	}
	return m, nil
}

// transportName turns a protocol's snake name into its config name.
func transportName(s string) string {
	switch strings.ToLower(s) {
	case "viper":
		return "quic"
	case "boa":
		return "ws"
	}
	return strings.ToLower(s)
}

// withHosts adds a host route for each address the routes do not cover
// yet. The DNS servers a server announces must be reachable through the
// tunnel, or a device told to use them could not.
func withHosts(routes []netip.Prefix, addrs []netip.Addr) []netip.Prefix {
	out := slices.Clone(routes)
	for _, a := range addrs {
		covered := false
		for _, r := range out {
			covered = covered || r.Contains(a)
		}
		if !covered {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// defaultOrder is the transport order when a client config names none:
// Mamba first (fastest), then Krait (as fast once connected, and it needs
// no open port, only UDP), then Cobra (TCP, for networks that block UDP,
// so a device behind such a network waits only for Mamba to time out),
// then Viper and Boa.
var defaultOrder = []string{"mamba", "krait", "cobra", "quic", "ws"}

// kraitTarget builds the Krait target, taking the keys from the mamba
// block where the krait block has none.
func (c *clientConfig) kraitTarget() (krait.Target, error) {
	t := krait.Target{Meet: c.Krait.Meet, Room: c.Krait.Room, STUN: c.Krait.STUN, NoOffload: c.Krait.NoOffload, Passthrough: c.Passthrough}
	srv, key := c.Krait.ServerKey, c.Krait.Key
	if c.Mamba != nil {
		srv = cmp.Or(srv, c.Mamba.ServerKey)
		key = cmp.Or(key, c.Mamba.Key)
	}
	if err := krait.CheckMeet(t.Meet); err != nil {
		return t, fmt.Errorf("krait: %w", err)
	}
	var err error
	if t.ServerKey, err = mamba.ParseKey(srv); err != nil {
		return t, fmt.Errorf("krait: server_key: %w", err)
	}
	if t.Key, err = mamba.ParseKey(key); err != nil {
		return t, fmt.Errorf("krait: key: %w", err)
	}
	return t, nil
}

// cobraTarget builds the Cobra target, taking the keys from the mamba
// block where the cobra block has none.
func (c *clientConfig) cobraTarget() (cobra.Target, error) {
	t := cobra.Target{Addr: c.Cobra.Addr, Lanes: c.Cobra.Lanes, Congestion: c.Cobra.Congestion, Passthrough: c.Passthrough}
	srv, key := c.Cobra.ServerKey, c.Cobra.Key
	if c.Mamba != nil {
		srv = cmp.Or(srv, c.Mamba.ServerKey)
		key = cmp.Or(key, c.Mamba.Key)
	}
	var err error
	if t.ServerKey, err = mamba.ParseKey(srv); err != nil {
		return t, fmt.Errorf("cobra: server_key: %w", err)
	}
	if t.Key, err = mamba.ParseKey(key); err != nil {
		return t, fmt.Errorf("cobra: key: %w", err)
	}
	if t.Lanes < 0 || t.Lanes > cobra.MaxLanes {
		return t, fmt.Errorf("cobra: lanes %d is outside 1..%d", t.Lanes, cobra.MaxLanes)
	}
	return t, nil
}
