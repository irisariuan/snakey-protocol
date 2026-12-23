package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
)

// wizard asks questions on out and reads answers from in.
type wizard struct {
	in  *bufio.Reader
	out io.Writer
}

// newWizard reuses a buffered reader, so that input already read ahead by
// an earlier question is not lost.
func newWizard(in io.Reader, out io.Writer) *wizard {
	br, ok := in.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(in)
	}
	return &wizard{in: br, out: out}
}

func (w *wizard) say(format string, args ...any) { fmt.Fprintf(w.out, format+"\n", args...) }

// ask prints a question with its default and returns the answer, or the
// default when the answer is empty.
func (w *wizard) ask(question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(w.out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(w.out, "%s: ", question)
	}
	line, err := w.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", errors.New("setup stopped: no more input")
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

// askValid repeats a question until check accepts the answer.
func (w *wizard) askValid(question, def string, check func(string) error) (string, error) {
	for {
		a, err := w.ask(question, def)
		if err != nil {
			return "", err
		}
		if err := check(a); err != nil {
			w.say("  %v", err)
			continue
		}
		return a, nil
	}
}

func (w *wizard) yesNo(question string, def bool) (bool, error) {
	d := "y"
	if !def {
		d = "n"
	}
	a, err := w.askValid(question+" (y/n)", d, func(s string) error {
		switch strings.ToLower(s) {
		case "y", "yes", "n", "no":
			return nil
		}
		return errors.New("answer y or n")
	})
	return strings.HasPrefix(strings.ToLower(a), "y"), err
}

// choose shows numbered options and returns the index of the chosen one.
func (w *wizard) choose(question string, options []string, def int) (int, error) {
	w.say("%s", question)
	for i, o := range options {
		w.say("  %d) %s", i+1, o)
	}
	a, err := w.askValid("Choose", strconv.Itoa(def+1), func(s string) error {
		if n, err := strconv.Atoi(s); err != nil || n < 1 || n > len(options) {
			return fmt.Errorf("type a number from 1 to %d", len(options))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(a)
	return n - 1, nil
}

func checkPort(s string) error {
	if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 65535 {
		return errors.New("type a port number from 1 to 65535")
	}
	return nil
}

func checkHost(s string) error {
	if s == "" || strings.ContainsAny(s, " /:") && net.ParseIP(s) == nil {
		return errors.New("type a host name or an IP address, without a port or a path")
	}
	return nil
}

func checkName(s string) error {
	if s == "" || len(s) > 40 {
		return errors.New("type a short name")
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("use only letters, digits, - and _")
		}
	}
	if s == "server" {
		return errors.New(`"server" is taken by the server's own key`)
	}
	return nil
}

func randomPath() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "/" + base64.RawURLEncoding.EncodeToString(b), nil
}

// endpoints is what a device needs to know to reach the server. It is
// stored beside the server config so that devices can be added later.
type endpoints struct {
	// QUICAddr is the host:port devices dial for the fast path.
	QUICAddr string `json:"quic_addr,omitempty"`
	// MambaAddr is the host:port devices dial for Mamba.
	MambaAddr string `json:"mamba_addr,omitempty"`
	// CobraAddr is the host:port devices dial for Cobra (TCP). Cobra
	// uses the Mamba keys.
	CobraAddr string `json:"cobra_addr,omitempty"`
	// WSURL is the WebSocket URL devices dial.
	WSURL string `json:"ws_url,omitempty"`
	// PinOuter is set when the WebSocket's outer TLS uses the server's
	// own key (no CDN).
	PinOuter bool `json:"pin_outer,omitempty"`
	// KraitMeet, KraitRoom and KraitSTUN are where devices find the
	// server without an open port. They come from the server's config
	// when an invite is made; the endpoints file does not hold them.
	KraitMeet string   `json:"krait_meet,omitempty"`
	KraitRoom string   `json:"krait_room,omitempty"`
	KraitSTUN []string `json:"krait_stun,omitempty"`
	// Partial: the invite does not name every protocol the server has. A
	// server that knows no address of its own names only Krait; a device
	// that has the others keeps them.
	Partial bool `json:"partial,omitempty"`
	// Order is the transport order written into device configs.
	Order []string `json:"order"`
}

const (
	serverFile    = "server.json"
	endpointsFile = "endpoints.json"
)

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), mode)
}

func setup(args []string) error {
	role := ""
	if len(args) > 0 && (args[0] == "server" || args[0] == "client") {
		role, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	dir := fs.String("dir", "", "directory to write the files into (default snakey-server or snakey-client)")
	fs.Parse(args)
	in := bufio.NewReader(os.Stdin)
	if role == "" {
		w := &wizard{in: in, out: os.Stdout}
		i, err := w.choose("What is this machine?", []string{
			"The server: the machine devices connect to",
			"A device: it connects to a server that is already set up",
		}, 0)
		if err != nil {
			return err
		}
		role = []string{"server", "client"}[i]
		w.say("")
	}
	if *dir == "" {
		*dir = "snakey-" + role
	}
	if role == "client" {
		return runClientSetup(in, os.Stdout, *dir)
	}
	return runSetup(in, os.Stdout, *dir)
}

// invitePrefix starts an invite: everything a device needs to know about a
// server, as one line to copy. It holds the knock key and the WebSocket
// path, so it is a secret, but it holds no private key and is the same for
// every device.
const invitePrefix = "snakey-invite:"

type invite struct {
	Version   int    `json:"v"`
	ServerPin string `json:"server_pin"`
	KnockKey  string `json:"knock_key,omitempty"`
	// MambaKey is the server's Mamba public key, for Mamba, Cobra and
	// Krait.
	MambaKey  string    `json:"mamba_key,omitempty"`
	Endpoints endpoints `json:"endpoints"`
}

// newInvite builds the invite of a server config.
func newInvite(c *serverConfig, serverPin string, ep endpoints) invite {
	i := invite{Version: 1, ServerPin: serverPin, KnockKey: c.KnockKey, Endpoints: ep}
	i.Endpoints.KraitMeet, i.Endpoints.KraitRoom, i.Endpoints.KraitSTUN = "", "", nil
	if ep.MambaAddr != "" || ep.CobraAddr != "" || c.Krait != nil {
		if k, err := mamba.ParseKey(c.MambaKey); err == nil {
			if c.Krait != nil {
				i.Endpoints.KraitMeet, i.Endpoints.KraitRoom, i.Endpoints.KraitSTUN = c.Krait.Meet, krait.Room(k), c.Krait.STUN
				// The endpoints file, written by the wizard, does not
				// name Krait if it was added to the config later. An
				// order of Boa alone is a choice to stay behind a CDN:
				// Krait would show devices the server's address.
				if o := i.Endpoints.Order; len(o) > 0 && !slices.Contains(o, "krait") && !slices.Equal(o, []string{"ws"}) {
					i.Endpoints.Order = slices.Insert(slices.Clone(o), slices.Index(o, "mamba")+1, "krait")
				}
			}
			if pub, err := mamba.PublicKey(k); err == nil {
				i.MambaKey = pub.String()
			}
		}
	}
	return i
}

func (i invite) String() string {
	b, _ := json.Marshal(i)
	return invitePrefix + base64.RawURLEncoding.EncodeToString(b)
}

func parseInvite(s string) (invite, error) {
	var i invite
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), invitePrefix)
	if !ok {
		return i, errors.New("an invite starts with " + invitePrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(b, &i) != nil {
		return i, errors.New("the invite is damaged; copy the whole line")
	}
	if i.Version != 1 {
		return i, fmt.Errorf("this invite is version %d; this program understands version 1", i.Version)
	}
	if !auth.ValidPin(i.ServerPin) {
		return i, errors.New("the invite has no valid server pin")
	}
	if i.Endpoints.QUICAddr == "" && i.Endpoints.WSURL == "" && i.Endpoints.MambaAddr == "" && i.Endpoints.CobraAddr == "" && i.Endpoints.KraitMeet == "" {
		return i, errors.New("the invite names no way to reach the server")
	}
	if i.Endpoints.MambaAddr != "" || i.Endpoints.CobraAddr != "" || i.Endpoints.KraitMeet != "" {
		if _, err := mamba.ParseKey(i.MambaKey); err != nil {
			return i, errors.New("the invite has no valid Mamba key")
		}
	}
	if i.Endpoints.QUICAddr != "" {
		if _, err := auth.ParseKnockKey(i.KnockKey); err != nil {
			return i, errors.New("the invite has no valid knock key")
		}
	}
	return i, nil
}

// runClientSetup is the device's wizard.
func runClientSetup(in io.Reader, out io.Writer, dir string) error {
	return clientSetup(in, out, dir, false)
}

// clientSetup is runClientSetup; with next, the device is a server that
// passes its own devices' traffic on (snakey next set).
func clientSetup(in io.Reader, out io.Writer, dir string, next bool) error {
	w := newWizard(in, out)
	if _, err := os.Stat(filepath.Join(dir, "client.json")); err == nil {
		return fmt.Errorf("%s already holds a device setup; pick another -dir or remove it first", dir)
	}
	if next {
		w.say("The next server: this server becomes a device of it.")
	} else {
		w.say("snakey device setup")
		w.say("This makes this device's key and writes its config.")
	}
	w.say("Press Enter to take the answer in [brackets].")
	w.say("")

	name, err := w.askValid("Name for this device (the server will list it under this name)", "", checkName)
	if err != nil {
		return err
	}

	var inv invite
	var paired *pairedServer
	var certPEM, keyPEM []byte
	var pin string
	var mambaPriv *mamba.Key
	w.say("")
	w.say("The easiest way: run  snakey device pair  on the server (or open \"Pair a device\"")
	w.say("on the router page), then press Enter here and type the icons it shows.")
	w.say("Other ways: paste the server's invite (snakey device invite), or type manual.")
	raw, err := w.askValid("Press Enter to pair by icons, or paste the invite", "", func(s string) error {
		if s == "" || strings.EqualFold(s, "manual") {
			return nil
		}
		var err error
		inv, err = parseInvite(s)
		return err
	})
	if err != nil {
		return err
	}
	switch {
	case raw == "":
		// The device's keys are made first: they cross over during pairing.
		if certPEM, keyPEM, pin, err = auth.GenerateIdentity(name); err != nil {
			return err
		}
		priv, pub, err := mamba.GenerateKey()
		if err != nil {
			return err
		}
		mambaPriv = &priv
		res, err := pairWithServer(w, pair.Device{Name: name, Pin: pin, MambaKey: pub.String()}, nearbyBrowse)
		if err != nil {
			return err
		}
		inv, paired = res.inv, &res
	case strings.EqualFold(raw, "manual"):
		if inv, err = askServerDetails(w); err != nil {
			return err
		}
	}
	ep := inv.Endpoints

	cc := clientConfig{
		Identity:  identityConfig{Cert: name + ".crt", Key: name + ".key"},
		ServerPin: inv.ServerPin,
	}
	if ep.QUICAddr != "" {
		cc.QUIC = &quicClientConfig{Addr: ep.QUICAddr, KnockKey: inv.KnockKey}
	}
	if ep.WSURL != "" {
		cc.WS = &wsClientConfig{URL: ep.WSURL, PinOuter: ep.PinOuter}
	}
	mambaPub, err := addMambaBlocks(&cc, ep, inv.MambaKey, mambaPriv)
	if err != nil {
		return err
	}
	if cc.Transports, err = chooseTransports(w, cc, ep.Order); err != nil {
		return err
	}
	routes := false
	if !next {
		w.say("")
		if routes, err = w.yesNo("Let the server decide which traffic goes through the tunnel?", true); err != nil {
			return err
		}
	}
	cc.NoRoutes = !routes
	if routes {
		ks, err := w.yesNo("Block that traffic whenever the tunnel is down (kill switch)?", true)
		if err != nil {
			return err
		}
		cc.NoKillSwitch = !ks
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if certPEM == nil {
		if certPEM, keyPEM, pin, err = auth.GenerateIdentity(name); err != nil {
			return err
		}
	}
	if err := writeNew(filepath.Join(dir, name+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, name+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "client.json"), cc, 0o600); err != nil {
		return err
	}
	var check clientConfig
	if _, err := loadConfig(filepath.Join(dir, "client.json"), &check); err != nil {
		return err
	}

	w.say("")
	w.say("Done. Files are in %s. The private key stays on this device.", dir)
	if paired != nil {
		w.say("The server allows this device as %q.", paired.name)
		if next {
			return nil
		}
		w.say("Connect (as root, it creates a network interface):")
		w.say("  snakey client -config %s", filepath.Join(dir, "client.json"))
		w.say("or keep it connected from boot on (systemd or launchd):")
		w.say("  sudo snakey service install client -config %s", filepath.Join(dir, "client.json"))
		return nil
	}
	w.say("")
	if next {
		w.say("On the next server, allow this one:")
		w.say("  snakey device add %s", name)
		w.say("and when it asks for the device code, paste this one line (nothing in it is secret):")
		w.say("  %s", deviceCode{Version: 1, Name: name, Pin: pin, MambaKey: mambaPub})
		w.say("")
		return nil
	}
	w.say("1. On the server, allow this device:")
	w.say("     snakey device add %s", name)
	w.say("   and when it asks for the device code, paste this one line:")
	w.say("     %s", deviceCode{Version: 1, Name: name, Pin: pin, MambaKey: mambaPub})
	w.say("   (it holds this device's pin %s", pin)
	if mambaPub != "" {
		w.say("   and its Mamba key %s", mambaPub)
	}
	w.say("   and nothing secret), then reload the server (snakey service reload server).")
	w.say("2. Here, connect (as root, it creates a network interface):")
	w.say("     snakey client -config %s", filepath.Join(dir, "client.json"))
	w.say("   or keep it connected from boot on (systemd or launchd):")
	w.say("     sudo snakey service install client -config %s", filepath.Join(dir, "client.json"))
	w.say("")
	w.say("Until step 1 is done the server refuses this device.")
	return nil
}

// chooseTransports asks which of the offered protocols a device uses. The
// first choice tries them all, fastest first; the others pick one.
func chooseTransports(w *wizard, cc clientConfig, order []string) ([]string, error) {
	var all []string
	for _, n := range defaultOrder {
		if n == "mamba" && cc.Mamba != nil || n == "cobra" && cc.Cobra != nil || n == "krait" && cc.Krait != nil || n == "quic" && cc.QUIC != nil || n == "ws" && cc.WS != nil {
			all = append(all, n)
		}
	}
	if len(all) == 1 {
		return all, nil
	}
	label := map[string]string{
		"mamba": "Mamba only (plain UDP, smallest overhead)",
		"krait": "Krait only (UDP straight to the server, found through a meeting point; no open port)",
		"cobra": "Cobra only (plain TCP, for networks that block UDP)",
		"quic":  "Viper only (HTTP/3 over UDP)",
		"ws":    "Boa only (WebSocket; slower; behind a CDN this device never contacts the server's own address)",
	}
	var names []string
	for _, n := range all {
		names = append(names, transport.ProtocolName(n))
	}
	opts := []string{"All of them, in this order: " + strings.Join(names, ", then ")}
	choices := [][]string{all}
	// Boa first among the single choices: it is the one picked to stay
	// hidden.
	for _, n := range []string{"ws", "mamba", "krait", "cobra", "quic"} {
		if slices.Contains(all, n) {
			opts = append(opts, label[n])
			choices = append(choices, []string{n})
		}
	}
	def := 0
	if len(order) == 1 {
		for i, c := range choices {
			if i > 0 && c[0] == order[0] {
				def = i
			}
		}
	}
	w.say("")
	i, err := w.choose(fmt.Sprintf("This server offers %d ways in. Which should this device use?", len(all)), opts, def)
	if err != nil {
		return nil, err
	}
	return choices[i], nil
}

// askServerDetails is the long way round for a device without an invite.
func askServerDetails(w *wizard) (invite, error) {
	inv := invite{Version: 1}
	var err error
	if inv.ServerPin, err = w.askValid("Server's pin (sha256:…, shown when the server starts)", "", func(s string) error {
		if !auth.ValidPin(s) {
			return errors.New("a pin looks like sha256:… followed by 43 characters")
		}
		return nil
	}); err != nil {
		return inv, err
	}
	for inv.Endpoints.QUICAddr == "" && inv.Endpoints.WSURL == "" {
		fast, err := w.yesNo("Does the server offer the fast UDP path?", true)
		if err != nil {
			return inv, err
		}
		if fast {
			if inv.Endpoints.QUICAddr, err = w.askValid("Server's address and UDP port (for example home.example.com:443)", "", func(s string) error {
				if _, _, err := net.SplitHostPort(s); err != nil {
					return errors.New("type host:port")
				}
				return nil
			}); err != nil {
				return inv, err
			}
			if inv.KnockKey, err = w.askValid("Knock key (knock_key in the server's config)", "", func(s string) error {
				_, err := auth.ParseKnockKey(s)
				return err
			}); err != nil {
				return inv, err
			}
		}
		ws, err := w.yesNo("Does the server offer the WebSocket path?", !fast)
		if err != nil {
			return inv, err
		}
		if ws {
			if inv.Endpoints.WSURL, err = w.askValid("WebSocket URL (wss://host/path)", "", func(s string) error {
				if !strings.HasPrefix(s, "wss://") || len(s) < len("wss://a/b") {
					return errors.New("type a URL that starts with wss://")
				}
				return nil
			}); err != nil {
				return inv, err
			}
			direct, err := w.yesNo("Does that URL go straight to the server, with no Cloudflare or other CDN in front?", false)
			if err != nil {
				return inv, err
			}
			inv.Endpoints.PinOuter = direct
		}
		if !fast && !ws {
			w.say("  The server must offer at least one of the two.")
		}
	}
	return inv, nil
}

func runSetup(in io.Reader, out io.Writer, dir string) error {
	w := newWizard(in, out)
	if _, err := os.Stat(filepath.Join(dir, serverFile)); err == nil {
		return fmt.Errorf("%s already holds a server; add devices with: snakey device add -dir %s", dir, dir)
	}

	w.say("snakey server setup")
	w.say("This writes a server config, the server's key, and one folder per device.")
	w.say("Press Enter to take the answer in [brackets].")
	w.say("")

	var (
		c  serverConfig
		ep endpoints
	)

	// 1. Transports.
	w.say("1. How devices connect")
	mode, err := w.choose("Which transports should the server offer?", []string{
		"Both: fast UDP, and WebSocket as the hidden or fallback way",
		"Fast UDP only (fastest; devices dial this server's address)",
		"WebSocket only (slower; can sit behind Cloudflare so the address stays hidden)",
		"Krait only (nothing is opened or changed on the router; needs a meeting point)",
	}, 0)
	if err != nil {
		return err
	}
	useKrait := mode == 3
	useQUIC, useWS := mode == 0 || mode == 1, mode == 0 || mode == 2

	if useKrait {
		w.say("Krait's server and devices both call out to a meeting point, swap their addresses")
		w.say("there, and connect directly. You run the meeting point: snakey meet on any machine")
		w.say("with a public https address, or the one for Cloudflare Workers (docs/KRAIT.md).")
		url, err := w.askValid("The meeting point's address (for example https://meet.example.com)", "", krait.CheckMeet)
		if err != nil {
			return err
		}
		c.Krait = &kraitServerConfig{Meet: url}
		priv, _, err := mamba.GenerateKey()
		if err != nil {
			return err
		}
		c.MambaKey = priv.String()
	}

	if useQUIC {
		port, err := w.askValid("UDP port for the fast path", "443", checkPort)
		if err != nil {
			return err
		}
		host, err := w.askValid("Name or IP address devices use to reach this server", "", checkHost)
		if err != nil {
			return err
		}
		c.QUICListen = ":" + port
		ep.QUICAddr = net.JoinHostPort(host, port)
		knock, err := auth.NewKnockKey()
		if err != nil {
			return err
		}
		c.KnockKey = knock.String()
	}
	useMamba := false
	if useQUIC {
		w.say("Mamba is a second UDP protocol: the smallest overhead per packet (20 bytes),")
		w.say("and a device's first packet already carries data. It has its own keys and port.")
		if useMamba, err = w.yesNo("Offer Mamba too?", true); err != nil {
			return err
		}
	}
	if useMamba {
		port, err := w.askValid("UDP port for Mamba", "7443", func(s string) error {
			if err := checkPort(s); err != nil {
				return err
			}
			if c.QUICListen == ":"+s {
				return errors.New("Viper already uses that UDP port")
			}
			return nil
		})
		if err != nil {
			return err
		}
		host, _, _ := net.SplitHostPort(ep.QUICAddr)
		c.MambaListen = ":" + port
		ep.MambaAddr = net.JoinHostPort(host, port)
		priv, _, err := mamba.GenerateKey()
		if err != nil {
			return err
		}
		c.MambaKey = priv.String()
		w.say("Cobra is the same idea over TCP, for networks that block UDP. It uses the")
		w.say("Mamba keys and several TCP connections at once, so one lost packet stalls less.")
		useCobra, err := w.yesNo("Offer Cobra too?", true)
		if err != nil {
			return err
		}
		if useCobra {
			port, err := w.askValid("TCP port for Cobra", "7443", checkPort)
			if err != nil {
				return err
			}
			c.CobraListen = ":" + port
			ep.CobraAddr = net.JoinHostPort(host, port)
		}
	}
	if useWS {
		front, err := w.choose("What is in front of the WebSocket?", []string{
			"A Cloudflare Tunnel or another CDN (hides this server's address)",
			"Nothing: devices connect straight to this server over TLS",
		}, 0)
		if err != nil {
			return err
		}
		if c.WSPath, err = randomPath(); err != nil {
			return err
		}
		if front == 0 {
			port, err := w.askValid("Local TCP port the tunnel or CDN forwards to", "8443", checkPort)
			if err != nil {
				return err
			}
			host, err := w.askValid("Public host name of the tunnel or CDN (for example tunnel.example.com)", "", checkHost)
			if err != nil {
				return err
			}
			c.WSListen = "127.0.0.1:" + port
			ep.WSURL = "wss://" + host + c.WSPath
		} else {
			port, err := w.askValid("TCP port for the WebSocket", "443", func(s string) error {
				if err := checkPort(s); err != nil {
					return err
				}
				if c.CobraListen == ":"+s {
					return errors.New("Cobra already uses that TCP port")
				}
				return nil
			})
			if err != nil {
				return err
			}
			def := ""
			if h, _, err := net.SplitHostPort(ep.QUICAddr); err == nil {
				def = h
			}
			host, err := w.askValid("Name or IP address devices use to reach this server", def, checkHost)
			if err != nil {
				return err
			}
			c.WSListen = ":" + port
			c.WSTLS = true
			ep.PinOuter = true
			ep.WSURL = "wss://" + net.JoinHostPort(host, port) + c.WSPath
		}
	}
	switch {
	case useQUIC && useWS:
		pref, err := w.choose("Which should devices try first?", []string{
			"Fast UDP, then WebSocket if UDP does not work",
			"WebSocket only by default (the fast path stays available, devices opt in)",
		}, 0)
		if err != nil {
			return err
		}
		ep.Order = []string{"quic", "ws"}
		if pref == 1 {
			ep.Order = []string{"ws"}
		}
	case useQUIC:
		ep.Order = []string{"quic"}
	case useKrait:
		ep.Order = []string{"krait"}
	default:
		ep.Order = []string{"ws"}
	}
	if useMamba && ep.Order[0] != "ws" {
		first := []string{"mamba"}
		if ep.CobraAddr != "" {
			first = append(first, "cobra")
		}
		ep.Order = append(first, ep.Order...)
	}

	// 2. Addresses.
	w.say("")
	w.say("2. The tunnel's own network")
	w.say("Pick a private range that is not used at home or where the devices roam.")
	var gw netip.Prefix
	if _, err := w.askValid("Server's address in the tunnel, with prefix length", "10.99.0.1/24", func(s string) error {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p.Bits() > 30 || p.Bits() < 8 {
			return errors.New("type an IPv4 address with a prefix length from 8 to 30, like 10.99.0.1/24")
		}
		if p.Addr() == p.Masked().Addr() {
			return errors.New("that is the network's own address; use a host address such as .1")
		}
		gw = p
		return nil
	}); err != nil {
		return err
	}
	c.Addresses = []netip.Prefix{gw}

	reach, err := w.choose("What should devices reach through the tunnel?", []string{
		"The server's local network (for example the home LAN)",
		"Everything: all of a device's IPv4 traffic goes through the server",
		"Only the server itself",
	}, 0)
	if err != nil {
		return err
	}
	switch reach {
	case 0:
		var lan netip.Prefix
		if _, err := w.askValid("Local network to reach (for example 192.168.1.0/24)", "", func(s string) error {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				return errors.New("type an IPv4 network like 192.168.1.0/24")
			}
			if p.Masked().Overlaps(gw.Masked()) {
				return errors.New("that overlaps the tunnel's own network; pick another range for the tunnel or for this")
			}
			lan = p.Masked()
			return nil
		}); err != nil {
			return err
		}
		c.Routes = []netip.Prefix{gw.Masked(), lan}
	case 1:
		c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	if _, err := w.askValid("DNS server for devices inside the tunnel (Enter for none)", "", func(s string) error {
		if s == "" {
			return nil
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return errors.New("type an IP address, or press Enter")
		}
		c.DNS = []netip.Addr{a}
		return nil
	}); err != nil {
		return err
	}

	// 3. Keys and files.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	certPEM, keyPEM, serverPin, err := auth.GenerateIdentity("server")
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, "server.crt"), certPEM, 0o644); err != nil {
		return err
	}
	c.Identity = identityConfig{Cert: "server.crt", Key: "server.key"}

	// 4. Devices.
	w.say("")
	w.say("3. Devices")
	w.say("Each device gets its own key. Add more later with: snakey device add -dir %s", dir)
	w.say("A device can also set itself up with: snakey setup client")
	sayInvite(w, newInvite(&c, serverPin, ep))
	var made []string
	for {
		name, err := w.askValid("Name of a device to add now (Enter to finish)", "", func(s string) error {
			if s == "" {
				return nil
			}
			return checkDeviceName(&c, s)
		})
		if err != nil {
			return err
		}
		if name == "" {
			break
		}
		if err := enroll(w, dir, &c, ep, serverPin, name); err != nil {
			return err
		}
		made = append(made, name)
	}

	if err := writeJSON(filepath.Join(dir, endpointsFile), ep, 0o600); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, serverFile), c, 0o600); err != nil {
		return err
	}
	// Read it back the way the server will, so a config the server would
	// refuse is caught here.
	var check serverConfig
	if _, err := loadConfig(filepath.Join(dir, serverFile), &check); err != nil {
		return err
	}
	if _, _, _, _, err := check.build(); err != nil {
		return err
	}

	w.say("")
	w.say("Done. Files are in %s", dir)
	w.say("")
	w.say("Start the server (as root, it creates a network interface):")
	w.say("  snakey server -config %s", filepath.Join(dir, serverFile))
	w.say("or run it from boot on (systemd or launchd):")
	w.say("  sudo snakey service install server -config %s", filepath.Join(dir, serverFile))
	w.say("")
	w.say("Still to do by hand:")
	n := 1
	if useQUIC {
		w.say("  %d. Let UDP port %s in through the firewall, and forward it if the server is behind a router.", n, c.QUICListen[1:])
		n++
	}
	if useMamba {
		w.say("  %d. Let UDP port %s (Mamba) in through the firewall, and forward it if the server is behind a router.", n, c.MambaListen[1:])
		n++
	}
	if useKrait {
		k, _ := mamba.ParseKey(c.MambaKey)
		w.say("  %d. Let the meeting point serve this server's room (keep the name private):", n)
		w.say("       %s", krait.Room(k))
		n++
	}
	if useWS && !c.WSTLS {
		w.say("  %d. Point the tunnel or CDN host name at http://%s", n, c.WSListen)
		w.say("     (WebSockets must be allowed; nothing has to be opened on the firewall for a Cloudflare Tunnel).")
		n++
	}
	if useWS && c.WSTLS {
		w.say("  %d. Let TCP port %s in through the firewall, and forward it if the server is behind a router.", n, c.WSListen[1:])
		n++
	}
	if reach != 2 {
		w.say("  %d. Let the server pass traffic on. On Linux:", n)
		w.say("       sysctl -w net.ipv4.ip_forward=1")
		w.say("       iptables -t nat -A POSTROUTING -s %s -j MASQUERADE", gw.Masked())
		n++
	}
	if len(made) > 0 {
		w.say("  %d. Copy each device's folder to that device, then run there:", n)
		for _, name := range made {
			w.say("       snakey client -config %s", filepath.Join(name, "client.json"))
		}
		w.say("     The folders under %s hold private keys: move them, do not leave copies.", filepath.Join(dir, "devices"))
		n++
	}
	w.say("  %d. For any other device, run this on the device and paste the invite below:", n)
	w.say("       snakey setup client")
	w.say("")
	w.say("Invite (keep it private: it lets a device find and knock on this server,")
	w.say("but a device still needs its key allowed with snakey device add):")
	w.say("%s", newInvite(&c, serverPin, ep))
	return nil
}

func checkDeviceName(c *serverConfig, s string) error {
	if err := checkName(s); err != nil {
		return err
	}
	for _, d := range c.Devices {
		if d.Name == s {
			return errors.New("that name is already used")
		}
	}
	return nil
}

// nextAddress returns the lowest free host address in the tunnel network.
func nextAddress(c *serverConfig) (netip.Addr, error) {
	if len(c.Addresses) == 0 {
		return netip.Addr{}, errors.New("the server config has no tunnel address")
	}
	network := c.Addresses[0].Masked()
	used := map[netip.Addr]bool{c.Addresses[0].Addr(): true}
	for _, d := range c.Devices {
		for _, a := range d.Addresses {
			used[a] = true
		}
	}
	a := network.Addr().Next()
	for ; network.Contains(a); a = a.Next() {
		// Skip the broadcast address: the last one of the network.
		if !network.Contains(a.Next()) {
			break
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("the tunnel network has no free address left")
}

// checkNewMambaKey refuses a device Mamba key another device already has.
func checkNewMambaKey(c *serverConfig, key string) error {
	if key == "" {
		return nil
	}
	for _, d := range c.Devices {
		if d.MambaKey == key {
			return fmt.Errorf("device %q already has that Mamba key", d.Name)
		}
	}
	return nil
}

// sayInvite prints the invite with what a device does with it, so the
// server's owner has it before being asked for the device's code: a device
// that makes its own key (a snake router, the snake app, snakey setup
// client) needs the invite first and only then shows its code.
func sayInvite(w *wizard, inv invite) {
	w.say("")
	w.say("A device that makes its own key needs this invite first:")
	w.say("%s", inv)
	w.say("Paste it on the device (snake router: VPN tunnels, snakey; snake app; or snakey setup client).")
	w.say("It then shows a device code (snakey-device:…) to paste below.")
	w.say("")
}

// enroll adds one device to the server config and writes its folder. The
// device's key is either made here, or made on the device, in which case
// only its pin comes in.
func enroll(w *wizard, dir string, c *serverConfig, ep endpoints, serverPin, name string) error {
	addr, err := nextAddress(c)
	if err != nil {
		return err
	}
	var code deviceCode
	pin, err := w.askValid(
		fmt.Sprintf("  Device code or pin of %s, if it made its own key (Enter to make its key here instead)", name),
		"", func(s string) error {
			if isDeviceCode(s) {
				var err error
				if code, err = parseDeviceCode(s); err != nil {
					return err
				}
				if err := checkNewMambaKey(c, code.MambaKey); err != nil {
					return err
				}
				s = code.Pin
			} else if s != "" && !auth.ValidPin(s) {
				return errors.New("paste the device code (snakey-device:…) or the pin (sha256:…) the device shows")
			}
			for _, d := range c.Devices {
				if s != "" && d.Pin == s {
					return fmt.Errorf("device %q already has that pin", d.Name)
				}
			}
			return nil
		})
	if err != nil {
		return err
	}
	if pin != "" {
		// The device made its own key and config; the server only needs
		// to list it.
		var mk string
		if isDeviceCode(pin) {
			pin, mk = code.Pin, code.MambaKey
		} else if c.MambaKey != "" {
			if mk, err = w.askValid(fmt.Sprintf("  Mamba key of %s (shown next to its pin; Enter if it has none)", name), "", func(s string) error {
				if s == "" {
					return nil
				}
				if _, err := mamba.ParseKey(s); err != nil {
					return errors.New("a Mamba key is 44 characters of base64, shown next to the device's pin")
				}
				return checkNewMambaKey(c, s)
			}); err != nil {
				return err
			}
		}
		c.Devices = append(c.Devices, deviceConfig{Name: name, Pin: pin, MambaKey: mk, Addresses: []netip.Addr{addr}})
		w.say("  %s: allowed, address %s", name, addr)
		if c.MambaKey != "" && mk == "" {
			w.say("  %s has no Mamba key here, so Mamba refuses it: a device that tries Mamba first", name)
			w.say("  waits for it to time out. Add its Mamba key, or set the device to Viper or Boa.")
		}
		return nil
	}
	devDir := filepath.Join(dir, "devices", name)
	if err := os.MkdirAll(devDir, 0o700); err != nil {
		return err
	}
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(devDir, name+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(devDir, name+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	ep = newInvite(c, serverPin, ep).Endpoints // with Krait's
	cc := clientConfig{
		Identity:   identityConfig{Cert: name + ".crt", Key: name + ".key"},
		ServerPin:  serverPin,
		Transports: ep.Order,
	}
	if ep.QUICAddr != "" {
		cc.QUIC = &quicClientConfig{Addr: ep.QUICAddr, KnockKey: c.KnockKey}
	}
	if ep.WSURL != "" {
		cc.WS = &wsClientConfig{URL: ep.WSURL, PinOuter: ep.PinOuter}
	}
	var mambaPub string
	if c.MambaKey != "" {
		if mambaPub, err = addMambaBlocks(&cc, ep, newInvite(c, serverPin, ep).MambaKey, nil); err != nil {
			return err
		}
	}
	if err := writeJSON(filepath.Join(devDir, "client.json"), cc, 0o600); err != nil {
		return err
	}
	c.Devices = append(c.Devices, deviceConfig{Name: name, Pin: pin, MambaKey: mambaPub, Addresses: []netip.Addr{addr}})
	w.say("  %s: address %s, key and config written to %s", name, addr, devDir)
	return nil
}

// addMambaBlocks gives a device config its Mamba, Cobra and Krait blocks, with a
// new Mamba key pair shared by all, and returns the public key ("" when
// the server offers none of them).
func addMambaBlocks(cc *clientConfig, ep endpoints, serverKey string, have *mamba.Key) (string, error) {
	if ep.MambaAddr == "" && ep.CobraAddr == "" && ep.KraitMeet == "" {
		return "", nil
	}
	var priv, pub mamba.Key
	var err error
	if have != nil {
		priv = *have
		pub, err = mamba.PublicKey(priv)
	} else {
		priv, pub, err = mamba.GenerateKey()
	}
	if err != nil {
		return "", err
	}
	if ep.MambaAddr != "" {
		cc.Mamba = &mambaClientConfig{Addr: ep.MambaAddr, ServerKey: serverKey, Key: priv.String()}
	}
	if ep.CobraAddr != "" {
		cc.Cobra = &cobraClientConfig{Addr: ep.CobraAddr}
		if cc.Mamba == nil {
			cc.Cobra.ServerKey, cc.Cobra.Key = serverKey, priv.String()
		}
	}
	if ep.KraitMeet != "" {
		cc.Krait = &kraitClientConfig{Meet: ep.KraitMeet, Room: ep.KraitRoom, STUN: ep.KraitSTUN}
		if cc.Mamba == nil {
			cc.Krait.ServerKey, cc.Krait.Key = serverKey, priv.String()
		}
	}
	return pub.String(), nil
}
