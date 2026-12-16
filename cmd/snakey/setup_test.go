package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// answers joins wizard answers, one per line.
func answers(lines ...string) *strings.Reader {
	return strings.NewReader(strings.Join(lines, "\n") + "\n")
}

var (
	inviteRE = regexp.MustCompile(`(?m)^snakey-invite:\S+$`)
	codeRE   = regexp.MustCompile(`snakey-device:\S+`)
	pinRE    = regexp.MustCompile(`sha256:[A-Za-z0-9+/]{43}`)
)

func loadServer(t *testing.T, dir string) serverConfig {
	t.Helper()
	var c serverConfig
	if _, err := loadConfig(filepath.Join(dir, serverFile), &c); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := c.build(); err != nil {
		t.Fatal(err)
	}
	return c
}

func loadClient(t *testing.T, path string) (clientConfig, string) {
	t.Helper()
	var c clientConfig
	dir, err := loadConfig(path, &c)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Identity.load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := auth.IdentityPin(id)
	if err != nil {
		t.Fatal(err)
	}
	return c, pin
}

func TestSetupServerThenClient(t *testing.T) {
	sdir := filepath.Join(t.TempDir(), "srv")
	var out bytes.Buffer
	err := runSetup(answers(
		"",                 // transports: both
		"",                 // UDP port 443
		"home.example.com", // name for the fast path
		"",                 // offer Mamba: yes
		"443",              // refused: Viper's port
		"",                 // Mamba port 7443
		"",                 // offer Cobra: yes
		"",                 // Cobra port 7443 (TCP)
		"",                 // WebSocket front: Cloudflare Tunnel or CDN
		"",                 // local port 8443
		"tunnel.example.com",
		"",               // devices try fast UDP first
		"",               // tunnel address 10.99.0.1/24
		"",               // reach: local network
		"10.99.0.0/24",   // refused: overlaps the tunnel network
		"192.168.1.0/24", // accepted
		"192.168.1.1",    // DNS
		"laptop",         // a device made on the server
		"",               //   make its key here
		"server",         // refused: reserved name
		"laptop",         // refused: already used
		"",               // finish
	), &out, sdir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sc := loadServer(t, sdir)
	if sc.QUICListen != ":443" || sc.WSListen != "127.0.0.1:8443" || sc.WSTLS || len(sc.WSPath) < 20 {
		t.Fatalf("listeners: %+v", sc)
	}
	if len(sc.Routes) != 2 || sc.Routes[1].String() != "192.168.1.0/24" || len(sc.DNS) != 1 {
		t.Fatalf("routes %v dns %v", sc.Routes, sc.DNS)
	}
	if len(sc.Devices) != 1 || sc.Devices[0].Addresses[0].String() != "10.99.0.2" {
		t.Fatalf("devices: %+v", sc.Devices)
	}
	sid, err := sc.Identity.load(sdir)
	if err != nil {
		t.Fatal(err)
	}
	serverPin, _ := auth.IdentityPin(sid)
	if sc.MambaListen != ":7443" {
		t.Fatalf("mamba_listen = %q", sc.MambaListen)
	}
	smk, err := mamba.ParseKey(sc.MambaKey)
	if err != nil {
		t.Fatal(err)
	}
	smPub, _ := mamba.PublicKey(smk)

	// The device made on the server: its files must agree with the server.
	lc, lpin := loadClient(t, filepath.Join(sdir, "devices", "laptop", "client.json"))
	if lpin != sc.Devices[0].Pin || lc.ServerPin != serverPin || lc.QUIC.KnockKey != sc.KnockKey ||
		lc.QUIC.Addr != "home.example.com:443" || lc.WS.URL != "wss://tunnel.example.com"+sc.WSPath || lc.WS.PinOuter {
		t.Fatalf("laptop config does not match the server: %+v", lc)
	}
	lmk, err := mamba.ParseKey(lc.Mamba.Key)
	if err != nil {
		t.Fatal(err)
	}
	lmPub, _ := mamba.PublicKey(lmk)
	if lc.Mamba.Addr != "home.example.com:7443" || lc.Mamba.ServerKey != smPub.String() || sc.Devices[0].MambaKey != lmPub.String() ||
		strings.Join(lc.Transports, ",") != "mamba,cobra,quic,ws" {
		t.Fatalf("laptop Mamba config does not match the server: %+v %+v", lc.Mamba, lc.Transports)
	}
	// Cobra: same keys, taken from the mamba block.
	if sc.CobraListen != ":7443" || lc.Cobra == nil || lc.Cobra.Addr != "home.example.com:7443" || lc.Cobra.Key != "" {
		t.Fatalf("Cobra: server %q, laptop %+v", sc.CobraListen, lc.Cobra)
	}
	if ct, err := lc.cobraTarget(); err != nil || ct.Key != lmk || ct.ServerKey != smPub {
		t.Fatalf("laptop Cobra target: %+v, %v", ct, err)
	}
	// Secrets must not be readable by others.
	for _, f := range []string{"server.key", serverFile, "devices/laptop/laptop.key", "devices/laptop/client.json"} {
		st, err := os.Stat(filepath.Join(sdir, f))
		if err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s: %v, mode %v", f, err, st.Mode())
		}
	}

	// A second run must not overwrite the server.
	if err := runSetup(answers(""), &bytes.Buffer{}, sdir); err == nil {
		t.Fatal("setup ran over an existing server")
	}

	// The device sets itself up from the invite.
	inv := inviteRE.FindString(out.String())
	if inv == "" {
		t.Fatalf("no invite in the output:\n%s", out.String())
	}
	var inv2 bytes.Buffer
	if err := runDevice(answers(), &inv2, "invite", sdir, ""); err != nil || strings.TrimSpace(inv2.String()) != inv {
		t.Fatalf("device invite: %v, %q", err, inv2.String())
	}
	cdir := filepath.Join(t.TempDir(), "cli")
	var cout bytes.Buffer
	err = runClientSetup(answers(
		"phone",
		"snakey-invite:broken", // refused
		inv,
		"2", // Boa (WebSocket) only
		"",  // routes from the server
		"",  // kill switch on
	), &cout, cdir)
	if err != nil {
		t.Fatalf("%v\n%s", err, cout.String())
	}
	pc, ppin := loadClient(t, filepath.Join(cdir, "client.json"))
	if pc.ServerPin != serverPin || pc.QUIC == nil || pc.QUIC.KnockKey != sc.KnockKey || pc.WS.URL != lc.WS.URL ||
		len(pc.Transports) != 1 || pc.Transports[0] != "ws" || pc.NoRoutes || pc.NoKillSwitch {
		t.Fatalf("phone config: %+v", pc)
	}
	if got := pinRE.FindString(cout.String()); got != ppin {
		t.Fatalf("the wizard printed pin %q, the key's pin is %s", got, ppin)
	}
	pmk, err := mamba.ParseKey(pc.Mamba.Key)
	if err != nil || pc.Mamba.ServerKey != smPub.String() {
		t.Fatalf("phone Mamba config: %+v", pc.Mamba)
	}
	pmPub, _ := mamba.PublicKey(pmk)
	if !strings.Contains(cout.String(), pmPub.String()) {
		t.Fatal("the wizard did not print the Mamba key")
	}
	code, err := parseDeviceCode(codeRE.FindString(cout.String()))
	if err != nil || code.Name != "phone" || code.Pin != ppin || code.MambaKey != pmPub.String() {
		t.Fatalf("the wizard's device code: %+v, %v\n%s", code, err, cout.String())
	}

	// device add shows the invite before it asks for the device's code,
	// and one paste of the code brings the pin and the Mamba key.
	var cdout bytes.Buffer
	if err := runDevice(answers("snakey-device:broken", code.String()), &cdout, "add", sdir, "phone2"); err != nil {
		t.Fatalf("%v\n%s", err, cdout.String())
	}
	if i, a := strings.Index(cdout.String(), inv), strings.Index(cdout.String(), "Device code or pin"); i < 0 || a < i {
		t.Fatalf("device add did not show the invite before asking:\n%s", cdout.String())
	}
	sc = loadServer(t, sdir)
	if last := sc.Devices[len(sc.Devices)-1]; last.Name != "phone2" || last.Pin != ppin || last.MambaKey != pmPub.String() {
		t.Fatalf("after add by code: %+v", sc.Devices)
	}
	if err := runDevice(answers(), &cdout, "remove", sdir, "phone2"); err != nil {
		t.Fatal(err)
	}
	// A pin without a Mamba key on a Mamba server is allowed, with a warning.
	var wout bytes.Buffer
	if err := runDevice(answers(code.Pin, ""), &wout, "add", sdir, "nomamba"); err != nil || !strings.Contains(wout.String(), "Mamba refuses it") {
		t.Fatalf("no Mamba warning: %v\n%s", err, wout.String())
	}
	if err := runDevice(answers(), &wout, "remove", sdir, "nomamba"); err != nil {
		t.Fatal(err)
	}

	// The server allows it by pin, lists it, then removes it.
	var dout bytes.Buffer
	if err := runDevice(answers("not-a-pin", sc.Devices[0].Pin, ppin, "bad", lmPub.String(), pmPub.String()), &dout, "add", sdir, "phone"); err != nil {
		t.Fatalf("%v\n%s", err, dout.String())
	}
	sc = loadServer(t, sdir)
	if len(sc.Devices) != 2 || sc.Devices[1].Pin != ppin || sc.Devices[1].MambaKey != pmPub.String() || sc.Devices[1].Addresses[0].String() != "10.99.0.3" {
		t.Fatalf("after add: %+v", sc.Devices)
	}
	if _, err := os.Stat(filepath.Join(sdir, "devices", "phone")); err == nil {
		t.Fatal("a folder was written for a device that brought its own key")
	}
	if err := runDevice(answers(), &dout, "add", sdir, "phone"); err == nil {
		t.Fatal("a duplicate device name was accepted")
	}
	if err := runDevice(answers(), &dout, "remove", sdir, "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := runDevice(answers(), &dout, "remove", sdir, "nobody"); err == nil {
		t.Fatal("removing an unknown device succeeded")
	}
	sc = loadServer(t, sdir)
	if len(sc.Devices) != 1 || sc.Devices[0].Name != "phone" {
		t.Fatalf("after remove: %+v", sc.Devices)
	}
	// A freed address is used again.
	if err := runDevice(answers(""), &dout, "add", sdir, "tablet"); err != nil {
		t.Fatal(err)
	}
	if sc = loadServer(t, sdir); sc.Devices[1].Addresses[0].String() != "10.99.0.2" {
		t.Fatalf("tablet address: %v", sc.Devices[1].Addresses)
	}
}

func TestSetupVariants(t *testing.T) {
	// WebSocket only, straight to the server, all traffic.
	dir := filepath.Join(t.TempDir(), "a")
	var out bytes.Buffer
	if err := runSetup(answers("3", "2", "8444", "203.0.113.5", "10.50.0.1/24", "2", "", "pad", "", ""), &out, dir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sc := loadServer(t, dir)
	if sc.QUICListen != "" || sc.KnockKey != "" || !sc.WSTLS || sc.WSListen != ":8444" ||
		len(sc.Routes) != 1 || sc.Routes[0].String() != "0.0.0.0/0" {
		t.Fatalf("%+v", sc)
	}
	cc, _ := loadClient(t, filepath.Join(dir, "devices", "pad", "client.json"))
	if cc.QUIC != nil || !cc.WS.PinOuter || !strings.HasPrefix(cc.WS.URL, "wss://203.0.113.5:8444/") {
		t.Fatalf("%+v", cc)
	}

	// Fast path only, no devices yet, then a device by hand without an invite.
	dir = filepath.Join(t.TempDir(), "b")
	out.Reset()
	if err := runSetup(answers("2", "4433", "home.example.com", "n", "", "3", "", ""), &out, dir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sc = loadServer(t, dir)
	if sc.WSListen != "" || sc.QUICListen != ":4433" || sc.MambaListen != "" || len(sc.Devices) != 0 || len(sc.Routes) != 0 {
		t.Fatalf("%+v", sc)
	}
	sid, _ := sc.Identity.load(dir)
	spin, _ := auth.IdentityPin(sid)
	cdir := filepath.Join(t.TempDir(), "c")
	out.Reset()
	if err := runClientSetup(answers("box", "manual", "nonsense", spin, "y", "home.example.com", "home.example.com:4433", sc.KnockKey, "n", "n"), &out, cdir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	cc, _ = loadClient(t, filepath.Join(cdir, "client.json"))
	if cc.WS != nil || cc.QUIC.Addr != "home.example.com:4433" || cc.ServerPin != spin || !cc.NoRoutes {
		t.Fatalf("%+v", cc)
	}
	// Input that ends early is an error, not a half-written setup.
	if err := runSetup(answers("1"), &out, filepath.Join(t.TempDir(), "d")); err == nil {
		t.Fatal("setup finished without its answers")
	}
}
