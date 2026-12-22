package main

import (
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// kraitOnlyServer runs the setup wizard for a server that opens no port,
// with one device, "laptop".
func kraitOnlyServer(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "srv")
	var out bytes.Buffer
	if err := runSetup(answers("4", "http://meet.example.com", "https://meet.example.com", "10.50.0.1/24", "1", "192.168.1.0/24", "", "laptop", "", ""), &out, dir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sc := loadServer(t, dir)
	k, err := mamba.ParseKey(sc.MambaKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), krait.Room(k)) {
		t.Fatalf("the wizard did not say which room to allow:\n%s", out.String())
	}
	return dir
}

func TestSetupKraitOnly(t *testing.T) {
	dir := kraitOnlyServer(t)
	sc := loadServer(t, dir)
	if sc.Krait == nil || sc.Krait.Meet != "https://meet.example.com" || sc.QUICListen+sc.WSListen+sc.MambaListen+sc.CobraListen != "" {
		t.Fatalf("%+v", sc)
	}
	cc, _ := loadClient(t, filepath.Join(dir, "devices", "laptop", "client.json"))
	key, _ := mamba.ParseKey(sc.MambaKey)
	if cc.Krait == nil || cc.Krait.Room != krait.Room(key) || cc.Mamba != nil || cc.QUIC != nil || cc.WS != nil {
		t.Fatalf("%+v", cc)
	}
	ts, err := cc.targets(0)
	if err != nil || len(ts) != 1 || ts[0].Krait == nil {
		t.Fatalf("targets %+v, %v", ts, err)
	}
	server, _ := mamba.PublicKey(key)
	device, _ := mamba.PublicKey(ts[0].Krait.Key)
	if ts[0].Krait.ServerKey != server || sc.Devices[0].MambaKey != device.String() {
		t.Fatal("the device and the server do not have each other's keys")
	}
	// Every name the dial looks up is looked up before the tunnel goes up.
	if h := targetHosts(ts[0]); !slices.Equal(h, []string{"meet.example.com", "stun.cloudflare.com"}) {
		t.Fatalf("hosts %v", h)
	}
	if p := protocols(&sc, sc.Devices[0]); p != "Krait" {
		t.Fatalf("protocols %q", p)
	}
}

func TestInviteCarriesKrait(t *testing.T) {
	dir := kraitOnlyServer(t)
	sc := loadServer(t, dir)
	inv, err := parseInvite(inviteOf(&sc, dir))
	if err != nil {
		t.Fatal(err)
	}
	cc, _ := loadClient(t, filepath.Join(dir, "devices", "laptop", "client.json"))
	if cc.applyInvite(inv) {
		t.Fatalf("the device's own invite changed its config: %+v", cc)
	}
	myKey := cc.Krait.Key

	// The meeting point moves, and Mamba is offered as well.
	inv.Endpoints.KraitMeet = "https://meet2.example.com"
	inv.Endpoints.MambaAddr = "home.example.com:7443"
	if !cc.applyInvite(inv) || cc.Krait.Meet != "https://meet2.example.com" {
		t.Fatalf("%+v", cc.Krait)
	}
	if cc.Mamba == nil || cc.Mamba.Key != myKey {
		t.Fatalf("Mamba did not get the device's key: %+v", cc.Mamba)
	}
	cc.Transports = nil
	ts, err := cc.targets(0)
	if err != nil || len(ts) != 2 || ts[0].Mamba == nil || ts[1].Krait == nil {
		t.Fatalf("targets %+v, %v", ts, err)
	}

	// Krait goes away; the choice of protocols loses it.
	cc.Transports = []string{"krait", "mamba"}
	inv.Endpoints.KraitMeet, inv.Endpoints.KraitRoom = "", ""
	if !cc.applyInvite(inv) || cc.Krait != nil || !slices.Equal(cc.Transports, []string{"mamba"}) {
		t.Fatalf("%+v %v", cc.Krait, cc.Transports)
	}
}

// Krait added by hand to a server whose endpoints file has an order.
func TestKraitAddedLater(t *testing.T) {
	c := serverConfig{MambaKey: loadServer(t, kraitOnlyServer(t)).MambaKey, Krait: &kraitServerConfig{Meet: "https://m"}}
	for _, x := range [][2][]string{{{"mamba", "quic"}, {"mamba", "krait", "quic"}}, {{"quic", "ws"}, {"krait", "quic", "ws"}}, {{"ws"}, {"ws"}}, {nil, nil}} {
		if got := newInvite(&c, "pin", endpoints{Order: x[0]}).Endpoints.Order; !slices.Equal(got, x[1]) {
			t.Errorf("order %v became %v, want %v", x[0], got, x[1])
		}
	}
}

// A device set up from an invite line (its key made on the device).
func TestClientSetupWithKraitInvite(t *testing.T) {
	dir := kraitOnlyServer(t)
	sc := loadServer(t, dir)
	line := inviteOf(&sc, dir)
	var out bytes.Buffer
	cdir := filepath.Join(t.TempDir(), "c")
	if err := runClientSetup(answers("box", line, "", "", "", ""), &out, cdir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	cc, _ := loadClient(t, filepath.Join(cdir, "client.json"))
	if cc.Krait == nil || cc.Krait.Key == "" {
		t.Fatalf("%+v\n%s", cc, out.String())
	}
}

// Passes do not carry Krait, so its name must not be in their order.
func TestTokenLeavesKraitOut(t *testing.T) {
	is := &clientConfig{ServerPin: "pin", Krait: &kraitClientConfig{Meet: "https://m", Room: "r"},
		WS: &wsClientConfig{URL: "wss://h/x"}, Transports: []string{"krait", "ws"}}
	if tok := tokenFor(is, pass.Issued{ID: "p1", UseBy: time.Unix(100, 0)}, true); !slices.Equal(tok.Order, []string{"ws"}) {
		t.Fatalf("%+v", tok)
	}
}

func TestKraitConfigErrors(t *testing.T) {
	key, pub, _ := mamba.GenerateKey()
	for _, k := range []kraitClientConfig{
		{Meet: "http://meet.example.com", ServerKey: key.String(), Key: key.String()},
		{Meet: "https://meet.example.com"},
	} {
		c := clientConfig{Krait: &k}
		if _, err := c.targets(0); err == nil {
			t.Errorf("%+v was accepted", k)
		}
	}
	for _, k := range []kraitServerConfig{{}, {Meet: "https://m", STUN: []string{"stun.example.com"}}} {
		if k.check() == nil {
			t.Errorf("%+v was accepted", k)
		}
	}
	// A room that is not one is refused before anything is sent.
	tgt := krait.Target{Meet: "https://127.0.0.1:1", Room: "../x", ServerKey: pub, Key: key}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := transport.Dial(ctx, []transport.Target{{Krait: &tgt}}, &tunnel.Dialer{}, 0); err == nil || !strings.Contains(err.Error(), "room") {
		t.Errorf("bad room: %v", err)
	}
}

// An invite that names only Krait, and says so, leaves the device's other
// protocols alone but for the server's new keys.
func TestPartialInvite(t *testing.T) {
	cc := &clientConfig{
		ServerPin: "old", QUIC: &quicClientConfig{Addr: "192.168.1.2:4443", KnockKey: "knock"},
		WS:    &wsClientConfig{URL: "wss://192.168.1.2:4443/p", PinOuter: true},
		Mamba: &mambaClientConfig{Addr: "192.168.1.2:7443", ServerKey: "old", Key: "mine"},
		Cobra: &cobraClientConfig{Addr: "192.168.1.2:7443"},
	}
	inv := invite{Version: 1, ServerPin: "new", MambaKey: "new",
		Endpoints: endpoints{KraitMeet: "https://meet.example.com", KraitRoom: "room", Partial: true, Order: []string{"krait"}}}
	if !cc.applyInvite(inv) || cc.QUIC == nil || cc.WS == nil || cc.Mamba == nil || cc.Cobra == nil || cc.Krait == nil {
		t.Fatalf("a protocol is missing: %+v", cc)
	}
	if cc.ServerPin != "new" || cc.Mamba.ServerKey != "new" || cc.Mamba.Key != "mine" || cc.Mamba.Addr != "192.168.1.2:7443" ||
		cc.QUIC.KnockKey != "knock" || !cc.WS.PinOuter || cc.Krait.Meet != "https://meet.example.com" {
		t.Errorf("%+v %+v %+v", cc.Mamba, cc.QUIC, cc.Krait)
	}
	inv.KnockKey = "knock2"
	if !cc.applyInvite(inv) || cc.QUIC.KnockKey != "knock2" {
		t.Error("the new knock key was not taken")
	}
	// Neither Krait nor a Mamba key in it: both stay as they are.
	bare := invite{Version: 1, ServerPin: "new", Endpoints: endpoints{Partial: true}}
	before := *cc.Krait
	if cc.applyInvite(bare) || cc.Mamba == nil || cc.Cobra == nil || cc.Krait == nil || !reflect.DeepEqual(*cc.Krait, before) {
		t.Errorf("%+v", cc)
	}
	noMamba := &clientConfig{ServerPin: "old", Krait: &kraitClientConfig{Meet: "https://m", Room: "r", ServerKey: "theirs", Key: "mine"}}
	if !noMamba.applyInvite(bare) || noMamba.Krait == nil || noMamba.Krait.ServerKey != "theirs" || noMamba.Krait.Meet != "https://m" {
		t.Errorf("%+v", noMamba.Krait)
	}
	inv.Endpoints.Partial = false
	if !cc.applyInvite(inv) || cc.QUIC != nil || cc.Mamba != nil || cc.Krait == nil || cc.Krait.Key != "mine" {
		t.Errorf("%+v", cc)
	}
}
