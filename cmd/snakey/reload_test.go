package main

import (
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A device made from an invite takes that same invite back without any
// change (or every connection would rewrite its file), and follows the
// server when the invite changes.
func TestClientFollowsInvite(t *testing.T) {
	dir := newTestServer(t)
	sc := loadServer(t, dir)
	line := inviteOf(&sc, dir)
	if line == "" {
		t.Fatal("no invite for a server with an endpoints file")
	}
	inv, err := parseInvite(line)
	if err != nil {
		t.Fatal(err)
	}
	cc, _ := loadClient(t, filepath.Join(dir, "devices", "laptop", "client.json"))
	if cc.applyInvite(inv) {
		t.Fatalf("the device's own invite changed its config: %+v", cc)
	}
	if cc.Mamba == nil || cc.QUIC == nil {
		t.Fatalf("test server should offer Mamba and Viper: %+v", cc)
	}
	myKey := cc.Mamba.Key

	// The server moves Mamba to another port and stops offering Viper.
	cc.Transports = []string{"viper", "mamba"}
	inv.Endpoints.MambaAddr = "home.example.com:9443"
	inv.Endpoints.QUICAddr = ""
	if !cc.applyInvite(inv) {
		t.Fatal("a changed invite changed nothing")
	}
	if cc.QUIC != nil || cc.Mamba.Addr != "home.example.com:9443" || cc.Mamba.Key != myKey {
		t.Fatalf("after the change: quic %+v, mamba %+v", cc.QUIC, cc.Mamba)
	}
	if len(cc.Transports) != 1 || cc.Transports[0] != "mamba" {
		t.Fatalf("transports %v, want [mamba]", cc.Transports)
	}
	if _, err := cc.targets(0); err != nil {
		t.Fatalf("no way in after the change: %v", err)
	}

	// A new server key (a regenerated identity) reaches the device too.
	_, _, pin, _ := auth.GenerateIdentity("server")
	inv.ServerPin = pin
	if !cc.applyInvite(inv) || cc.ServerPin != pin {
		t.Fatalf("server pin %s, want %s", cc.ServerPin, pin)
	}

	// A device without a Mamba key cannot take Mamba up: the server would
	// not know it.
	bare := clientConfig{ServerPin: pin}
	bare.applyInvite(inv)
	if bare.Mamba != nil || bare.Cobra != nil {
		t.Fatalf("Mamba added to a device without a Mamba key: %+v", bare)
	}
}

// A reload changes the announced invite only when the endpoints file is
// all that changed; the rest waits for a restart, and the server tells
// its devices the invite on disk as it stops.
func TestReloadAndAnnounceInvite(t *testing.T) {
	dir := newTestServer(t)
	path := filepath.Join(dir, serverFile)
	sc := loadServer(t, dir)
	allow, _, _, _, err := sc.build()
	if err != nil {
		t.Fatal(err)
	}
	live := &liveServer{path: path, dir: dir, base: baseOf(&sc), allow: allow, log: slog.Default()}
	st, _, err := newState(&sc, dir)
	if err != nil {
		t.Fatal(err)
	}
	live.cur.Store(st)
	live.ep = &tunnel.Endpoint{Allow: allow, Lookup: live.lookup, Invite: live.invite}
	first := st.invite
	laptop := auth.Device{Name: "laptop", Pin: sc.Devices[0].Pin}
	if live.invite(laptop) != first || live.invite(auth.Device{Name: "guest", Pin: "x"}) != "" {
		t.Fatal("invite not given to the fixed device only")
	}

	// New host name in the endpoints file: reload announces it.
	var ep endpoints
	loadConfig(filepath.Join(dir, endpointsFile), &ep)
	ep.MambaAddr = "new.example.com:7443"
	writeJSON(filepath.Join(dir, endpointsFile), ep, 0o600)
	if err := live.reload(); err != nil {
		t.Fatal(err)
	}
	second := live.invite(laptop)
	if second == first {
		t.Fatal("reload did not take the new endpoints")
	}

	// A new listen port is a restart's business: reload keeps the invite,
	// stopping announces the one on disk.
	sc.MambaListen = ":9443"
	ep.MambaAddr = "new.example.com:9443"
	writeJSON(path, sc, 0o600)
	writeJSON(filepath.Join(dir, endpointsFile), ep, 0o600)
	if err := live.reload(); err != nil {
		t.Fatal(err)
	}
	if live.invite(laptop) != second {
		t.Fatal("reload announced endpoints that are not listening yet")
	}
	live.announce()
	inv, _ := parseInvite(live.invite(laptop))
	if inv.Endpoints.MambaAddr != "new.example.com:9443" {
		t.Fatalf("announced %+v", inv.Endpoints)
	}
}
