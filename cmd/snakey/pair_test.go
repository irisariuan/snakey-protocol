package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// setupTestServer makes a server with Mamba, Viper and Boa and no devices.
func setupTestServer(t *testing.T) string {
	t.Helper()
	sdir := filepath.Join(t.TempDir(), "srv")
	var out bytes.Buffer
	err := runSetup(answers(
		"", "", "home.example.com", "", "", "", "", "", "", "tunnel.example.com",
		"", "", "", "192.168.1.0/24", "192.168.1.1",
		"", // no device made on the server
	), &out, sdir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	return sdir
}

// fakeAnnouncer stands in for the mDNS responder in tests.
type fakeAnnouncer struct{}

func (fakeAnnouncer) Close() error { return nil }

// Every test in this package runs with a fake announcer, so go test never
// answers mDNS queries on the machine's network with its hostname.
func init() {
	pairAnnounce = func(string, int) (io.Closer, error) { return fakeAnnouncer{}, nil }
}

var iconsRE = regexp.MustCompile(`(?m)^    (\S.* · .*)$`)

// heldListener opens a listener on a free loopback port and makes
// "snakey device pair" use it. The port is taken before the server starts,
// so a device can dial it at once (the kernel queues the connection until
// the server accepts) and nothing has to wait or probe for the server.
func heldListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	old := pairListen
	pairListen = func() (net.Listener, error) { return ln, nil }
	t.Cleanup(func() { pairListen = old })
	return ln
}

// waitServer waits for "snakey device pair" to end once the device side
// has returned. If the device failed before it dialed, the server would
// sit in Accept for the whole pairWait (10 minutes) and go test would die
// on its timeout, so then the listener is closed to free it. A server that
// still does not end is a test failure, not a hang.
func waitServer(t *testing.T, done <-chan error, ln net.Listener, deviceErr error) error {
	t.Helper()
	if deviceErr != nil {
		ln.Close() // ends Accept; harmless once the server has accepted
	}
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
	}
	ln.Close()
	select {
	case err := <-done:
		return fmt.Errorf("server still running 10 s after the device ended (freed by closing its port): %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("server did not end after the device ended (device error: %v)", deviceErr)
		return nil
	}
}

func TestPairByIcons(t *testing.T) {
	sdir := setupTestServer(t)
	ln := heldListener(t)
	addr := ln.Addr().String()
	oldBrowse := nearbyBrowse
	nearbyBrowse = func() []pair.Found {
		return []pair.Found{{Name: "test server", Addr: netip.MustParseAddrPort(addr)}}
	}
	defer func() { nearbyBrowse = oldBrowse }()

	var sout, cout bytes.Buffer
	srvDone := make(chan error, 1)
	go func() { srvDone <- runDevice(answers("y"), &sout, "pair", sdir, "") }()

	cdir := filepath.Join(t.TempDir(), "cli")
	err := runClientSetup(answers(
		"tv",
		"",  // match icons
		"1", // the server found nearby
		"y", // icons match
		"",  // all protocols
		"",  // routes
		"",  // kill switch
	), &cout, cdir)
	srvErr := waitServer(t, srvDone, ln, err)
	if err != nil || srvErr != nil {
		t.Fatalf("device: %v\n%s\nserver: %v\n%s", err, cout.String(), srvErr, sout.String())
	}
	si, ci := iconsRE.FindStringSubmatch(sout.String()), iconsRE.FindStringSubmatch(cout.String())
	if si == nil || ci == nil || si[1] != ci[1] || strings.Count(si[1], "·") != pair.IconCount-1 {
		t.Fatalf("icons: server %q device %q", si, ci)
	}
	sc := loadServer(t, sdir)
	if len(sc.Devices) != 1 || sc.Devices[0].Name != "tv" || sc.Devices[0].MambaKey == "" {
		t.Fatalf("server devices: %+v", sc.Devices)
	}
	cc, pin := loadClient(t, filepath.Join(cdir, "client.json"))
	if sc.Devices[0].Pin != pin {
		t.Fatalf("server has pin %s, device key is %s", sc.Devices[0].Pin, pin)
	}
	if cc.Mamba == nil || cc.QUIC == nil || cc.WS == nil || cc.QUIC.KnockKey != sc.KnockKey {
		t.Fatalf("device config: %+v", cc)
	}
	if !strings.Contains(cout.String(), `allows this device as "tv"`) {
		t.Fatalf("device output:\n%s", cout.String())
	}
}

func TestPairRefusedWhenServerSaysNo(t *testing.T) {
	sdir := setupTestServer(t)
	ln := heldListener(t)
	addr := ln.Addr().String()
	oldBrowse := nearbyBrowse
	nearbyBrowse = func() []pair.Found { return nil }
	defer func() { nearbyBrowse = oldBrowse }()

	var sout, cout bytes.Buffer
	srvDone := make(chan error, 1)
	go func() { srvDone <- runDevice(answers("n"), &sout, "pair", sdir, "") }()
	cdir := filepath.Join(t.TempDir(), "cli")
	err := runClientSetup(answers("tv", "", pairPrefix+addr, "y"), &cout, cdir)
	srvErr := waitServer(t, srvDone, ln, err)
	if err == nil || srvErr == nil {
		t.Fatalf("pairing went through after a no: device %v server %v", err, srvErr)
	}
	// Both sides must have stopped because of the no, not for some other
	// reason (waitServer closes the port when the device fails early).
	if !strings.Contains(err.Error(), "the server's owner said the icons differ") ||
		!strings.Contains(srvErr.Error(), "not added: the icons differ") {
		t.Fatalf("stopped for another reason: device %v\n%s\nserver %v\n%s", err, cout.String(), srvErr, sout.String())
	}
	if len(loadServer(t, sdir).Devices) != 0 {
		t.Fatal("the server added the device after a no")
	}
}

func TestPairTargets(t *testing.T) {
	got, err := pairTargets("snakey-pair:192.168.1.2:7445,home.example.com:7445")
	if err != nil || len(got) != 2 || got[1] != "home.example.com:7445" {
		t.Fatalf("%v %v", got, err)
	}
	got, _ = pairTargets("192.168.1.2")
	if got[0] != "192.168.1.2:7445" {
		t.Fatal(got)
	}
	if _, err := pairTargets(""); err == nil {
		t.Fatal("empty accepted")
	}
}

func TestFreeDeviceName(t *testing.T) {
	c := &serverConfig{Devices: []deviceConfig{{Name: "tv"}, {Name: "tv-2"}}}
	if n := freeDeviceName(c, "tv"); n != "tv-3" {
		t.Fatal(n)
	}
	if n := freeDeviceName(c, "bad name!"); n != "device" {
		t.Fatal(n)
	}
}
