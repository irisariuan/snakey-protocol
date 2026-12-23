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
	"sync"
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

// syncBuffer is output that a test reads while it is written.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// shownIcons waits for the icons in a side's output.
func shownIcons(t *testing.T, out *syncBuffer) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if m := iconsRE.FindStringSubmatch(out.String()); m != nil {
			return m[1]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no icons in:\n%s", out.String())
	return ""
}

func nearby(t *testing.T, found ...pair.Found) {
	old := nearbyBrowse
	nearbyBrowse = func() []pair.Found { return found }
	t.Cleanup(func() { nearbyBrowse = old })
}

func TestPairByIcons(t *testing.T) {
	sdir := setupTestServer(t)
	ln := heldListener(t)
	nearby(t, pair.Found{Name: "test server", Addr: netip.MustParseAddrPort(ln.Addr().String())})

	var sout, cout syncBuffer
	srvDone := make(chan error, 1)
	go func() { srvDone <- runDevice(answers(), &sout, "pair", sdir, "") }()
	icons := shownIcons(t, &sout)
	if strings.Count(icons, "·") != pair.EntryCount-1 {
		t.Fatalf("icons: %q", icons)
	}

	cdir := filepath.Join(t.TempDir(), "cli")
	err := runClientSetup(answers(
		"tv",
		"",                   // pair by icons
		"1",                  // the server found nearby
		"?",                  // the list of all icons
		"red key, blue gaze", // too few: asked again
		icons,
		"", // all protocols
		"", // routes
		"", // kill switch
	), &cout, cdir)
	srvErr := waitServer(t, srvDone, ln, err)
	if err != nil || srvErr != nil {
		t.Fatalf("device: %v\n%s\nserver: %v\n%s", err, cout.String(), srvErr, sout.String())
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
	if !strings.Contains(cout.String(), `allows this device as "tv"`) || !strings.Contains(cout.String(), "Dish, Tower") {
		t.Fatalf("device output:\n%s", cout.String())
	}
}

func TestPairWrongIcons(t *testing.T) {
	sdir := setupTestServer(t)
	ln := heldListener(t)
	nearby(t)
	var sout, cout syncBuffer
	srvDone := make(chan error, 1)
	go func() { srvDone <- runDevice(answers(), &sout, "pair", sdir, "") }()
	icons := strings.Split(shownIcons(t, &sout), " · ")
	// Only the colour is wrong.
	color, icon, _ := strings.Cut(icons[0], " ")
	if color == "Red" {
		icons[0] = "Blue " + icon
	} else {
		icons[0] = "Red " + icon
	}
	cdir := filepath.Join(t.TempDir(), "cli")
	err := runClientSetup(answers("tv", "", pairPrefix+ln.Addr().String(), strings.Join(icons, ",")), &cout, cdir)
	srvErr := waitServer(t, srvDone, ln, err)
	if err == nil || srvErr == nil || !strings.Contains(err.Error(), "the icons differ from the server's") || !strings.Contains(srvErr.Error(), "wrong icons") {
		t.Fatalf("device %v\n%s\nserver %v\n%s", err, cout.String(), srvErr, sout.String())
	}
	if len(loadServer(t, sdir).Devices) != 0 {
		t.Fatal("the server added the device after wrong icons")
	}
}

// A device of an older version compares icons; the server asks before it
// does so, and a no adds nothing.
func TestPairOlderDevice(t *testing.T) {
	for _, c := range []struct {
		answers []string
		added   int
	}{{[]string{"y", "y"}, 1}, {[]string{"y", "n"}, 0}} {
		sdir := setupTestServer(t)
		ln := heldListener(t)
		var sout syncBuffer
		srvDone := make(chan error, 1)
		go func() { srvDone <- runDevice(answers(c.answers...), &sout, "pair", sdir, "") }()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		s, err := pair.Dial(conn) // as older versions do
		if err != nil {
			t.Fatal(err)
		}
		s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: "old", Pin: "sha256:" + strings.Repeat("A", 43)}})
		m, err := s.Recv()
		srvErr := waitServer(t, srvDone, ln, err)
		if (m.Type == pair.Match) != (c.added == 1) || (srvErr == nil) != (c.added == 1) {
			t.Fatalf("%v: device got %+v, %v; server %v\n%s", c.answers, m, err, srvErr, sout.String())
		}
		if !strings.Contains(sout.String(), iconLine(s.Icons)) || !strings.Contains(sout.String(), "older version") {
			t.Fatalf("server output:\n%s", sout.String())
		}
		if n := len(loadServer(t, sdir).Devices); n != c.added {
			t.Fatalf("%v: %d devices", c.answers, n)
		}
		conn.Close()
	}
}

// A question about an older device that nobody answers does not hold up
// the device on which the icons are entered.
func TestPairWhileAskedAboutOlderDevice(t *testing.T) {
	sdir := setupTestServer(t)
	ln := heldListener(t)
	nearby(t)
	in, typed := io.Pipe()
	defer typed.Close()
	var sout, cout syncBuffer
	srvDone := make(chan error, 1)
	go func() { srvDone <- runDevice(in, &sout, "pair", sdir, "") }()
	icons := shownIcons(t, &sout)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := pair.Dial(conn); err != nil {
		t.Fatal(err)
	}
	for i := 0; !strings.Contains(sout.String(), "Compare other icons"); i++ {
		if i > 1000 {
			t.Fatal("not asked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	err = runClientSetup(answers("tv", "", ln.Addr().String(), icons, "", "", ""), &cout, filepath.Join(t.TempDir(), "cli"))
	srvErr := waitServer(t, srvDone, ln, err)
	if err != nil || srvErr != nil {
		t.Fatalf("device: %v\n%s\nserver: %v\n%s", err, cout.String(), srvErr, sout.String())
	}
	if len(loadServer(t, sdir).Devices) != 1 {
		t.Fatal("not added")
	}
}

// A server of an older version: the device compares, and says why.
func TestPairOlderServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	nearby(t)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if s, err := pair.Accept(conn); err == nil {
			s.Recv()
			s.Send(pair.Message{Type: pair.NoMatch, Error: "full"})
		}
	}()
	var cout syncBuffer
	err = runClientSetup(answers("tv", "", ln.Addr().String(), "y"), &cout, filepath.Join(t.TempDir(), "cli"))
	if err == nil || !strings.Contains(err.Error(), "full") || !strings.Contains(cout.String(), "older version") {
		t.Fatalf("%v\n%s", err, cout.String())
	}
	shownIcons(t, &cout)
}

// The dots of each icon are there, and drawn as wide as the caption row.
func TestIconArt(t *testing.T) {
	seen := map[[iconRows]string]int{}
	for n := range pair.IconNames {
		art := iconArt(n)
		if other, ok := seen[art]; ok {
			t.Errorf("icons %d and %d look the same", n, other)
		}
		seen[art] = n
		for _, line := range art {
			if len([]rune(line)) != iconCols {
				t.Errorf("icon %d: %q", n, line)
			}
		}
	}
	var out bytes.Buffer
	newWizard(strings.NewReader(""), &out).drawIcons([]int{6, 0}, func(i int) int { return i - 1 }, func(int) string { return "x" })
	if lines := strings.Split(out.String(), "\n"); len(lines) != iconRows+2 || !strings.Contains(lines[0], "\x1b[38;5;203m") {
		t.Errorf("%q", out.String())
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
