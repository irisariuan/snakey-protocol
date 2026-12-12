package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStubOnly(t *testing.T) {
	for conf, want := range map[string]bool{
		"nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n": true,
		"nameserver 127.0.0.53\nnameserver 192.168.1.1\n":           false,
		"nameserver 192.168.1.1\n":                                  false,
		"# empty\n":                                                 false,
	} {
		if got := stubOnly(conf); got != want {
			t.Errorf("stubOnly(%q) = %v", conf, got)
		}
	}
}

// The resolv.conf method: switch, switch again, then restore as a client
// started after a crash would (a new systemDNS, the same backup file).
func TestResolvConfSwitchAndRestore(t *testing.T) {
	dir := t.TempDir()
	old := resolvConf
	resolvConf = filepath.Join(dir, "resolv.conf")
	t.Cleanup(func() { resolvConf = old })
	const orig = "nameserver 192.168.1.1\nsearch home.arpa\n"
	os.WriteFile(resolvConf, []byte(orig), 0o644)

	d := &systemDNS{backup: filepath.Join(dir, "backup.json"), iface: "snakey0"}
	if err := d.set([]netip.Addr{netip.MustParseAddr("10.99.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := d.set([]netip.Addr{netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2")}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(resolvConf)
	if s := string(b); !strings.Contains(s, "nameserver 10.99.0.1\nnameserver 10.99.0.2\n") || strings.Contains(s, "192.168.1.1") {
		t.Fatalf("resolv.conf while up:\n%s", s)
	}

	again := &systemDNS{backup: d.backup, iface: "snakey0"}
	if err := again.restore(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(resolvConf); string(b) != orig {
		t.Fatalf("restored resolv.conf:\n%s", b)
	}
	if _, err := os.Stat(d.backup); !os.IsNotExist(err) {
		t.Fatal("backup left behind")
	}
	if err := again.restore(); err != nil {
		t.Fatalf("restore with nothing to restore: %v", err)
	}
}
