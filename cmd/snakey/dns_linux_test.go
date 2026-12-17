package main

import (
	"errors"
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

// A DNS change that fails half way goes back: to snakey's earlier
// servers when some were in place, else to the system's own settings
// from the backup.
func TestFailedDNSChangeGoesBack(t *testing.T) {
	dir := t.TempDir()
	old := resolvConf
	resolvConf = filepath.Join(dir, "resolv.conf")
	t.Cleanup(func() { resolvConf = old })
	const orig = "nameserver 192.168.1.1\n"
	os.WriteFile(resolvConf, []byte(orig), 0o644)
	a := netip.MustParseAddr

	var calls [][]netip.Addr
	failOn := a("10.99.0.9")
	d := &systemDNS{backup: filepath.Join(dir, "backup.json"), iface: "snakey0",
		change: func(d *systemDNS, servers []netip.Addr) error {
			calls = append(calls, servers)
			if err := setDNS(d, servers); err != nil {
				return err
			}
			if servers[0] == failOn {
				return errors.New("networksetup: killed") // part of it is done
			}
			return nil
		}}

	// First change fails: the system's own settings come back.
	if err := d.set([]netip.Addr{failOn}); err == nil {
		t.Fatal("no error for a failed change")
	}
	if b, _ := os.ReadFile(resolvConf); string(b) != orig {
		t.Fatalf("after a failed first change resolv.conf is:\n%s", b)
	}
	if d.nowOrNil() != nil {
		t.Fatal("a failed first change is taken as in place")
	}

	// With snakey's servers in place, a failed change goes back to them.
	if err := d.set([]netip.Addr{a("10.99.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := d.set([]netip.Addr{failOn}); err == nil {
		t.Fatal("no error for a failed change")
	}
	if b, _ := os.ReadFile(resolvConf); !strings.Contains(string(b), "nameserver 10.99.0.1\n") {
		t.Fatalf("after a failed change resolv.conf is:\n%s", b)
	}
	if now := d.nowOrNil(); len(now) != 1 || now[0] != a("10.99.0.1") {
		t.Fatalf("in place after a failed change: %v", now)
	}
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(resolvConf); string(b) != orig {
		t.Fatalf("restored resolv.conf:\n%s", b)
	}
}

// A backup that cannot be read used to be deleted, and the next restore
// then found no backup and reported success while resolv.conf still named
// the server's DNS. Now the backup stays and every restore says it failed
// until resolv.conf is no longer snakey's.
func TestCorruptBackupIsNotRestoredSilently(t *testing.T) {
	dir := t.TempDir()
	old := resolvConf
	resolvConf = filepath.Join(dir, "resolv.conf")
	t.Cleanup(func() { resolvConf = old })
	write(t, resolvConf, "nameserver 192.168.1.1\n")
	d := &systemDNS{backup: filepath.Join(dir, "backup.json")} // no iface: resolvectl is not run
	if err := d.set([]netip.Addr{netip.MustParseAddr("10.99.0.1")}); err != nil {
		t.Fatal(err)
	}
	write(t, d.backup, "{not json")
	for i := range 2 {
		if err := d.restore(); err == nil {
			t.Fatalf("restore %d reported success with resolv.conf still on the server's DNS", i+1)
		}
		if d.nowOrNil() == nil {
			t.Fatalf("restore %d forgot that the server's DNS is in place", i+1)
		}
		if _, err := os.Stat(d.backup); err != nil {
			t.Fatalf("restore %d removed the backup: %v", i+1, err)
		}
	}
	// Someone (or the network manager) rewrote resolv.conf: done.
	write(t, resolvConf, "nameserver 192.168.1.1\n")
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	if d.nowOrNil() != nil {
		t.Fatal("the server's DNS is still counted as in place")
	}
	if _, err := os.Stat(d.backup); !os.IsNotExist(err) {
		t.Fatal("the unreadable backup was left once restoring worked")
	}
}

// After an unreadable backup, resolv.conf was put right by hand; the next
// switch keeps a backup of it, which a restore then puts back.
func TestCorruptBackupGivesWayToARealOne(t *testing.T) {
	dir := t.TempDir()
	old := resolvConf
	resolvConf = filepath.Join(dir, "resolv.conf")
	t.Cleanup(func() { resolvConf = old })
	const orig = "nameserver 192.168.1.1\n"
	write(t, resolvConf, orig)
	d := &systemDNS{backup: filepath.Join(dir, "backup.json")}
	write(t, d.backup, "{not json")
	if err := d.set([]netip.Addr{netip.MustParseAddr("10.99.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := d.restore(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(resolvConf); string(b) != orig {
		t.Fatalf("restored resolv.conf:\n%s", b)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
