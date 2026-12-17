package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/irisariuan/snakey-protocol/snakey/tun"
)

// systemDNS points the system's resolver at the server's DNS servers while
// the client runs, so name lookups go through the tunnel instead of to the
// local network's resolver. What it changed is written to a backup file
// first, so a client that was killed puts the old settings back on its
// next start.
type systemDNS struct {
	mu     sync.Mutex
	backup string // file holding what to restore
	iface  string
	now    []netip.Addr // servers in place, nil when nothing is changed
	// change replaces setDNS in tests.
	change func(d *systemDNS, servers []netip.Addr) error
}

// dnsBackup is what was changed. Only the fields of the method used are
// set.
type dnsBackup struct {
	Method string `json:"method"`
	// ResolvConf is the old content of /etc/resolv.conf.
	ResolvConf string `json:"resolv_conf,omitempty"`
	// Services maps a macOS network service to its old DNS servers
	// ("Empty" for none, as networksetup spells it).
	Services map[string][]string `json:"services,omitempty"`
}

// set points the system at servers. Calling it again with the same list
// does nothing.
func (d *systemDNS) set(servers []netip.Addr) error {
	systemChange.Lock()
	defer systemChange.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(servers) == 0 || slices.Equal(d.now, servers) {
		return nil
	}
	change := d.change
	if change == nil {
		change = setDNS
	}
	if err := change(d, servers); err != nil {
		// A change that failed half way (a command past its time limit,
		// say) may have reached some network services but not others.
		// Go back to the servers in place before, rather than leave it
		// so until the next start: snakey's earlier servers if there
		// were any (the system's own resolver may sit outside the
		// tunnel), else what the backup holds.
		var rerr error
		if len(d.now) > 0 {
			rerr = change(d, d.now)
		} else {
			rerr = d.restoreLocked()
		}
		if rerr != nil {
			return fmt.Errorf("%w (and going back: %v)", err, rerr)
		}
		return err
	}
	d.now = slices.Clone(servers)
	return nil
}

// restore puts back what set changed, also after a crash: it reads the
// backup file, not memory.
func (d *systemDNS) restore() error {
	systemChange.Lock()
	defer systemChange.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restoreLocked()
}

// restoreLocked is restore with systemChange and d.mu held.
func (d *systemDNS) restoreLocked() error {
	b, err := os.ReadFile(d.backup)
	if errors.Is(err, os.ErrNotExist) {
		d.now = nil
		return nil
	}
	if err != nil {
		return err
	}
	var bk dnsBackup
	if perr := json.Unmarshal(b, &bk); perr != nil {
		// What to put back is lost. Put the system's default in place
		// where there is one; the file stays until that worked, so the
		// next try does not take a missing file for "nothing changed".
		if err := restoreDefaultDNS(d); err != nil {
			return fmt.Errorf("the DNS backup %s cannot be read (%v), and the system's default DNS could not be put back: %w", d.backup, perr, err)
		}
	} else if err := restoreDNS(d, bk); err != nil {
		return err
	}
	d.now = nil
	return os.Remove(d.backup)
}

// dropUnreadableBackup removes the backup at path if it cannot be parsed.
func dropUnreadableBackup(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var bk dnsBackup
	if json.Unmarshal(b, &bk) != nil {
		os.Remove(path)
	}
}

// saveBackup writes the backup unless one exists already: then it holds
// the settings from before snakey, which must win over snakey's own.
func (d *systemDNS) saveBackup(bk dnsBackup) error {
	if _, err := os.Stat(d.backup); err == nil {
		return nil
	}
	// Atomic: a crash while writing must not leave half a backup,
	// whose settings could then not be put back.
	return writeJSONAtomic(d.backup, bk, 0o600)
}

func addrStrings(a []netip.Addr) []string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return s
}

func command(name string, args ...string) (string, error) {
	cmd, cancel := tun.Command(name, args...)
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (d *systemDNS) nowOrNil() []netip.Addr {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.now)
}
