package main

import (
	"strings"
	"testing"
)

func TestSystemdUnit(t *testing.T) {
	for _, exe := range []string{"/usr/local/bin/snakey", `/opt/my snakey/50%$HOME"\x/snakey`} {
		def, mode := systemd{}.definition("server", exe, "/etc/snakey/server.json")
		if mode != 0o644 {
			t.Errorf("mode %o", mode)
		}
		if got := (systemd{}).args(def); len(got) != 4 || got[0] != exe || got[3] != "/etc/snakey/server.json" {
			t.Errorf("args() = %q, exe %q\n%s", got, exe, def)
		}
		for _, want := range []string{"Restart=on-failure", "WantedBy=multi-user.target", "After=network-online.target", ` server -config "/etc/snakey/server.json"`} {
			if !strings.Contains(string(def), want) {
				t.Errorf("unit lacks %q:\n%s", want, def)
			}
		}
	}
	if q := systemdQuote(`a b%c$d"e\f`); q != `"a b%%c$$d\"e\\f"` {
		t.Errorf("systemdQuote = %s", q)
	}
}
