package main

import (
	"strings"
	"testing"
)

func TestLaunchdPlist(t *testing.T) {
	for _, exe := range []string{"/usr/local/bin/snakey", `/Users/a b/<snakey>&"x"`} {
		def, mode := launchd{}.definition("client", exe, "/etc/snakey/client.json")
		if mode != 0o600 {
			t.Errorf("mode %o", mode)
		}
		if got := (launchd{}).args(def); len(got) != 4 || got[0] != exe || got[3] != "/etc/snakey/client.json" {
			t.Errorf("args() = %q, exe %q\n%s", got, exe, def)
		}
		for _, want := range []string{"<key>KeepAlive</key>\n\t<true/>", "<string>io.github.irisariuan.snakey-client</string>", "<string>/var/log/snakey-client.log</string>"} {
			if !strings.Contains(string(def), want) {
				t.Errorf("plist lacks %q:\n%s", want, def)
			}
		}
	}
}
