package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// launchd, as described in launchctl(1) and launchd.plist(5) and Apple's
// "Creating Launch Daemons and Agents": system-wide daemons go in
// /Library/LaunchDaemons, named <Label>.plist, owned by root and not group
// or world writable.

type launchd struct{}

func newServiceManager() serviceManager { return launchd{} }

func (launchd) name() string { return "launchd" }

func (launchd) available() error { return nil }

func label(role string) string { return "io.github.irisariuan.snakey-" + role }

func (launchd) path(role string) string { return "/Library/LaunchDaemons/" + label(role) + ".plist" }

func logPath(role string) string { return "/var/log/snakey-" + role + ".log" }

func (launchd) definition(role, exe, config string) ([]byte, os.FileMode) {
	esc := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var b bytes.Buffer
	// KeepAlive true keeps the job running and implies RunAtLoad
	// (launchd.plist(5)); RunAtLoad is set as well to say so plainly.
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by "snakey service install %s". Remove with "snakey service uninstall %s". -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>%s</string>
		<string>-config</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, role, role, label(role), esc(exe), role, esc(config), logPath(role), logPath(role))
	// Apple: "must not be group writable or world writable (That is, they
	// must have file mode set to 600 or 400.)"
	return b.Bytes(), 0o600
}

func (l launchd) activate(role string, replace bool) error {
	if replace {
		// Unload the old definition; it may not be loaded, which is fine.
		exec.Command("launchctl", "bootout", "system/"+label(role)).Run()
	}
	// A service left disabled with "launchctl disable" cannot be loaded
	// until enabled again (launchctl(1)).
	if err := run("launchctl", "enable", "system/"+label(role)); err != nil {
		return err
	}
	// bootstrap can fail while the old instance is still stopping; retry
	// for a few seconds.
	var err error
	for i := 0; i < 5; i++ {
		if err = run("launchctl", "bootstrap", "system", l.path(role)); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func (launchd) deactivate(role string) error {
	return run("launchctl", "bootout", "system/"+label(role))
}

func (launchd) removed(role string) error { return nil }

// restart: kickstart -k kills the running instance and starts it again.
// reload sends the service SIGHUP (launchctl(1): kill signal-name
// service-target).
func (launchd) reload(role string) error {
	return run("launchctl", "kill", "SIGHUP", "system/"+label(role))
}

func (launchd) restart(role string) error {
	return run("launchctl", "kickstart", "-k", "system/"+label(role))
}

// status shows launchctl's report. Apple says its format is not an API, so
// it is only shown, never read.
func (launchd) status(role string) error {
	cmd := exec.Command("launchctl", "print", "system/"+label(role))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if cmd.Run() != nil {
		fmt.Printf("The %s's service is installed but not loaded. Load it with: sudo snakey service install %s\n", role, role)
	}
	return nil
}

func (launchd) logsHint(role string) string {
	return "Its output goes to " + logPath(role) + ": tail -f " + logPath(role)
}

// args reads ProgramArguments.
func (launchd) args(def []byte) []string {
	var p struct {
		Dict struct {
			Items []struct {
				XMLName xml.Name
				Value   string   `xml:",chardata"`
				Strings []string `xml:"string"`
			} `xml:",any"`
		} `xml:"dict"`
	}
	if xml.Unmarshal(def, &p) != nil {
		return nil
	}
	items := p.Dict.Items
	for i := 0; i+1 < len(items); i++ {
		if items[i].XMLName.Local == "key" && items[i].Value == "ProgramArguments" && len(items[i+1].Strings) > 0 {
			return items[i+1].Strings
		}
	}
	return nil
}
