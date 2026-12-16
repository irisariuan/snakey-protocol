package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// systemd, as described in systemd.service(5), systemd.unit(5) and
// systemctl(1). Units written by an administrator go in /etc/systemd/system.

type systemd struct{}

func newServiceManager() serviceManager { return systemd{} }

func (systemd) name() string { return "systemd" }

// available follows sd_booted(3): the system runs systemd if
// /run/systemd/system exists.
func (systemd) available() error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this system does not run systemd, the only Linux service manager snakey knows; start snakey from your init system yourself")
	}
	return nil
}

func unitName(role string) string { return "snakey-" + role + ".service" }

func (systemd) path(role string) string { return "/etc/systemd/system/" + unitName(role) }

func (systemd) definition(role, exe, config string) ([]byte, os.FileMode) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `# Written by "snakey service install %s". Remove with "snakey service uninstall %s".
[Unit]
Description=snakey %s
Documentation=https://github.com/irisariuan/snakey-protocol
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=%s %s -config %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, role, role, role, systemdQuote(exe), role, systemdQuote(config))
	return b.Bytes(), 0o644
}

// systemdQuote makes one ExecStart= word: double quotes keep spaces in one
// word (systemd.syntax(7), "Quoting"), backslash and quote are escaped C
// style, "%" is a specifier ("%%" is a literal %) and "$" is variable
// substitution ("$$" is a literal $), both from systemd.service(5),
// "Command lines".
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(s) + `"`
}

func (systemd) activate(role string, replace bool) error {
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", unitName(role)); err != nil {
		return err
	}
	// restart starts a stopped unit too, and picks up a changed ExecStart.
	return run("systemctl", "restart", unitName(role))
}

func (systemd) deactivate(role string) error {
	return run("systemctl", "disable", "--now", unitName(role))
}

// removed reloads systemd once the unit file is gone, so it forgets the unit.
func (systemd) removed(role string) error { return run("systemctl", "daemon-reload") }

func (systemd) restart(role string) error { return run("systemctl", "restart", unitName(role)) }

// reload signals the main process directly, so units installed before
// ExecReload was added reload too (systemctl(1): kill --kill-whom=main).
func (systemd) reload(role string) error {
	return run("systemctl", "kill", "--kill-whom=main", "--signal=SIGHUP", unitName(role))
}

// status shows systemctl's own report. systemctl status exits non-zero
// when the unit is not running; that is an answer, not a failure here.
func (systemd) status(role string) error {
	cmd := exec.Command("systemctl", "status", "--no-pager", unitName(role))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Run()
	return nil
}

func (systemd) logsHint(role string) string {
	return "Its output goes to the journal: journalctl -u " + unitName(role) + " -f"
}

func (systemd) args(def []byte) []string {
	sc := bufio.NewScanner(bytes.NewReader(def))
	unescape := strings.NewReplacer(`\\`, `\`, `\"`, `"`, `%%`, `%`, `$$`, `$`)
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "ExecStart=")
		if !ok {
			continue
		}
		var out []string
		for line != "" {
			var w string
			w, line, _ = cutQuoted(line)
			out = append(out, unescape.Replace(w))
		}
		return out
	}
	return nil
}

// cutQuoted splits off the first word, which may be in double quotes.
func cutQuoted(s string) (word, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		word, rest, ok = strings.Cut(s, " ")
		return
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], strings.TrimPrefix(s[i+1:], " "), true
		}
	}
	return s, "", false
}
