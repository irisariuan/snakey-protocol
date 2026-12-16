package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The service commands register snakey with the operating system's service
// manager so a server or a client starts at boot and comes back if it
// stops: systemd on Linux, launchd on macOS. The program itself only builds
// for Linux and macOS (snakey/tun has no other systems), so there is no
// Windows service.
//
//	snakey service install server|client [-config FILE]
//	snakey service uninstall server|client
//	snakey service restart server|client
//	snakey service reload server
//	snakey service status server|client

// serviceManager is one operating system's service manager.
type serviceManager interface {
	// name says which manager this is, for messages.
	name() string
	// available reports why the manager cannot be used here, or nil.
	available() error
	// path is the file that defines the service.
	path(role string) string
	// definition is the file's content.
	definition(role, exe, config string) ([]byte, os.FileMode)
	// activate loads the written file and starts the service; replace is
	// true when a definition was there before.
	activate(role string, replace bool) error
	// deactivate stops the service and unloads it; the file is removed
	// afterwards by the caller.
	deactivate(role string) error
	// removed runs after the caller removed the file.
	removed(role string) error
	restart(role string) error
	// reload asks the running service to read its config again
	// (SIGHUP; only the server does anything with it).
	reload(role string) error
	status(role string) error
	// logsHint says where the output goes.
	logsHint(role string) string
	// args reads the command line back out of a definition: the
	// executable, the role, -config and the config file.
	args(def []byte) []string
}

var roles = []string{"server", "client"}

func service(args []string) error {
	const use = "usage: snakey service install|uninstall|restart|reload|status server|client [-config FILE]"
	if len(args) < 2 {
		return errors.New(use)
	}
	verb, role := args[0], args[1]
	if role != "server" && role != "client" {
		return errors.New(use)
	}
	m := newServiceManager()
	if err := m.available(); err != nil {
		return err
	}
	switch verb {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ExitOnError)
		config := fs.String("config", defaultConfig(role), "the "+role+"'s config file")
		fs.Parse(args[2:])
		return serviceInstall(m, role, *config)
	case "uninstall":
		return serviceUninstall(m, role)
	case "restart":
		if err := needInstalled(m, role); err != nil {
			return err
		}
		return m.restart(role)
	case "reload":
		if role != "server" {
			return errors.New("only the server reloads its config; restart a client instead")
		}
		if err := needInstalled(m, role); err != nil {
			return err
		}
		return m.reload(role)
	case "status":
		if err := needInstalled(m, role); err != nil {
			return err
		}
		return m.status(role)
	}
	return errors.New(use)
}

// defaultConfig is where the setup wizard puts the role's config when run
// with no -dir.
func defaultConfig(role string) string {
	if role == "server" {
		return filepath.Join("snakey-server", serverFile)
	}
	return filepath.Join("snakey-client", "client.json")
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("this changes the system's services: run it as root (with sudo)")
	}
	return nil
}

func needInstalled(m serviceManager, role string) error {
	if _, err := os.Stat(m.path(role)); err != nil {
		return fmt.Errorf("the %s is not installed as a service (no %s)", role, m.path(role))
	}
	return nil
}

func serviceInstall(m serviceManager, role, config string) error {
	if err := needRoot(); err != nil {
		return err
	}
	config, err := filepath.Abs(config)
	if err != nil {
		return err
	}
	// Read the config the way the program will, so a typo shows now and not
	// as a service that keeps failing.
	var check any = &serverConfig{}
	if role == "client" {
		check = &clientConfig{}
	}
	if _, err := loadConfig(config, check); err != nil {
		return fmt.Errorf("%w (give the %s's config with -config)", err, role)
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	for _, p := range []string{exe, config} {
		if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("%q has control characters; move it", p)
		}
	}
	path := m.path(role)
	_, statErr := os.Stat(path)
	replace := statErr == nil
	def, mode := m.definition(role, exe, config)
	if err := writeFileAtomic(path, def, mode); err != nil {
		return err
	}
	if err := m.activate(role, replace); err != nil {
		return err
	}
	verb := "Installed"
	if replace {
		verb = "Reinstalled"
	}
	fmt.Printf("%s the %s as a %s service (%s).\n", verb, role, m.name(), path)
	fmt.Printf("It runs %s with %s, starts at boot and restarts if it stops.\n", exe, config)
	fmt.Println(m.logsHint(role))
	fmt.Printf("After changing the config or the devices: snakey service restart %s\n", role)
	return nil
}

func serviceUninstall(m serviceManager, role string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := needInstalled(m, role); err != nil {
		return err
	}
	if err := m.deactivate(role); err != nil {
		return err
	}
	if err := os.Remove(m.path(role)); err != nil {
		return err
	}
	if err := m.removed(role); err != nil {
		return err
	}
	fmt.Printf("Stopped the %s and removed its service (%s). The config and keys are untouched.\n", role, m.path(role))
	return nil
}

// installed is a service definition snakey wrote.
type installed struct {
	exe, config string
}

// installedServices lists the roles that have a service definition, with
// the executable and config each one runs.
func installedServices(m serviceManager) map[string]installed {
	out := map[string]installed{}
	if m.available() != nil {
		return out
	}
	for _, r := range roles {
		def, err := os.ReadFile(m.path(r))
		if err != nil {
			continue
		}
		var s installed
		a := m.args(def)
		if len(a) > 0 {
			s.exe = a[0]
		}
		for i := 1; i+1 < len(a); i++ {
			if a[i] == "-config" {
				s.config = a[i+1]
			}
		}
		out[r] = s
	}
	return out
}

// executable is the running program's real path, links resolved.
func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// writeFileAtomic writes data to a temporary file next to path and renames
// it over path, so a reader sees the old or the new file, never half of one.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// run runs a service manager command, showing its output.
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
