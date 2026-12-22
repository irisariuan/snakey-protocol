package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

const deviceUsage = `usage: snakey device [command] [-dir DIR]

  (no command)            a menu with everything below
  list [-json]            all devices: name, address, protocols, pin
  show NAME               one device in full
  add [NAME] [-pin PIN] [-mamba-key KEY] [-address IP]
                          allow a device; asks for what is not given
  remove NAME [-yes]      refuse a device from now on
  rename NAME NEW         change a device's name
  address NAME IP         change a device's tunnel address
  passes NAME on|off      let a device hand out passes (short-lived access
                          for other devices; off by default)
  pair [NAME]             show 7 icons, wait for the device they are entered
                          on and add it (on the device: snakey setup client)
  invite                  print the invite devices paste into snakey setup client

-dir is the server's folder. Without it: ./snakey-server, or the folder of the
config the installed server service runs.
After a change, the installed server service reloads its device list
when you agree (-restart to do it without asking, -no-restart to leave
it). Connected devices keep their sessions and get their changes.`

// deviceOptions are the flags of "snakey device".
type deviceOptions struct {
	dir                string
	json, yes          bool
	pin, mambaKey      string
	address            string
	restart, noRestart bool
	// mustRestart is set by a change a reload cannot apply.
	mustRestart bool
}

// device handles "snakey device ...".
func device(args []string) error {
	verb := "menu"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	if verb == "help" {
		fmt.Println(deviceUsage)
		return nil
	}
	var o deviceOptions
	fs := flag.NewFlagSet("device "+verb, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, deviceUsage) }
	fs.StringVar(&o.dir, "dir", "", "the server's folder, as given to snakey setup")
	name := fs.String("name", "", "device name (or give it after the command)")
	fs.BoolVar(&o.json, "json", false, "list: print JSON")
	fs.BoolVar(&o.yes, "yes", false, "remove: do not ask to confirm")
	fs.StringVar(&o.pin, "pin", "", "add: the device code (snakey-device:…) or pin, printed by snakey setup client")
	fs.StringVar(&o.mambaKey, "mamba-key", "", "add: the device's Mamba key, printed by snakey setup client")
	fs.StringVar(&o.address, "address", "", "add: the device's tunnel address (default: the lowest free one)")
	fs.BoolVar(&o.restart, "restart", false, "reload (or where needed restart) the installed server service after a change without asking")
	fs.BoolVar(&o.noRestart, "no-restart", false, "leave the installed server service as it is after a change")
	// Flags may come before or after the names.
	var pos []string
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *name != "" {
		pos = append([]string{*name}, pos...)
	}
	if o.dir == "" {
		o.dir = findServerDir()
	}
	d := &deviceCmd{w: newWizard(os.Stdin, os.Stdout), o: o, restart: restartServerFor}
	return d.run(verb, pos)
}

// findServerDir picks the server's folder when -dir is not given: the
// wizard's default under the current folder, else the folder of the config
// the installed server service runs.
func findServerDir() string {
	if _, err := os.Stat(filepath.Join("snakey-server", serverFile)); err == nil {
		return "snakey-server"
	}
	if s, ok := installedServices(newServiceManager())["server"]; ok && s.config != "" {
		return filepath.Dir(s.config)
	}
	return "snakey-server"
}

// restartServerFor offers to apply a change to the installed server service
// if it runs the config at path: a reload, which keeps every session and
// hands connected devices their changes, or a restart for the changes a
// reload cannot apply. It returns whether a service was found.
func restartServerFor(w *wizard, path string, o deviceOptions) (bool, error) {
	m := newServiceManager()
	s, ok := installedServices(m)["server"]
	if !ok {
		return false, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil || s.config != abs {
		return false, nil
	}
	verb, how := "reload", "Reload"
	if o.mustRestart {
		verb, how = "restart", "Restart"
	}
	if o.noRestart {
		w.say("The server service still runs the old list until: sudo snakey service %s server", verb)
		return true, nil
	}
	if !o.restart {
		yes, err := w.yesNo(how+" the server service now so the change takes effect?", true)
		if err != nil || !yes {
			w.say("Later: sudo snakey service %s server", verb)
			return true, nil
		}
	}
	if err := needRoot(); err != nil {
		return true, err
	}
	if o.mustRestart {
		if err := m.restart("server"); err != nil {
			return true, err
		}
		w.say("Restarted the server service.")
		return true, nil
	}
	if err := m.reload("server"); err != nil {
		return true, err
	}
	w.say("Reloaded the server service: connected devices keep their sessions and get the change.")
	return true, nil
}

type deviceCmd struct {
	w *wizard
	o deviceOptions
	// restart offers to restart the server; tests leave it nil.
	restart func(w *wizard, path string, o deviceOptions) (bool, error)
	// asking is closed once a question that pairing no longer needs an
	// answer to has read its line (nil: none is open).
	asking <-chan struct{}
}

// settle waits for the line of a question that pairing left open, so that
// the next question gets its own.
func (d *deviceCmd) settle() {
	if d.asking != nil {
		d.w.say("The question above is settled. Press Enter to go on.")
		<-d.asking
		d.asking = nil
	}
}

// runDevice is the entry point the tests use: one command, no service.
func runDevice(in io.Reader, out io.Writer, verb, dir, name string) error {
	var pos []string
	if name != "" {
		pos = []string{name}
	}
	d := &deviceCmd{w: newWizard(in, out), o: deviceOptions{dir: dir, yes: true}}
	return d.run(verb, pos)
}

func (d *deviceCmd) configPath() string { return filepath.Join(d.o.dir, serverFile) }

func (d *deviceCmd) load() (*serverConfig, error) {
	var c serverConfig
	if _, err := loadConfig(d.configPath(), &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no server in %s (%v); give its folder with -dir, or set one up with: snakey setup server", d.o.dir, err)
		}
		return nil, err
	}
	return &c, nil
}

func (d *deviceCmd) run(verb string, pos []string) error {
	need := func(n int, names string) error {
		if len(pos) != n {
			return fmt.Errorf("usage: snakey device %s %s", verb, names)
		}
		return nil
	}
	switch verb {
	case "menu":
		return d.menu()
	case "list", "ls":
		if err := need(0, ""); err != nil {
			return err
		}
		return d.list()
	case "show":
		if err := need(1, "NAME"); err != nil {
			return err
		}
		return d.show(pos[0])
	case "pair":
		if len(pos) > 1 {
			return errors.New("usage: snakey device pair [NAME]")
		}
		name := ""
		if len(pos) == 1 {
			name = pos[0]
		}
		return d.pair(name)
	case "invite":
		if err := need(0, ""); err != nil {
			return err
		}
		return d.invite()
	case "add":
		if len(pos) > 1 {
			return errors.New("usage: snakey device add [NAME] [-pin PIN] [-mamba-key KEY] [-address IP]")
		}
		name := ""
		if len(pos) == 1 {
			name = pos[0]
		}
		return d.change(func(c *serverConfig) error { return d.add(c, name) })
	case "remove", "rm":
		if err := need(1, "NAME [-yes]"); err != nil {
			return err
		}
		return d.change(func(c *serverConfig) error { return d.remove(c, pos[0]) })
	case "rename":
		if err := need(2, "NAME NEW"); err != nil {
			return err
		}
		return d.change(func(c *serverConfig) error { return d.rename(c, pos[0], pos[1]) })
	case "passes":
		if err := need(2, "NAME on|off"); err != nil {
			return err
		}
		return d.change(func(c *serverConfig) error { return d.setPasses(c, pos[0], pos[1]) })
	case "address":
		if err := need(2, "NAME IP"); err != nil {
			return err
		}
		return d.change(func(c *serverConfig) error { return d.setAddress(c, pos[0], pos[1]) })
	}
	return fmt.Errorf("unknown device command %q\n%s", verb, deviceUsage)
}

// change loads the config, applies f, checks the result the way the server
// will, writes it and offers to restart the server.
func (d *deviceCmd) change(f func(*serverConfig) error) error {
	c, err := d.load()
	if err != nil {
		return err
	}
	if err := f(c); err != nil {
		return err
	}
	if _, _, _, _, err := c.build(); err != nil {
		return err
	}
	if err := writeJSON(d.configPath(), c, 0o600); err != nil {
		return err
	}
	if d.restart != nil {
		if !d.o.restart && !d.o.noRestart {
			d.settle() // it asks
		}
		found, err := d.restart(d.w, d.configPath(), d.o)
		if found || err != nil {
			return err
		}
	}
	if d.o.mustRestart {
		d.w.say("Restart the server for this to take effect.")
	} else {
		d.w.say("Reload the server for this to take effect (snakey service reload server, or send it SIGHUP).")
	}
	return nil
}

func findDevice(c *serverConfig, name string) (*deviceConfig, error) {
	for i := range c.Devices {
		if c.Devices[i].Name == name {
			return &c.Devices[i], nil
		}
	}
	names := make([]string, len(c.Devices))
	for i, dv := range c.Devices {
		names[i] = dv.Name
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no device named %q: the server has no devices yet", name)
	}
	return nil, fmt.Errorf("no device named %q (devices: %s)", name, strings.Join(names, ", "))
}

func protocols(c *serverConfig, dv deviceConfig) string {
	var p []string
	if dv.MambaKey != "" && c.MambaListen != "" {
		p = append(p, "Mamba")
	}
	if dv.MambaKey != "" && c.CobraListen != "" {
		p = append(p, "Cobra")
	}
	if dv.MambaKey != "" && c.Krait != nil {
		p = append(p, "Krait")
	}
	if c.QUICListen != "" {
		p = append(p, "Viper")
	}
	if c.WSListen != "" {
		p = append(p, "Boa")
	}
	if len(p) == 0 {
		return "-"
	}
	return strings.Join(p, ",")
}

func shortPin(pin string) string {
	if len(pin) > 19 {
		return pin[:19] + "…"
	}
	return pin
}

func (d *deviceCmd) list() error {
	c, err := d.load()
	if err != nil {
		return err
	}
	if d.o.json {
		type row struct {
			Name      string       `json:"name"`
			Addresses []netip.Addr `json:"addresses"`
			Protocols []string     `json:"protocols"`
			Pin       string       `json:"pin"`
			MambaKey  string       `json:"mamba_key,omitempty"`
		}
		rows := []row{}
		for _, dv := range c.Devices {
			p := strings.Split(protocols(c, dv), ",")
			if p[0] == "-" {
				p = []string{}
			}
			rows = append(rows, row{dv.Name, dv.Addresses, p, dv.Pin, dv.MambaKey})
		}
		enc := json.NewEncoder(d.w.out)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	if len(c.Devices) == 0 {
		d.w.say("No devices yet. Add one with: snakey device add NAME")
		return nil
	}
	tw := tabwriter.NewWriter(d.w.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tADDRESS\tPROTOCOLS\tPIN")
	for _, dv := range c.Devices {
		addrs := make([]string, len(dv.Addresses))
		for i, a := range dv.Addresses {
			addrs[i] = a.String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", dv.Name, strings.Join(addrs, ","), protocols(c, dv), shortPin(dv.Pin))
	}
	tw.Flush()
	d.w.say("%d device(s). Full details: snakey device show NAME", len(c.Devices))
	return nil
}

func (d *deviceCmd) show(name string) error {
	c, err := d.load()
	if err != nil {
		return err
	}
	dv, err := findDevice(c, name)
	if err != nil {
		return err
	}
	d.w.say("Name:       %s", dv.Name)
	for _, a := range dv.Addresses {
		d.w.say("Address:    %s", a)
	}
	d.w.say("Protocols:  %s", protocols(c, *dv))
	d.w.say("Pin:        %s", dv.Pin)
	if dv.MayIssue {
		d.w.say("Passes:     may hand out passes")
	}
	if dv.MambaKey != "" {
		d.w.say("Mamba key:  %s", dv.MambaKey)
	} else if c.MambaListen != "" {
		d.w.say("Mamba key:  none (the device cannot use Mamba)")
	}
	devDir := filepath.Join(d.o.dir, "devices", dv.Name)
	if _, err := os.Stat(filepath.Join(devDir, "client.json")); err == nil {
		d.w.say("Key made on this server: %s (copy it to the device, then delete it here)", devDir)
	}
	return nil
}

func (d *deviceCmd) invite() error {
	c, err := d.load()
	if err != nil {
		return err
	}
	ep, serverPin, err := d.endpoints(c)
	if err != nil {
		return err
	}
	d.w.say("%s", newInvite(c, serverPin, ep))
	return nil
}

func (d *deviceCmd) endpoints(c *serverConfig) (endpoints, string, error) {
	var ep endpoints
	if _, err := loadConfig(filepath.Join(d.o.dir, endpointsFile), &ep); err != nil {
		return ep, "", fmt.Errorf("%w (it is written by snakey setup server)", err)
	}
	id, err := c.Identity.load(d.o.dir)
	if err != nil {
		return ep, "", err
	}
	serverPin, err := auth.IdentityPin(id)
	return ep, serverPin, err
}

func (d *deviceCmd) add(c *serverConfig, name string) error {
	ep, serverPin, err := d.endpoints(c)
	if err != nil {
		return err
	}
	if isDeviceCode(d.o.pin) {
		// A device code brings the pin, the Mamba key and a name.
		code, err := parseDeviceCode(d.o.pin)
		if err != nil {
			return err
		}
		if d.o.mambaKey != "" && d.o.mambaKey != code.MambaKey {
			return errors.New("-mamba-key differs from the one in the device code; give only the code")
		}
		d.o.pin, d.o.mambaKey = code.Pin, code.MambaKey
		if name == "" {
			name = code.Name
		}
	}
	if name == "" {
		if name, err = d.w.askValid("Name of the device", "", func(s string) error { return checkDeviceName(c, s) }); err != nil {
			return err
		}
	} else if err := checkDeviceName(c, name); err != nil {
		return err
	}
	var addr netip.Addr
	if d.o.address != "" {
		if addr, err = d.checkAddress(c, "", d.o.address); err != nil {
			return err
		}
	}
	if d.o.pin != "" {
		if err := checkPin(c, d.o.pin); err != nil {
			return err
		}
		if d.o.mambaKey != "" {
			if err := checkMambaKey(c, d.o.mambaKey); err != nil {
				return err
			}
		}
		if !addr.IsValid() {
			if addr, err = nextAddress(c); err != nil {
				return err
			}
		}
		c.Devices = append(c.Devices, deviceConfig{Name: name, Pin: d.o.pin, MambaKey: d.o.mambaKey, Addresses: []netip.Addr{addr}})
		d.w.say("%s: allowed, address %s", name, addr)
		if c.MambaKey != "" && d.o.mambaKey == "" {
			d.w.say("%s has no Mamba key here, so Mamba refuses it: a device that tries Mamba first", name)
			d.w.say("waits for it to time out. Add its Mamba key, or set the device to Viper or Boa.")
		}
		return nil
	}
	if d.o.mambaKey != "" {
		return errors.New("-mamba-key goes with -pin")
	}
	sayInvite(d.w, newInvite(c, serverPin, ep))
	if err := enroll(d.w, d.o.dir, c, ep, serverPin, name); err != nil {
		return err
	}
	if addr.IsValid() {
		c.Devices[len(c.Devices)-1].Addresses = []netip.Addr{addr}
		d.w.say("  %s: address set to %s", name, addr)
	}
	return nil
}

func (d *deviceCmd) remove(c *serverConfig, name string) error {
	dv, err := findDevice(c, name)
	if err != nil {
		return err
	}
	if !d.o.yes {
		yes, err := d.w.yesNo(fmt.Sprintf("Remove %s (%s)? The server refuses its key from then on", name, dv.Addresses[0]), false)
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("nothing removed")
		}
	}
	c.Devices = slices.DeleteFunc(c.Devices, func(x deviceConfig) bool { return x.Name == name })
	d.w.say("Removed %s.", name)
	if _, err := os.Stat(filepath.Join(d.o.dir, "devices", name)); err == nil {
		d.w.say("Its key made on this server is still in %s; delete it if you no longer need it.", filepath.Join(d.o.dir, "devices", name))
	}
	return nil
}

func (d *deviceCmd) rename(c *serverConfig, name, to string) error {
	dv, err := findDevice(c, name)
	if err != nil {
		return err
	}
	if err := checkDeviceName(c, to); err != nil {
		return fmt.Errorf("%q: %w", to, err)
	}
	dv.Name = to
	d.w.say("Renamed %s to %s. The device keeps its key; nothing changes on the device.", name, to)
	old := filepath.Join(d.o.dir, "devices", name)
	if _, err := os.Stat(old); err == nil {
		d.w.say("(The folder %s keeps its name.)", old)
	}
	return nil
}

func (d *deviceCmd) setAddress(c *serverConfig, name, ip string) error {
	dv, err := findDevice(c, name)
	if err != nil {
		return err
	}
	a, err := d.checkAddress(c, name, ip)
	if err != nil {
		return err
	}
	old := dv.Addresses[0]
	dv.Addresses = []netip.Addr{a}
	d.w.say("%s: address %s (was %s). The device gets it when it connects next.", name, a, old)
	return nil
}

func (d *deviceCmd) setPasses(c *serverConfig, name, v string) error {
	dv, err := findDevice(c, name)
	if err != nil {
		return err
	}
	// The pass service starts with the server, and a pass ends with it:
	// only a restart applies this.
	d.o.mustRestart = true
	switch v {
	case "on":
		dv.MayIssue = true
		d.w.say("%s may now hand out passes: short-lived access for other devices, renewed by %s.", name, name)
		d.w.say("It asks on TCP port %d of the server's tunnel address. If this server has a firewall", cmp.Or(c.PassPort, pass.DefaultPort))
		d.w.say("that denies incoming connections (ufw, nftables), allow that port, or %s is not answered.", name)
	case "off":
		dv.MayIssue = false
		d.w.say("%s may no longer hand out passes; its passes end when the server restarts.", name)
	default:
		return errors.New("usage: snakey device passes NAME on|off")
	}
	return nil
}

// checkAddress checks that ip is a free host address in the tunnel network;
// self is the device it is for, whose own address does not count as taken.
func (d *deviceCmd) checkAddress(c *serverConfig, self, ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return a, fmt.Errorf("%q is not an IP address", ip)
	}
	if len(c.Addresses) == 0 {
		return a, errors.New("the server config has no tunnel address")
	}
	network := c.Addresses[0].Masked()
	last := network.Addr()
	for n := network.Addr(); network.Contains(n); n = n.Next() {
		last = n
	}
	if !network.Contains(a) || a == network.Addr() || a == last {
		return a, fmt.Errorf("%s is not a device address in the tunnel network %s", a, network)
	}
	if a == c.Addresses[0].Addr() {
		return a, fmt.Errorf("%s is the server's own address", a)
	}
	for _, dv := range c.Devices {
		if dv.Name != self && slices.Contains(dv.Addresses, a) {
			return a, fmt.Errorf("%s already belongs to %s", a, dv.Name)
		}
	}
	return a, nil
}

func checkPin(c *serverConfig, s string) error {
	if !auth.ValidPin(s) {
		return errors.New("a pin looks like sha256:… and is printed by snakey setup client")
	}
	for _, dv := range c.Devices {
		if dv.Pin == s {
			return fmt.Errorf("device %q already has that pin", dv.Name)
		}
	}
	return nil
}

func checkMambaKey(c *serverConfig, s string) error {
	if c.MambaKey == "" {
		return errors.New("this server does not offer Mamba; leave out -mamba-key")
	}
	if _, err := mamba.ParseKey(s); err != nil {
		return errors.New("a Mamba key is 44 characters of base64, printed by snakey setup client")
	}
	for _, dv := range c.Devices {
		if dv.MambaKey == s {
			return fmt.Errorf("device %q already has that key", dv.Name)
		}
	}
	return nil
}

// menu offers every device command until the person quits.
func (d *deviceCmd) menu() error {
	c, err := d.load()
	if err != nil {
		return err
	}
	d.w.say("snakey server in %s: %d device(s)", d.o.dir, len(c.Devices))
	ask := func(q string) (string, error) {
		return d.w.askValid(q, "", func(s string) error {
			if s == "" {
				return errors.New("a name is needed")
			}
			return nil
		})
	}
	pick := func() (string, error) {
		c, err := d.load()
		if err != nil {
			return "", err
		}
		if len(c.Devices) == 0 {
			return "", errors.New("the server has no devices yet")
		}
		names := make([]string, len(c.Devices))
		for i, dv := range c.Devices {
			names[i] = fmt.Sprintf("%s (%s)", dv.Name, dv.Addresses[0])
		}
		i, err := d.w.choose("Which device?", names, 0)
		if err != nil {
			return "", err
		}
		return c.Devices[i].Name, nil
	}
	for {
		d.w.say("")
		i, err := d.w.choose("What next?", []string{
			"List devices",
			"Add a device",
			"Remove a device",
			"Rename a device",
			"Change a device's address",
			"Show a device",
			"Show the invite",
			"Quit",
		}, 0)
		if err != nil {
			return err
		}
		d.w.say("")
		var cmdErr error
		switch i {
		case 0:
			cmdErr = d.list()
		case 1:
			var how int
			if how, cmdErr = d.w.choose("How?", []string{
				"Show icons to enter on the device (there: snakey setup client)",
				"Other ways: paste the device's code, or its pin",
			}, 0); cmdErr == nil {
				if how == 0 {
					cmdErr = d.pair("")
					d.settle()
				} else {
					cmdErr = d.change(func(c *serverConfig) error { return d.add(c, "") })
				}
			}
		case 2:
			var name string
			if name, cmdErr = pick(); cmdErr == nil {
				cmdErr = d.change(func(c *serverConfig) error { return d.remove(c, name) })
			}
		case 3:
			var name, to string
			if name, cmdErr = pick(); cmdErr == nil {
				if to, cmdErr = ask("New name"); cmdErr == nil {
					cmdErr = d.change(func(c *serverConfig) error { return d.rename(c, name, to) })
				}
			}
		case 4:
			var name, ip string
			if name, cmdErr = pick(); cmdErr == nil {
				if ip, cmdErr = ask("New address"); cmdErr == nil {
					cmdErr = d.change(func(c *serverConfig) error { return d.setAddress(c, name, ip) })
				}
			}
		case 5:
			var name string
			if name, cmdErr = pick(); cmdErr == nil {
				cmdErr = d.show(name)
			}
		case 6:
			cmdErr = d.invite()
		default:
			return nil
		}
		if errors.Is(cmdErr, io.EOF) || errors.Is(cmdErr, io.ErrUnexpectedEOF) {
			return cmdErr
		}
		if cmdErr != nil {
			d.w.say("%v", cmdErr)
		}
	}
}
