package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// newTestServer sets up a server offering Viper and Mamba with one device
// made on the server, "laptop" at 10.99.0.2.
func newTestServer(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "srv")
	var out bytes.Buffer
	if err := runSetup(answers("", "", "home.example.com", "", "", "n", "", "", "", "tunnel.example.com", "", "", "2", "", "laptop", "", ""), &out, dir); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	return dir
}

func newCmd(dir string, in string, o deviceOptions) (*deviceCmd, *bytes.Buffer) {
	var out bytes.Buffer
	o.dir = dir
	return &deviceCmd{w: newWizard(strings.NewReader(in), &out), o: o}, &out
}

func TestDeviceCommands(t *testing.T) {
	dir := newTestServer(t)

	// add with flags: no questions asked.
	_, _, pin, _ := auth.GenerateIdentity("phone")
	_, mpub, _ := mamba.GenerateKey()
	d, out := newCmd(dir, "", deviceOptions{pin: pin, mambaKey: mpub.String(), address: "10.99.0.50"})
	if err := d.run("add", []string{"phone"}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sc := loadServer(t, dir)
	if len(sc.Devices) != 2 || sc.Devices[1].Pin != pin || sc.Devices[1].MambaKey != mpub.String() || sc.Devices[1].Addresses[0].String() != "10.99.0.50" {
		t.Fatalf("after add: %+v", sc.Devices)
	}
	for _, bad := range []deviceOptions{
		{pin: pin},                         // pin taken
		{pin: "nope"},                      // not a pin
		{pin: "", mambaKey: mpub.String()}, // key without pin
		{address: "10.99.0.2"},             // laptop's
		{address: "10.99.0.1"},             // the server's
		{address: "10.98.0.9"},             // outside the network
		{address: "10.99.0.255"},           // broadcast
	} {
		d, out := newCmd(dir, "", bad)
		if err := d.run("add", []string{"other"}); err == nil {
			t.Errorf("add %+v succeeded\n%s", bad, out)
		}
	}

	// list: table and JSON.
	d, out = newCmd(dir, "", deviceOptions{})
	if err := d.run("list", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "NAME") || !strings.Contains(out.String(), "phone") || !strings.Contains(out.String(), "Mamba,Viper,Boa") {
		t.Fatalf("list:\n%s", out)
	}
	d, out = newCmd(dir, "", deviceOptions{json: true})
	if err := d.run("list", nil); err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name      string   `json:"name"`
		Protocols []string `json:"protocols"`
		Pin       string   `json:"pin"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 2 || rows[1].Pin != pin || len(rows[1].Protocols) != 3 {
		t.Fatalf("json: %v %s", err, out)
	}

	// show, rename, address.
	d, out = newCmd(dir, "", deviceOptions{})
	if err := d.run("show", []string{"laptop"}); err != nil || !strings.Contains(out.String(), "Key made on this server") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	if err := d.run("show", []string{"ghost"}); err == nil || !strings.Contains(err.Error(), "laptop, phone") {
		t.Fatalf("show unknown: %v", err)
	}
	if err := d.run("rename", []string{"phone", "laptop"}); err == nil {
		t.Fatal("renamed onto a taken name")
	}
	if err := d.run("rename", []string{"phone", "pixel"}); err != nil {
		t.Fatal(err)
	}
	if err := d.run("address", []string{"pixel", "10.99.0.2"}); err == nil {
		t.Fatal("took laptop's address")
	}
	if err := d.run("address", []string{"pixel", "10.99.0.50"}); err != nil {
		t.Fatalf("keeping its own address: %v", err)
	}
	if err := d.run("address", []string{"pixel", "10.99.0.7"}); err != nil {
		t.Fatal(err)
	}
	sc = loadServer(t, dir)
	if sc.Devices[1].Name != "pixel" || sc.Devices[1].Addresses[0].String() != "10.99.0.7" || sc.Devices[1].Pin != pin {
		t.Fatalf("after rename/address: %+v", sc.Devices[1])
	}

	// remove asks first; "n" keeps it.
	d, _ = newCmd(dir, "n\n", deviceOptions{})
	if err := d.run("remove", []string{"pixel"}); err == nil {
		t.Fatal("removed without a yes")
	}
	if len(loadServer(t, dir).Devices) != 2 {
		t.Fatal("device gone after answering no")
	}
	d, _ = newCmd(dir, "y\n", deviceOptions{})
	if err := d.run("remove", []string{"pixel"}); err != nil {
		t.Fatal(err)
	}
	if sc = loadServer(t, dir); len(sc.Devices) != 1 {
		t.Fatalf("after remove: %+v", sc.Devices)
	}

	// Wrong argument counts and unknown commands.
	for _, c := range []struct {
		verb string
		pos  []string
	}{{"show", nil}, {"rename", []string{"laptop"}}, {"list", []string{"x"}}, {"frobnicate", nil}} {
		if err := d.run(c.verb, c.pos); err == nil {
			t.Errorf("%s %v succeeded", c.verb, c.pos)
		}
	}
	// A folder with no server says so.
	d, _ = newCmd(t.TempDir(), "", deviceOptions{})
	if err := d.run("list", nil); err == nil || !strings.Contains(err.Error(), "snakey setup server") {
		t.Fatalf("no server: %v", err)
	}
}

func TestDeviceMenu(t *testing.T) {
	dir := newTestServer(t)
	_, _, pin, _ := auth.GenerateIdentity("tv")
	in := strings.Join([]string{
		"2", "2", "tv", pin, "", // add tv by pin (other ways), no Mamba key
		"4", "2", "telly", // rename it
		"3", "1", "y", // remove laptop
		"1", // list
		"8", // quit
	}, "\n") + "\n"
	d, out := newCmd(dir, in, deviceOptions{})
	if err := d.run("menu", nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sc := loadServer(t, dir)
	if len(sc.Devices) != 1 || sc.Devices[0].Name != "telly" || sc.Devices[0].Pin != pin {
		t.Fatalf("after menu: %+v\n%s", sc.Devices, out)
	}
}

func TestDevicePositionalAndFlags(t *testing.T) {
	// Flags after the name are parsed too.
	dir := newTestServer(t)
	if err := device([]string{"show", "laptop", "-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := device([]string{"show", "-dir", dir, "-name", "laptop"}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceAddByCode(t *testing.T) {
	dir := newTestServer(t)
	_, _, pin, _ := auth.GenerateIdentity("tv")
	_, mpub, _ := mamba.GenerateKey()
	code := deviceCode{Version: 1, Name: "tv", Pin: pin, MambaKey: mpub.String()}.String()
	// -pin takes a device code; with no name given, the code's is used.
	d, out := newCmd(dir, "", deviceOptions{pin: code})
	if err := d.run("add", nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sc := loadServer(t, dir)
	if last := sc.Devices[len(sc.Devices)-1]; last.Name != "tv" || last.Pin != pin || last.MambaKey != mpub.String() {
		t.Fatalf("after add by code: %+v", sc.Devices)
	}
	_, other, _ := mamba.GenerateKey()
	_, _, pin2, _ := auth.GenerateIdentity("x")
	code2 := deviceCode{Version: 1, Pin: pin2, MambaKey: mpub.String()}.String()
	for _, bad := range []deviceOptions{
		{pin: "snakey-device:broken"},
		{pin: code},  // pin taken
		{pin: code2}, // Mamba key taken
		{pin: deviceCode{Version: 1, Pin: pin2}.String(), mambaKey: other.String() + "x"}, // differs from the code
	} {
		d, out := newCmd(dir, "", bad)
		if err := d.run("add", []string{"other"}); err == nil {
			t.Errorf("add %+v succeeded\n%s", bad, out)
		}
	}
	// The interactive add shows the invite before it asks.
	d, out = newCmd(dir, "\n", deviceOptions{})
	_ = d.run("add", []string{"box"})
	if i, a := strings.Index(out.String(), "snakey-invite:"), strings.Index(out.String(), "Device code or pin"); i < 0 || a < i {
		t.Fatalf("no invite before the question:\n%s", out)
	}
}

func TestDevicePasses(t *testing.T) {
	dir := newTestServer(t)
	d, out := newCmd(dir, "", deviceOptions{})
	if err := d.run("passes", []string{"laptop", "on"}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sc := loadServer(t, dir)
	if !sc.Devices[0].MayIssue || sc.issuers() != 1 {
		t.Fatalf("passes on: %+v", sc.Devices[0])
	}
	d, out = newCmd(dir, "", deviceOptions{})
	if err := d.run("show", []string{"laptop"}); err != nil || !strings.Contains(out.String(), "may hand out passes") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	d, _ = newCmd(dir, "", deviceOptions{})
	if err := d.run("passes", []string{"laptop", "maybe"}); err == nil {
		t.Fatal("accepted maybe")
	}
	d, _ = newCmd(dir, "", deviceOptions{})
	if err := d.run("passes", []string{"laptop", "off"}); err != nil {
		t.Fatal(err)
	}
	if loadServer(t, dir).Devices[0].MayIssue {
		t.Fatal("passes off did not stick")
	}
}
