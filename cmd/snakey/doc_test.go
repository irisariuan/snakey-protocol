package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func readDoc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// jsonFields lists the names of all fields of a config, also in blocks.
func jsonFields(t reflect.Type, out map[string]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t.PkgPath() != reflect.TypeFor[serverConfig]().PkgPath() {
		return
	}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name == "" {
			continue
		}
		out[name] = true
		jsonFields(t.Field(i).Type, out)
	}
}

// TestConfigDoc: docs/CONFIG.md names every field, and the server and the
// client take its examples.
func TestConfigDoc(t *testing.T) {
	doc := readDoc(t, "CONFIG.md")
	server, client, ok := strings.Cut(doc, "\n## Device: `client.json`\n")
	if !ok {
		t.Fatal("CONFIG.md has no part about client.json")
	}
	for _, c := range []struct {
		name, part, all string
		config          any
	}{
		{"server", server, server, &serverConfig{}},
		{"client", client, doc, &clientConfig{}}, // it refers to the server's part
	} {
		_, rest, _ := strings.Cut(c.part, "<!-- check: "+c.name+" -->\n```json\n")
		example, _, ok := strings.Cut(rest, "\n```")
		if !ok {
			t.Fatalf("CONFIG.md has no example for the %s", c.name)
		}
		dec := json.NewDecoder(bytes.NewReader([]byte(example)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(c.config); err != nil {
			t.Errorf("CONFIG.md, example for the %s: %v", c.name, err)
		}
		fields := map[string]bool{}
		jsonFields(reflect.TypeOf(c.config), fields)
		for f := range fields {
			if !strings.Contains(c.all, "`"+f+"`") {
				t.Errorf("CONFIG.md does not describe %q (%s)", f, c.name)
			}
		}
	}
}

// TestCommandDoc: docs/CLI.md has every command of the program.
func TestCommandDoc(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	doc := readDoc(t, "CLI.md")
	_, cases, _ := strings.Cut(string(src), "switch os.Args[1] {")
	cases, _, _ = strings.Cut(cases, "default:")
	found := regexp.MustCompile(`case "([a-z]+)"`).FindAllStringSubmatch(cases, -1)
	if len(found) < 10 {
		t.Fatalf("only %d commands were found in main.go", len(found))
	}
	for _, m := range found {
		if !strings.Contains(doc, "`"+m[1]+"`") && !strings.Contains(doc, "`snakey "+m[1]+"`") {
			t.Errorf("CLI.md does not describe snakey %s", m[1])
		}
	}
}
