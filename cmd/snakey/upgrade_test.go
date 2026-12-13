package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestChecksumFor(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	list := []byte(sum + "  snakey-linux-amd64\n" + strings.Repeat("cd", 32) + " *snakey-darwin-arm64\n")
	if got, err := checksumFor(list, "snakey-linux-amd64"); err != nil || got != sum {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := checksumFor(list, "snakey-darwin-arm64"); err != nil || got != strings.Repeat("cd", 32) {
		t.Fatalf("binary-mode line: got %q, %v", got, err)
	}
	if _, err := checksumFor(list, "snakey-linux-arm64"); err == nil {
		t.Fatal("found a name that is not listed")
	}
	if _, err := checksumFor([]byte("zz  snakey-linux-amd64\n"), "snakey-linux-amd64"); err == nil {
		t.Fatal("accepted a malformed sum")
	}
}

func TestFetchReleaseRejectsOddTags(t *testing.T) {
	for _, tag := range []string{"latest", "../x", "v1.2", "v1.2.3/../../x", "v1.2.3?x"} {
		if _, err := fetchRelease(context.Background(), tag); err == nil || !strings.Contains(err.Error(), "not a release tag") {
			t.Errorf("%q: %v", tag, err)
		}
	}
}

// TestUpgrade builds two snakey programs, an old one and a release, serves
// the release like GitHub does and upgrades the old one in place.
func TestUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program twice")
	}
	dir := t.TempDir()
	build := func(out, ver string) {
		cmd := exec.Command("go", "build", "-o", out, "-ldflags", "-X main.version="+ver, ".")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, b)
		}
	}
	old := filepath.Join(dir, "bin", "snakey")
	os.MkdirAll(filepath.Dir(old), 0o755)
	build(old, "v0.0.1")
	newBin := filepath.Join(dir, "new")
	build(newBin, "v9.9.9")
	body, _ := os.ReadFile(newBin)
	h := sha256.Sum256(body)
	name := thisAsset()

	sums := hex.EncodeToString(h[:]) + "  " + name + "\n"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest", "/releases/tags/v9.9.9":
			json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v9.9.9",
				"html_url": srv.URL,
				"assets": []map[string]any{
					{"name": name, "browser_download_url": srv.URL + "/bin", "size": len(body)},
					{"name": checksumFile, "browser_download_url": srv.URL + "/sums", "size": len(sums)},
				},
			})
		case "/bin":
			w.Write(body)
		case "/sums":
			fmt.Fprint(w, sums)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer func(v string) { releaseAPI = v }(releaseAPI)
	releaseAPI = srv.URL

	ctx := context.Background()
	if err := doUpgrade(ctx, upgradeOptions{exe: old, want: "v1.0.0", noRestart: true}); err == nil || !strings.Contains(err.Error(), "no release v1.0.0") {
		t.Fatalf("missing tag: %v", err)
	}

	// A wrong checksum leaves the old program alone.
	good := sums
	sums = strings.Repeat("00", 32) + "  " + name + "\n"
	if err := doUpgrade(ctx, upgradeOptions{exe: old, noRestart: true}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("bad checksum: %v", err)
	}
	if out, _ := exec.Command(old, "version").Output(); !strings.Contains(string(out), "v0.0.1") {
		t.Fatalf("old program changed after a failed upgrade: %s", out)
	}
	sums = good

	if err := doUpgrade(ctx, upgradeOptions{exe: old, noRestart: true}); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(old, "version").Output()
	if err != nil || !strings.Contains(string(out), "v9.9.9") {
		t.Fatalf("after upgrade: %s %v", out, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "bin", ".snakey-upgrade-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
