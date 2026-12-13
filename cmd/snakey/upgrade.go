package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// Set by the release build (.github/workflows/release.yml) with -ldflags -X.
var (
	// version is the release tag this program was built from.
	version = "dev"
	// assetName is this build's file name in a release, like
	// snakey-linux-arm64.
	assetName = ""
)

const (
	releaseRepo  = "irisariuan/snakey-protocol"
	checksumFile = "SHA256SUMS"
	githubAPI    = "https://api.github.com/"
	// maxBinary caps a download; a snakey binary is about 15 MB.
	maxBinary = 200 << 20
)

func printVersion() error {
	fmt.Printf("snakey %s (%s, %s)\n", version, thisAsset(), runtime.Version())
	return nil
}

// thisAsset is the release file that matches this program.
func thisAsset() string {
	if assetName != "" {
		return assetName
	}
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv7"
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "GOARM" && s.Value != "" {
					arch = "armv" + strings.SplitN(s.Value, ",", 2)[0]
				}
			}
		}
	}
	return "snakey-" + runtime.GOOS + "-" + arch
}

type release struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func (r *release) asset(name string) (url string, size int64, ok bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL, a.Size, true
		}
	}
	return "", 0, false
}

func upgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	check := fs.Bool("check", false, "only say whether a newer release exists")
	want := fs.String("version", "", "install this release tag instead of the latest, for example v0.1.0 (also to go back)")
	force := fs.Bool("force", false, "install even if this version is already running")
	noRestart := fs.Bool("no-restart", false, "do not restart the installed snakey services afterwards")
	fs.Parse(args)

	exe, err := executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return doUpgrade(ctx, upgradeOptions{exe: exe, want: *want, check: *check, force: *force, noRestart: *noRestart})
}

type upgradeOptions struct {
	exe                     string // the file to replace
	want                    string // tag, or "" for the latest
	check, force, noRestart bool
}

func doUpgrade(ctx context.Context, o upgradeOptions) error {
	exe := o.exe
	rel, err := fetchRelease(ctx, o.want)
	if err != nil {
		return err
	}
	if rel.TagName == version && !o.force {
		fmt.Printf("snakey %s is the newest release; nothing to do.\n", version)
		return nil
	}
	if o.check {
		fmt.Printf("This is snakey %s; %s is available: %s\nInstall it with: sudo snakey upgrade\n", version, rel.TagName, rel.HTMLURL)
		return nil
	}
	name := thisAsset()
	binURL, size, ok := rel.asset(name)
	if !ok {
		return fmt.Errorf("release %s has no %s for this system", rel.TagName, name)
	}
	sumURL, _, ok := rel.asset(checksumFile)
	if !ok {
		return fmt.Errorf("release %s has no %s; refusing to install a file that cannot be checked", rel.TagName, checksumFile)
	}
	if size > maxBinary {
		return fmt.Errorf("%s is %d bytes, more than a snakey binary can be", name, size)
	}

	info, err := os.Stat(exe)
	if err != nil {
		return err
	}
	// The new file is written next to the old one so the final rename stays
	// on one file system and is atomic.
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".snakey-upgrade-*")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("cannot write to %s: run it as root (with sudo)", filepath.Dir(exe))
		}
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	sums, err := download(ctx, sumURL, 1<<20, io.Discard)
	if err != nil {
		tmp.Close()
		return fmt.Errorf("%s: %w", checksumFile, err)
	}
	wantSum, err := checksumFor(sums.body, name)
	if err != nil {
		tmp.Close()
		return err
	}
	fmt.Printf("Downloading %s %s...\n", name, rel.TagName)
	got, err := download(ctx, binURL, maxBinary, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if got.sum != wantSum {
		return fmt.Errorf("%s does not match %s (got %s, want %s); nothing was changed", name, checksumFile, got.sum, wantSum)
	}
	if err := os.Chmod(tmpPath, info.Mode().Perm()|0o111); err != nil {
		return err
	}
	// Run the new file once before it replaces this one: it must start on
	// this machine and say the version it was released as.
	out, err := exec.CommandContext(ctx, tmpPath, "version").Output()
	if err != nil {
		return fmt.Errorf("the downloaded %s does not run here: %v; nothing was changed", name, err)
	}
	if !strings.Contains(string(out), rel.TagName) {
		return fmt.Errorf("the downloaded %s says %q, not %s; nothing was changed", name, strings.TrimSpace(string(out)), rel.TagName)
	}
	// rename gives the new program a new inode; this process and any
	// running service keep the old one until they restart.
	if err := os.Rename(tmpPath, exe); err != nil {
		return err
	}
	fmt.Printf("Replaced %s: %s -> %s (sha256 %s checked).\n", exe, version, rel.TagName, wantSum)

	m := newServiceManager()
	restarted := 0
	services := installedServices(m)
	for _, role := range roles {
		svc, ok := services[role]
		if !ok {
			continue
		}
		bin := svc.exe
		if bin != exe {
			fmt.Printf("The %s service runs %s, not %s: upgrade that one with: sudo %s upgrade\n", role, bin, exe, bin)
			continue
		}
		if o.noRestart {
			fmt.Printf("The %s service still runs %s until: sudo snakey service restart %s\n", role, version, role)
			continue
		}
		if err := m.restart(role); err != nil {
			return fmt.Errorf("installed %s but restarting the %s failed: %w", rel.TagName, role, err)
		}
		fmt.Printf("Restarted the %s service.\n", role)
		restarted++
	}
	if restarted == 0 {
		fmt.Println("Restart any snakey server or client that is running to use the new version.")
	}
	return nil
}

var tagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func fetchRelease(ctx context.Context, tag string) (*release, error) {
	if tag != "" && !tagPattern.MatchString(tag) {
		return nil, fmt.Errorf("%q is not a release tag like v0.1.0", tag)
	}
	url := releaseAPI + "/releases/latest"
	if tag != "" {
		url = releaseAPI + "/releases/tags/" + tag
	}
	got, err := download(ctx, url, 4<<20, io.Discard)
	if err != nil {
		if errors.Is(err, errNotFound) {
			if tag != "" {
				return nil, fmt.Errorf("no release %s at github.com/%s", tag, releaseRepo)
			}
			return nil, fmt.Errorf("github.com/%s has no release yet", releaseRepo)
		}
		return nil, err
	}
	var r release
	if err := json.Unmarshal(got.body, &r); err != nil {
		return nil, fmt.Errorf("reading the release: %w", err)
	}
	if r.TagName == "" {
		return nil, errors.New("the release has no tag")
	}
	return &r, nil
}

// releaseAPI is the repository's REST API root (GitHub REST API, "Get the
// latest release" and "Get a release by tag name"). Tests point it at a
// local server.
var releaseAPI = githubAPI + "repos/" + releaseRepo

var errNotFound = errors.New("not found")

type downloaded struct {
	body []byte // kept only when w is io.Discard
	sum  string // sha256, hex
}

// download fetches url over HTTPS (the proxy settings in the environment
// apply), at most limit bytes. With w = io.Discard the body is returned;
// otherwise it goes to w. Either way its sha256 is returned.
func download(ctx context.Context, url string, limit int64, w io.Writer) (*downloaded, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "snakey-upgrade/"+version)
	if strings.HasPrefix(url, githubAPI) {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	h := sha256.New()
	var keep strings.Builder
	dst := io.MultiWriter(h, w)
	if w == io.Discard {
		dst = io.MultiWriter(h, &keep)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if n > limit {
		return nil, fmt.Errorf("GET %s: more than %d bytes", url, limit)
	}
	d := &downloaded{sum: hex.EncodeToString(h.Sum(nil))}
	if w == io.Discard {
		d.body = []byte(keep.String())
	}
	return d, nil
}

// checksumFor finds name in a sha256sum listing ("<hex>  <name>" per line,
// a "*" before the name in binary mode).
func checksumFor(list []byte, name string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(list)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			sum := strings.ToLower(f[0])
			if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
				return "", fmt.Errorf("%s has a malformed line for %s", checksumFile, name)
			}
			return sum, nil
		}
	}
	return "", fmt.Errorf("%s does not list %s", checksumFile, name)
}
