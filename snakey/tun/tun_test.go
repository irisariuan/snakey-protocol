//go:build linux || darwin

package tun

import (
	"os"
	"testing"
)

// rootTest skips unless the test runs as root with SNAKEY_TUN_ROOT=1: it
// makes a real TUN interface and changes the routing table (CI only).
// With the variable set the test fails instead of skipping, so a CI job
// cannot pass without running it.
func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("SNAKEY_TUN_ROOT") != "1" {
		t.Skip("needs root and SNAKEY_TUN_ROOT=1")
	}
	if os.Geteuid() != 0 {
		t.Fatal("SNAKEY_TUN_ROOT=1 but not running as root")
	}
}
