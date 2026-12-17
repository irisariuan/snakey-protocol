//go:build linux || darwin

package tun

import (
	"testing"
	"time"
)

// A command that hangs is killed after CommandTimeout, also when it left
// a child running that holds its output open.
func TestCommandTimeout(t *testing.T) {
	defer func(d time.Duration) { CommandTimeout = d }(CommandTimeout)
	CommandTimeout = 200 * time.Millisecond
	for _, c := range [][]string{
		{"sleep", "30"},
		{"sh", "-c", "sleep 30 & sleep 30"},
	} {
		start := time.Now()
		err := run(c[0], c[1:]...)
		if err == nil {
			t.Fatalf("%v: no error from a command that was killed", c)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%v: took %v, want about the timeout", c, d)
		}
		start = time.Now()
		if _, err := output(c[0], c[1:]...); err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("%v: output: err %v after %v", c, err, time.Since(start))
		}
	}
	if err := run("true"); err != nil {
		t.Fatalf("a quick command failed: %v", err)
	}
}
