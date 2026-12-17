package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// The first Ctrl-C starts the clean-up; a second one ends the program even
// if the clean-up hangs, but only once a change to the system's DNS that
// is under way is done.
func TestSecondInterruptQuits(t *testing.T) {
	if os.Getenv("SNAKEY_SIGNAL_HELPER") == "1" {
		ctx, stop := signalContext()
		defer stop()
		os.Stdout.WriteString("ready\n")
		<-ctx.Done()
		systemChange.Lock() // a DNS change under way
		os.Stdout.WriteString("cleaning\n")
		time.Sleep(time.Second)
		os.Stdout.WriteString("changed\n")
		systemChange.Unlock()
		time.Sleep(time.Minute) // a clean-up that hangs
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecondInterruptQuits$")
	cmd.Env = append(os.Environ(), "SNAKEY_SIGNAL_HELPER=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var mu sync.Mutex
	var buf bytes.Buffer
	eof := make(chan struct{})
	go func() {
		defer close(eof)
		b := make([]byte, 256)
		for {
			n, err := out.Read(b)
			mu.Lock()
			buf.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	printed := func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
	wait := func(word string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(printed(), word); {
			if time.Now().After(deadline) {
				t.Fatalf("the helper never printed %q (got %q)", word, printed())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("ready")
	cmd.Process.Signal(os.Interrupt)
	wait("cleaning")
	sentAt := time.Now()
	// Until the handler has seen the first interrupt another one may be
	// taken as the first: keep sending until the helper ends.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	timeout := time.After(10 * time.Second)
	for ended := false; !ended; {
		cmd.Process.Signal(os.Interrupt)
		select {
		case <-eof:
			ended = true
		case <-tick.C:
		case <-timeout:
			t.Fatal("a second interrupt did not end the program")
		}
	}
	err = cmd.Wait()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 1 {
		t.Fatalf("helper ended with %v, want exit status 1", err)
	}
	if time.Since(sentAt) < 800*time.Millisecond {
		t.Fatal("the second interrupt did not wait for the DNS change under way")
	}
	if !strings.Contains(printed(), "changed") {
		t.Fatalf("the helper quit in the middle of a DNS change (got %q)", printed())
	}
}
