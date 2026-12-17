package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The first Ctrl-C starts the clean-up; a second one ends the program even
// if the clean-up hangs.
func TestSecondInterruptQuits(t *testing.T) {
	if os.Getenv("SNAKEY_SIGNAL_HELPER") == "1" {
		ctx, stop := signalContext()
		defer stop()
		os.Stdout.WriteString("ready\n")
		<-ctx.Done()
		os.Stdout.WriteString("cleaning\n")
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
	buf := make([]byte, 0, 64)
	wait := func(word string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(string(buf), word) {
			if time.Now().After(deadline) {
				t.Fatalf("the helper never printed %q (got %q)", word, buf)
			}
			b := make([]byte, 64)
			n, err := out.Read(b)
			buf = append(buf, b[:n]...)
			if err != nil {
				t.Fatalf("helper output ended: %v (got %q)", err, buf)
			}
		}
	}
	wait("ready")
	cmd.Process.Signal(os.Interrupt)
	wait("cleaning")
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// The handler is removed right after the first interrupt; until
	// then another one is caught and does nothing.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	timeout := time.After(10 * time.Second)
	for {
		cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			done <- err
		case <-tick.C:
			continue
		case <-timeout:
			t.Fatal("a second interrupt did not end the program")
		}
		break
	}
	select {
	case err := <-done:
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("helper ended with %v, want killed by the second interrupt", err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGINT {
			t.Fatalf("helper ended with %v, want killed by SIGINT", err)
		}
	}
}
