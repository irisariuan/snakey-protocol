package cobra

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A dial that is cancelled ends at once, also with a server that is silent.
func TestCancelledDialEnds(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cancelled := make(chan time.Time, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Read(make([]byte, 2048))
		cancelled <- time.Now()
		cancel()
		time.Sleep(3 * time.Second)
	}()
	_, srv, _ := mamba.GenerateKey()
	key, _, _ := mamba.GenerateKey()
	_, err = Dial(ctx, Target{Addr: ln.Addr().String(), ServerKey: srv, Key: key}, &tunnel.Dialer{})
	if err == nil {
		t.Fatal("connected")
	}
	if d := time.Since(<-cancelled); d > 500*time.Millisecond {
		t.Errorf("ended %v after the cancel: %v", d, err)
	}
}
