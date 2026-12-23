package mamba

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A dial that is cancelled ends at once, also with a server that is silent.
func TestCancelledDialEnds(t *testing.T) {
	srvConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cancelled := make(chan time.Time, 1)
	go func() {
		if _, _, err := srvConn.ReadFrom(make([]byte, 2048)); err != nil {
			return
		}
		cancelled <- time.Now()
		cancel()
	}()
	_, srv, _ := GenerateKey()
	key, _, _ := GenerateKey()
	_, err = Dial(ctx, Target{Addr: srvConn.LocalAddr().String(), ServerKey: srv, Key: key}, &tunnel.Dialer{})
	if err == nil {
		t.Fatal("connected")
	}
	if d := time.Since(<-cancelled); d > 500*time.Millisecond {
		t.Errorf("ended %v after the cancel: %v", d, err)
	}
}
