package mamba

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// TestFullSessionQueueDropsAreCounted: a session whose reader does not
// keep up fills its queue; the data packets that find no room are
// thrown away and must show in Server.Dropped.
func TestFullSessionQueueDropsAreCounted(t *testing.T) {
	srvKey, srvPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cliKey, cliPub, _ := GenerateKey()
	got := make(chan *serverSession, 1)
	ep := &tunnel.Endpoint{
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)}}, true
		},
		Shape: shape.Off,
		// The session's reader never reads: its queue only fills.
		Serve: func(s tunnel.Session) error {
			got <- s.(*serverSession)
			<-s.(*serverSession).done
			return nil
		},
	}
	srv, err := Listen("127.0.0.1:0", Config{Key: srvKey, Device: func(pub Key) (auth.Device, bool) {
		return auth.Device{Name: "phone"}, pub == cliPub
	}}, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := Dial(ctx, Target{Addr: srv.Addr().String(), ServerKey: srvPub, Key: cliKey}, &tunnel.Dialer{Shape: shape.Off})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	var ss *serverSession
	select {
	case ss = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no server session")
	}
	base := srv.Dropped()

	// Send in small, paced batches so the loopback socket loses none:
	// every packet reaches the server and is either queued or dropped.
	const total = queueLen + 300
	sent := 0
	for sent < total {
		n := min(32, total-sent)
		pkts := make([][]byte, n)
		for i := range pkts {
			pkts[i] = testkit.UDP4(clientAddr, lanHost, 100, uint32(sent+i+1))
		}
		if err := cli.(tunnel.BatchSession).WritePackets(pkts); err != nil {
			t.Fatal(err)
		}
		sent += n
		time.Sleep(time.Millisecond)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		queued, dropped := len(ss.in), srv.Dropped()-base
		if queued == queueLen && queued+int(dropped) == total {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued %d + dropped %d, want %d + %d (all %d sent packets accounted for)",
				queued, dropped, queueLen, total-queueLen, total)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
