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
	srv, cli, ss := stalledSession(t)
	base := srv.Dropped()

	// Send in small, paced batches so the loopback socket loses none:
	// every packet reaches the server and is either queued or dropped.
	const total = queueLen + 300
	sendPaced(t, cli, total)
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

// TestPacketsQueuedWhenASessionEndsAreCounted: packets still waiting
// in a session's queue when it ends were received but never delivered.
func TestPacketsQueuedWhenASessionEndsAreCounted(t *testing.T) {
	srv, cli, ss := stalledSession(t)
	const total = 200
	sendPaced(t, cli, total)
	deadline := time.Now().Add(5 * time.Second)
	for len(ss.in) < total {
		if time.Now().After(deadline) {
			t.Fatalf("queued %d of %d", len(ss.in), total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	base := srv.Dropped()
	ss.Close()
	if got := srv.Dropped() - base; got != total || len(ss.in) != 0 {
		t.Fatalf("after Close: dropped %d, still queued %d; want %d, 0", got, len(ss.in), total)
	}
}

// stalledSession starts a server whose session reader never reads, and
// a client connected to it.
func stalledSession(t *testing.T) (*Server, tunnel.Session, *serverSession) {
	t.Helper()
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
	t.Cleanup(func() { srv.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := Dial(ctx, Target{Addr: srv.Addr().String(), ServerKey: srvPub, Key: cliKey}, &tunnel.Dialer{Shape: shape.Off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	var ss *serverSession
	select {
	case ss = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no server session")
	}
	return srv, cli, ss
}

// sendPaced sends total packets in small, paced batches so the loopback
// socket loses none: every packet reaches the server.
func sendPaced(t *testing.T, cli tunnel.Session, total int) {
	t.Helper()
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
}
