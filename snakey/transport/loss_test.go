package transport

import (
	"context"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// lossyRelay forwards UDP between one client and a server, delaying every
// packet and dropping some at random.
func lossyRelay(t *testing.T, server *net.UDPAddr, delay time.Duration, loss float64) *net.UDPAddr {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	var client atomic.Pointer[net.UDPAddr]
	pass := func(send func([]byte)) func([]byte) {
		return func(b []byte) {
			if rand.Float64() < loss {
				return
			}
			p := append([]byte(nil), b...)
			time.AfterFunc(delay, func() { send(p) })
		}
	}
	up := pass(func(p []byte) { back.Write(p) })
	down := pass(func(p []byte) {
		if a := client.Load(); a != nil {
			front.WriteToUDP(p, a)
		}
	})
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(a)
			up(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			down(buf[:n])
		}
	}()
	return front.LocalAddr().(*net.UDPAddr)
}

// On a link with random loss the fast path must keep carrying packets at
// the rate they are offered. With congestion control on the outer QUIC
// connection (stock quic-go), each loss shrinks the window, the datagram
// queue fills, and the sender stalls: this test then takes tens of seconds.
//
// With BBR the outer connection paces, but BBR does not treat random loss
// as congestion, so it must keep the rate too.
func TestFastPathKeepsRateUnderLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("sends 4 MB")
	}
	for _, cc := range []Congestion{CongestionNone, CongestionBBR} {
		t.Run(cc.String(), func(t *testing.T) { keepsRateUnderLoss(t, cc) })
	}
}

func keepsRateUnderLoss(t *testing.T, cc Congestion) {
	w := newWorldCC(t, shape.Off, cc)
	relay := lossyRelay(t, w.srv.Addr().(*net.UDPAddr), 20*time.Millisecond, 0.02)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var s tunnel.Session
	var err error
	// The handshake itself can lose packets; QUIC retries.
	s, err = DialFast(ctx, FastTarget{Addr: relay.String(), Knock: w.knock, Congestion: cc},
		&tunnel.Dialer{Identity: w.clientID, ServerPin: w.serverPin})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const n = 3000
	got := make(chan int, 1)
	go func() {
		c := 0
		timeout := time.After(15 * time.Second)
		for {
			select {
			case <-w.srvDev.Out:
				c++
			case <-timeout:
				got <- c
				return
			case <-time.After(time.Second):
				got <- c
				return
			}
		}
	}()
	start := time.Now()
	for i := range n {
		// About 50 Mbit/s offered: 1280-byte packets every 200 µs.
		if i%25 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := s.WritePacket(testkit.UDP4(clientAddr, lanHost, tunnel.DefaultMTU, uint32(i))); err != nil {
			t.Fatal(err)
		}
	}
	sendTime := time.Since(start)
	arrived := <-got
	t.Logf("sent %d packets in %v, %d arrived (%.1f%%)", n, sendTime.Round(time.Millisecond), arrived, 100*float64(arrived)/n)
	if sendTime > 3*time.Second {
		t.Fatalf("sending %d packets took %v: the outer connection is throttling the tunnel", n, sendTime)
	}
	if arrived < n*9/10 {
		t.Fatalf("only %d of %d packets arrived over a link with 2%% loss", arrived, n)
	}
}
