package transport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
)

// The patched quic-go must really switch controllers: with "none" the
// window is unlimited, with "bbr" (and quic-go's default Reno) it is a
// real, finite window. Checked on the sending side after a transfer.
func TestCongestionSettingReachesQUIC(t *testing.T) {
	for _, tc := range []struct {
		cc        string
		unlimited bool
	}{{"none", true}, {"bbr", false}, {"", false}} {
		t.Run(tc.cc, func(t *testing.T) {
			if got := congestionWindowAfterSend(t, tc.cc); (got > 1<<40) != tc.unlimited {
				t.Fatalf("congestion window %d with %q", got, tc.cc)
			}
		})
	}
}

func TestUnknownCongestionSettingIsRefused(t *testing.T) {
	if _, err := ParseCongestion("cubic"); err == nil {
		t.Fatal("cubic accepted")
	}
	_, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{SnakeyCongestionControl: "cubic"})
	if err == nil {
		t.Fatal("quic-go accepted an unknown controller")
	}
}

func serverTLS(t *testing.T) *tls.Config {
	id, _ := testkit.Identity(t, "server")
	return &tls.Config{Certificates: []tls.Certificate{id}, NextProtos: []string{"cc-test"}}
}

func congestionWindowAfterSend(t *testing.T, cc string) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			got <- err
			return
		}
		s, err := c.AcceptStream(ctx)
		if err != nil {
			got <- err
			return
		}
		_, err = io.Copy(io.Discard, s)
		got <- err
	}()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tr := &quic.Transport{Conn: udp}
	defer tr.Close()
	c, err := tr.Dial(ctx, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"cc-test"}},
		&quic.Config{SnakeyCongestionControl: cc})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	s, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 2<<20)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	return c.ConnectionStats().CongestionWindow
}
