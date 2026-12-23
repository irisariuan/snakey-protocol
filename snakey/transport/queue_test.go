package transport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// The connection's own queue of received datagrams (in front of the
// HTTP/3 stream queues) must hold a burst while its reader is busy. On a
// machine short of CPU the goroutine that empties it into the streams
// falls behind; with quic-go's 128 the rest of the burst was dropped,
// and TCP inside the tunnel stalled for seconds (the 30 s failure of
// snake-core's TestImportAndCarry/quic on macOS). Plain QUIC here, so
// that this queue is the only one between the network and the reader.
func TestConnectionKeepsBurstForBusyReader(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conf := &quic.Config{EnableDatagrams: true, SnakeyCongestionControl: "none"}
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tr := &quic.Transport{Conn: udp}
	defer tr.Close()
	c, err := tr.Dial(ctx, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"cc-test"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	s, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.CloseWithError(0, "")

	const burst = 400 // more than stock quic-go's 128, less than 512
	payload := make([]byte, 1000)
	for i := range burst {
		// In small groups, so that the kernel's socket buffers are not
		// what the burst overflows.
		if i%20 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
		if err := c.SendDatagram(payload); err != nil {
			t.Fatal(err)
		}
	}
	// A stream after the burst: once its end is read, the burst has been
	// taken in, all but the last few datagrams (up to quic-go's send
	// queue of 32), which can share packets with the stream and follow
	// at once. The reads below wait for those too.
	st, err := c.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("end")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	in, err := s.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(in); err != nil {
		t.Fatal(err)
	}
	// Only now does anything read the datagrams.
	n := 0
	for {
		rctx, rcancel := context.WithTimeout(ctx, 200*time.Millisecond)
		_, err := s.ReceiveDatagram(rctx)
		rcancel()
		if err != nil {
			break
		}
		n++
	}
	if n < burst*95/100 {
		t.Fatalf("%d of %d datagrams reached a reader that came late", n, burst)
	}
}
