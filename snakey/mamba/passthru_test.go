package mamba

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

func TestSealSplitRoundTrip(t *testing.T) {
	a, b := testKeys(t)
	pkt := bytes.Repeat([]byte{7}, 500)
	wire := a.sealSplit(nil, 5, pkt, 40)
	if len(wire) != len(pkt)+ptOverhead || wire[0]&0x80 == 0 || wire[4] != 40 {
		t.Fatalf("wire: %d bytes, first %#x, split %d", len(wire), wire[0], wire[4])
	}
	if !bytes.Equal(wire[HeaderSize+1+40+TagSize:], pkt[40:]) {
		t.Fatal("the payload was changed")
	}
	got, n, ok := b.open(nil, wire)
	if !ok || n != 5 || !bytes.Equal(got, pkt) {
		t.Fatalf("open: ok %v, n %d", ok, n)
	}
	// The header and the split length are authenticated.
	for _, pos := range []int{0, 3, 4, 10, HeaderSize + 1 + 40 + 2} {
		b := &keys{recv: b.recv}
		bad := bytes.Clone(wire)
		bad[pos] ^= 1
		if _, _, ok := b.open(nil, bad); ok {
			t.Fatalf("flip at %d not caught", pos)
		}
	}
	// The payload is not (the person's choice): a flipped payload byte
	// arrives flipped, and the application's TLS catches it.
	b2 := &keys{recv: b.recv}
	bad := bytes.Clone(wire)
	bad[len(bad)-1] ^= 1
	if got, _, ok := b2.open(nil, bad); !ok || got[len(got)-1] == pkt[len(pkt)-1] {
		t.Fatal("payload bytes are checked after all")
	}
	// Normal packets never carry the flag.
	if w := a.seal(nil, 1<<31+3, pkt); w[0]&0x80 != 0 {
		t.Fatal("a plain packet has the passthrough bit")
	}
}

// testKeys returns a sender and a receiver sharing one key.
func testKeys(t *testing.T) (*keys, *keys) {
	t.Helper()
	w := newWorld(t, shape.Off)
	cs := w.dial(t, nil).(*clientSession)
	k := cs.cur.Load()
	// The client's send cipher pairs with the server's receive cipher;
	// build a receiver from the same handshake by asking the server.
	var ss *serverSession
	select {
	case s := <-w.sessionsSeen:
		ss = s.(*serverSession)
	case <-time.After(2 * time.Second):
		t.Fatal("no server session")
	}
	return &keys{send: k.send}, &keys{recv: ss.recvKeys().recv}
}

// relay forwards UDP between a client and a server and counts the
// passthrough packets each way.
type relay struct {
	conn       *net.UDPConn
	server     *net.UDPAddr
	client     atomic.Pointer[net.UDPAddr]
	up, down   atomic.Int64
	upPT, dnPT atomic.Int64
}

func newRelay(t *testing.T, server net.Addr) *relay {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{conn: c, server: server.(*net.UDPAddr)}
	out, err := net.DialUDP("udp", nil, r.server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); out.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.client.Store(from)
			r.up.Add(1)
			if buf[0]&0x80 != 0 {
				r.upPT.Add(1)
			}
			out.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := out.Read(buf)
			if err != nil {
				return
			}
			r.down.Add(1)
			if buf[0]&0x80 != 0 {
				r.dnPT.Add(1)
			}
			if to := r.client.Load(); to != nil {
				c.WriteToUDP(buf[:n], to)
			}
		}
	}()
	return r
}

// tlsFlow makes the packets of one TLS connection's start: a ClientHello
// up, then application data each way.
func tlsPacket(src, dst netip.Addr, sport, dport uint16, seq uint32, typ byte, n int, tag uint32) []byte {
	pay := make([]byte, 5+n)
	pay[0], pay[1], pay[2] = typ, 3, 3
	binary.BigEndian.PutUint16(pay[3:5], uint16(n))
	binary.BigEndian.PutUint32(pay[5:9], tag)
	p := make([]byte, 40+len(pay))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, 6
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[20:22], sport)
	binary.BigEndian.PutUint16(p[22:24], dport)
	binary.BigEndian.PutUint32(p[24:28], seq)
	p[32] = 5 << 4
	p[33] = 0x18 // ACK, PSH
	copy(p[40:], pay)
	return p
}

func TestPassthroughEndToEnd(t *testing.T) {
	for _, both := range []bool{true, false} {
		w := newWorld(t, shape.Off)
		w.passthrough = both
		w.srv.Close()
		srv, err := w.listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		w.srv = srv
		r := newRelay(t, srv.Addr())
		tgt := w.target()
		tgt.Addr = r.conn.LocalAddr().String()
		tgt.Passthrough = both
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s, err := Dial(ctx, tgt, &tunnel.Dialer{})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		ss := (<-w.sessionsSeen).(*serverSession)
		if !s.Params().Passthrough {
			t.Fatal("the server did not announce passthrough")
		}
		deadline := time.Now().Add(2 * time.Second)
		for !ss.peerRx.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !ss.peerRx.Load() {
			t.Fatal("the server did not hear the client's notice")
		}
		cliDev := testkit.NewDevice(256)
		go tunnel.Pump(context.Background(), cliDev, s)
		defer cliDev.Close()

		// The handshake's records: ClientHello up, ServerHello down.
		cliDev.In <- tlsPacket(clientAddr, lanHost, 50000, 443, 1, 0x16, 200, 1)
		recv(t, w.srvDev.Out)
		w.srvDev.In <- tlsPacket(lanHost, clientAddr, 443, 50000, 1, 0x16, 100, 2)
		recv(t, cliDev.Out)
		// Count from here: handshake messages start with random bytes.
		r.upPT.Store(0)
		r.dnPT.Store(0)
		r.up.Store(0)
		r.down.Store(0)
		for i := range 20 {
			up := tlsPacket(clientAddr, lanHost, 50000, 443, uint32(1000+i*2000), 0x17, 1000, uint32(i+10))
			cliDev.In <- bytes.Clone(up)
			if got := recv(t, w.srvDev.Out); !bytes.Equal(got, up) {
				t.Fatalf("up %d changed", i)
			}
			down := tlsPacket(lanHost, clientAddr, 443, 50000, uint32(9000+i*2000), 0x17, 1000, uint32(i+100))
			w.srvDev.In <- bytes.Clone(down)
			if got := recv(t, cliDev.Out); !bytes.Equal(got, down) {
				t.Fatalf("down %d changed", i)
			}
		}
		up, dn := r.upPT.Load(), r.dnPT.Load()
		t.Logf("passthrough=%v: up %d of %d, down %d of %d packets passed through", both, up, r.up.Load(), dn, r.down.Load())
		if both && (up != 20 || dn != 20) || !both && (up != 0 || dn != 0) {
			t.Fatalf("passthrough=%v: %d up, %d down", both, up, dn)
		}
	}
}
