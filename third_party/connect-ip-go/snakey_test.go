package connectip

// SNAKEY PATCH: tests of what snakey added to this copy (ReadPackets).

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlogwriter"
)

// fakeStream is an HTTP/3 request stream whose datagrams the test
// supplies. Capsules written to it are thrown away, and it never
// delivers one.
type fakeStream struct {
	datagrams chan []byte
	closed    chan struct{}
	once      sync.Once
}

func newFakeStream() *fakeStream {
	return &fakeStream{datagrams: make(chan []byte, 1024), closed: make(chan struct{})}
}

func (s *fakeStream) Read([]byte) (int, error) {
	<-s.closed
	return 0, io.EOF
}
func (s *fakeStream) Write(b []byte) (int, error) { return len(b), nil }
func (s *fakeStream) Close() error                { s.once.Do(func() { close(s.closed) }); return nil }

func (s *fakeStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case d := <-s.datagrams:
		return d, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (s *fakeStream) ReceiveDatagramNow() ([]byte, bool) {
	select {
	case d := <-s.datagrams:
		return d, true
	default:
		return nil, false
	}
}

func (s *fakeStream) SendDatagram([]byte) error        { return nil }
func (s *fakeStream) CancelRead(quic.StreamErrorCode)  { s.Close() }
func (s *fakeStream) CancelWrite(quic.StreamErrorCode) {}
func (s *fakeStream) SetWriteDeadline(time.Time) error { return nil }
func (s *fakeStream) StreamID() quic.StreamID          { return 0 }
func (s *fakeStream) QlogTrace() qlogwriter.Trace      { return nil }

var (
	testPeer = netip.MustParseAddr("10.99.0.2")
	testLAN  = netip.MustParseAddr("192.168.50.7")
)

// udpPacket builds an IPv4/UDP packet of size bytes whose payload starts
// with tag.
func udpPacket(src, dst netip.Addr, size int, tag uint32) []byte {
	b := make([]byte, size)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(size))
	b[8] = 64
	b[9] = 17
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	binary.BigEndian.PutUint32(b[28:32], tag)
	return b
}

// datagram puts a context ID in front of a packet, as the peer does.
func datagram(contextID byte, pkt []byte) []byte {
	return append([]byte{contextID}, pkt...)
}

// newTestConn returns the server's end of a tunnel that gave its peer
// the address testPeer and offers it the network of testLAN.
func newTestConn(t *testing.T) (*Conn, *fakeStream) {
	t.Helper()
	str := newFakeStream()
	c := newProxiedConn(str, func() error { return nil })
	t.Cleanup(func() { c.Close() })
	if err := c.AssignAddresses([]netip.Prefix{netip.PrefixFrom(testPeer, 32)}); err != nil {
		t.Fatal(err)
	}
	lan := netip.MustParsePrefix("192.168.50.0/24")
	err := c.AdvertiseRoute([]IPRoute{{StartIP: lan.Addr(), EndIP: netip.MustParseAddr("192.168.50.255")}})
	if err != nil {
		t.Fatal(err)
	}
	return c, str
}

func tagOf(p []byte) uint32 { return binary.BigEndian.Uint32(p[28:32]) }

// A batch holds the packets that had arrived, in order and whole, and
// leaves out exactly the datagrams that a single read refuses too: one
// from an address the peer does not have, one to an address outside the
// tunnel, one of another context, and one that is no IP packet.
func TestReadPacketsChecksEveryPacket(t *testing.T) {
	c, str := newTestConn(t)
	other := netip.MustParseAddr("10.99.0.3")
	outside := netip.MustParseAddr("8.8.8.8")

	str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 100, 1))
	str.datagrams <- datagram(0, udpPacket(other, testLAN, 100, 666))    // spoofed source
	str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 1280, 2))  // full size
	str.datagrams <- datagram(1, udpPacket(testPeer, testLAN, 100, 667)) // unknown context
	str.datagrams <- datagram(0, []byte{0x45, 0, 0})                     // cut-off IP header
	str.datagrams <- datagram(0, udpPacket(testPeer, outside, 100, 668)) // destination not ours
	str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 60, 3))

	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	sizes := make([]int, len(bufs))
	n, err := c.ReadPackets(bufs, sizes)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		tag  uint32
		size int
	}{{1, 100}, {2, 1280}, {3, 60}}
	if n != len(want) {
		t.Fatalf("read %d packets, want %d", n, len(want))
	}
	for i, w := range want {
		if sizes[i] != w.size || tagOf(bufs[i][:sizes[i]]) != w.tag {
			t.Errorf("packet %d: %d bytes with tag %d, want %d bytes with tag %d",
				i, sizes[i], tagOf(bufs[i][:sizes[i]]), w.size, w.tag)
		}
	}
	if len(str.datagrams) != 0 {
		t.Errorf("%d datagrams were left behind", len(str.datagrams))
	}
}

// A datagram without a whole context ID ends the reading with an
// error, wherever in a batch it is, as it does for a single read.
func TestReadPacketsRefusesMalformedDatagram(t *testing.T) {
	for _, bad := range [][]byte{{}, {0x40}} {
		for _, before := range []int{0, 3} {
			c, str := newTestConn(t)
			for i := range before {
				str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, uint32(i)))
			}
			str.datagrams <- bad
			bufs := make([][]byte, 8)
			for i := range bufs {
				bufs[i] = make([]byte, 1500)
			}
			n, err := c.ReadPackets(bufs, make([]int, len(bufs)))
			if err == nil || n != 0 {
				t.Errorf("datagram %x after %d packets: read %d packets, error %v", bad, before, n, err)
			}
		}
	}
}

// A batch never takes more packets than the caller has buffers for,
// and the rest stays for the next read.
func TestReadPacketsStopsAtTheLastBuffer(t *testing.T) {
	c, str := newTestConn(t)
	const total = 10
	for i := range total {
		str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, uint32(i)))
	}
	bufs := make([][]byte, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	sizes := make([]int, len(bufs))
	next := uint32(0)
	for _, want := range []int{4, 4, 2} {
		n, err := c.ReadPackets(bufs, sizes)
		if err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("read %d packets, want %d", n, want)
		}
		for i := range n {
			if got := tagOf(bufs[i][:sizes[i]]); got != next {
				t.Fatalf("got packet %d, want %d", got, next)
			}
			next++
		}
	}
}

// A closed tunnel hands out no packet, also not one that waits.
func TestReadPacketsGivesNothingAfterClose(t *testing.T) {
	c, str := newTestConn(t)
	for i := range 5 {
		str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, uint32(i)))
	}
	c.Close()
	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	if n, err := c.ReadPackets(bufs, make([]int, len(bufs))); err == nil || n != 0 {
		t.Fatalf("read %d packets with error %v from a closed tunnel", n, err)
	}
}

// A read that waits ends with an error when the tunnel closes.
func TestReadPacketsEndsOnClose(t *testing.T) {
	c, _ := newTestConn(t)
	done := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, 1500)}
		_, err := c.ReadPackets(bufs, make([]int, 1))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the read returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read did not end")
	}
}

// However many packets are dropped, in whichever direction and by
// whichever read, the log gets one line per dropLogInterval, and the
// next line says how many went without one.
func TestDroppedPacketsDoNotFloodTheLog(t *testing.T) {
	var out bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&out)
	lines := func() []string {
		text := strings.TrimSpace(out.String())
		if text == "" {
			return nil
		}
		return strings.Split(text, "\n")
	}

	c, str := newTestConn(t)
	other := netip.MustParseAddr("10.99.0.3")
	const each = 500
	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	sizes := make([]int, len(bufs))
	flood := func() {
		// On the way in: packets from an address the peer does not
		// have, through the single read and through the batch read.
		for range each {
			str.datagrams <- datagram(0, udpPacket(other, testLAN, 64, 0))
		}
		str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, 1))
		if _, err := c.ReadPacket(bufs[0]); err != nil {
			t.Fatal(err)
		}
		str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, 2))
		for range each {
			str.datagrams <- datagram(0, udpPacket(other, testLAN, 64, 0))
		}
		str.datagrams <- datagram(0, udpPacket(testPeer, testLAN, 64, 3))
		if n, err := c.ReadPackets(bufs, sizes); err != nil || n != 2 {
			t.Fatalf("read %d packets, error %v", n, err)
		}
		// On the way out: packets at the end of their hop count.
		for range each {
			p := udpPacket(testLAN, testPeer, 64, 0)
			p[8] = 1
			if _, err := c.WritePacket(p); err != nil {
				t.Fatal(err)
			}
		}
	}
	// One line for each direction: what a local host makes the tunnel
	// drop on the way out does not hide what the peer sends.
	flood()
	got := lines()
	if len(got) != 2 {
		t.Fatalf("%d log lines for %d dropped packets, want 2 (one per direction)", len(got), 3*each)
	}
	if !strings.Contains(got[0], "source address") || !strings.Contains(got[1], "can't be proxied") {
		t.Fatalf("the lines are not one per direction: %q", got)
	}
	// The interval is over: the next dropped packet of each direction
	// gets a line with the count of those before it.
	c.dropsIn.next.Store(0)
	c.dropsOut.next.Store(0)
	flood()
	got = lines()
	if len(got) != 4 {
		t.Fatalf("%d log lines after the interval, want 4", len(got))
	}
	if want := "and 999 more packets dropped"; !strings.Contains(got[2], want) {
		t.Fatalf("the line does not count the packets before it: %q", got[2])
	}
	if want := "and 499 more packets dropped"; !strings.Contains(got[3], want) {
		t.Fatalf("the line does not count the packets before it: %q", got[3])
	}
}

// Many goroutines dropping at once: every packet is counted once, as a
// line or in a line's count, and a packet without a line costs no memory.
func TestDropLogCountsEveryPacket(t *testing.T) {
	var d dropLog
	const workers, each = 8, 20000
	var lines, counted atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range each {
				if i == each/2 {
					d.next.Store(0) // the interval is over
				}
				if skipped, ok := d.take(); ok {
					lines.Add(1)
					counted.Add(skipped)
				}
			}
		})
	}
	wg.Wait()
	if got := lines.Load() + counted.Load() + d.skipped.Load(); got != workers*each {
		t.Fatalf("%d of %d dropped packets were counted", got, workers*each)
	}
	if lines.Load() < 1 || lines.Load() > workers+1 {
		t.Fatalf("%d lines, want between 1 and %d", lines.Load(), workers+1)
	}
	if n := testing.AllocsPerRun(100, func() { d.take() }); n != 0 {
		t.Fatalf("a dropped packet without a line allocates %v times", n)
	}
}
