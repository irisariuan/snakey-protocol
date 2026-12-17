package tunnel

import (
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// chanDevice is a device fed and drained through channels.
type chanDevice struct {
	in     chan []byte // packets the device "reads" (from the internet)
	out    chan []byte // packets written to the device
	closed chan struct{}
	once   sync.Once
}

func newChanDevice() *chanDevice {
	return &chanDevice{in: make(chan []byte, 64), out: make(chan []byte, 64), closed: make(chan struct{})}
}

func (d *chanDevice) Read(b []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(b, p), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *chanDevice) Write(b []byte) (int, error) {
	d.out <- append([]byte(nil), b...)
	return len(b), nil
}

func (d *chanDevice) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

// fakeSession is a session whose peer is a pair of channels. When stall
// is set, WritePacket blocks until release is closed.
type fakeSession struct {
	addr    netip.Prefix
	fromDev chan []byte // packets the router sent to the peer
	toDev   chan []byte // packets the peer sends
	stall   bool
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newFakeSession(addr string, stall bool) *fakeSession {
	return &fakeSession{
		addr: netip.MustParsePrefix(addr), fromDev: make(chan []byte, 1024), toDev: make(chan []byte, 16),
		stall: stall, release: make(chan struct{}), closed: make(chan struct{}),
	}
}

func (s *fakeSession) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-s.toDev:
		return copy(b, p), nil
	case <-s.closed:
		return 0, ErrClosed
	}
}

func (s *fakeSession) WritePacket(b []byte) ([]byte, error) {
	if s.stall {
		select {
		case <-s.release:
		case <-s.closed:
			return nil, ErrClosed
		}
	}
	s.fromDev <- append([]byte(nil), b...)
	return nil, nil
}

func (s *fakeSession) Params() Params {
	return Params{Addresses: []netip.Prefix{s.addr}, MTU: DefaultMTU}
}
func (s *fakeSession) Transport() string    { return "fake" }
func (s *fakeSession) Peer() string         { return s.addr.String() }
func (s *fakeSession) Underlay() netip.Addr { return netip.Addr{} }
func (s *fakeSession) Close() error         { s.once.Do(func() { close(s.closed) }); return nil }

// ipv4 makes a minimal IPv4 header from src to dst.
func ipv4(src, dst string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	return p
}

func startRouter(t *testing.T, sessions ...*fakeSession) (*Router, *chanDevice) {
	t.Helper()
	dev := newChanDevice()
	r := NewRouter(dev, nil)
	go r.Run()
	for _, s := range sessions {
		go r.Serve(s)
	}
	t.Cleanup(func() {
		for _, s := range sessions {
			s.Close()
		}
		dev.Close()
	})
	deadline := time.Now().Add(2 * time.Second)
	for r.Sessions() < len(sessions) {
		if time.Now().After(deadline) {
			t.Fatal("sessions did not attach")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r, dev
}

// A session that cannot send must not hold up the others: before, Run
// wrote to every session itself, so one stalled WebSocket froze the
// downlink of every device for up to a minute.
func TestStalledSessionDoesNotBlockOthers(t *testing.T) {
	slow := newFakeSession("10.7.0.2/32", true)
	fast := newFakeSession("10.7.0.3/32", false)
	r, dev := startRouter(t, slow, fast)

	const n = QueueLen + 100 // more than the stalled session can queue
	go func() {
		for i := 0; i < n; i++ {
			dev.in <- ipv4("1.1.1.1", "10.7.0.2")
			dev.in <- ipv4("1.1.1.1", "10.7.0.3")
		}
	}()
	timeout := time.After(5 * time.Second)
	for got := 0; got < n; got++ {
		select {
		case <-fast.fromDev:
		case <-timeout:
			t.Fatalf("the healthy session got %d of %d packets while the other one stalled", got, n)
		}
	}
	// The stalled session's queue overflowed: the rest were dropped.
	deadline := time.Now().Add(2 * time.Second)
	for r.Dropped() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.Dropped() == 0 {
		t.Fatal("expected drops for the stalled session")
	}
	// Once it recovers it sends what it had queued.
	close(slow.release)
	select {
	case <-slow.fromDev:
	case <-time.After(2 * time.Second):
		t.Fatal("the recovered session sent nothing")
	}
}

// A session may only send from its own addresses.
func TestSpoofedSourceDropped(t *testing.T) {
	a := newFakeSession("10.7.0.2/32", false)
	_, dev := startRouter(t, a)
	a.toDev <- ipv4("10.7.0.9", "1.1.1.1") // another device's address
	a.toDev <- ipv4("10.7.0.2", "1.1.1.1")
	select {
	case p := <-dev.out:
		if src, _, _ := Addrs(p); src.String() != "10.7.0.2" {
			t.Fatalf("a packet from %v reached the device", src)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the session's own packet did not reach the device")
	}
	select {
	case p := <-dev.out:
		src, _, _ := Addrs(p)
		t.Fatalf("unexpected packet from %v", src)
	case <-time.After(100 * time.Millisecond):
	}
}

// A device that connects again replaces its old session, which is closed.
func TestReconnectReplacesSession(t *testing.T) {
	old := newFakeSession("10.7.0.2/32", false)
	r, dev := startRouter(t, old)
	again := newFakeSession("10.7.0.2/32", false)
	go r.Serve(again)
	t.Cleanup(func() { again.Close() })
	select {
	case <-old.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the old session was not closed")
	}
	dev.in <- ipv4("1.1.1.1", "10.7.0.2")
	select {
	case <-again.fromDev:
	case <-time.After(2 * time.Second):
		t.Fatal("the new session gets no packets")
	}
	if r.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", r.Sessions())
	}
}

// padSession is a BatchSession whose WritePackets replaces every packet
// with a new, short slice, as Mamba does when it pads a packet.
type padSession struct {
	*fakeSession
}

func (s padSession) ReadPackets(b [][]byte, sizes []int) (int, error) {
	n, err := s.ReadPacket(b[0])
	sizes[0] = n
	return 1, err
}

func (s padSession) WritePackets(pkts [][]byte) error {
	for i, p := range pkts {
		s.fromDev <- append([]byte(nil), p...)
		pkts[i] = make([]byte, 40) // a different, small buffer
	}
	return nil
}

// The router's buffers must stay its own: before, it returned the slices
// a session had put into its batch to its pool, and a later read into one
// of those short buffers cut a full-size packet off.
func TestBatchSessionCannotShrinkBuffers(t *testing.T) {
	fs := newFakeSession("10.99.0.2/32", false)
	ps := padSession{fs}
	dev := newChanDevice()
	r := NewRouter(dev, nil)
	go r.Run()
	go r.Serve(ps)
	defer func() { fs.Close(); dev.Close() }()
	for r.Sessions() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	for i := range 200 {
		p := make([]byte, 1200)
		copy(p, ipv4("192.168.1.1", "10.99.0.2"))
		p[100] = byte(i)
		dev.in <- p
		got := <-fs.fromDev
		if len(got) != 1200 {
			t.Fatalf("packet %d: %d bytes, want 1200", i, len(got))
		}
	}
}

// answerSession is a batch session that carries no packet over 1000
// bytes and answers each with a packet of its own, as Viper answers a
// packet too large for a QUIC datagram.
type answerSession struct {
	*fakeSession
	answers [][]byte
}

func (s *answerSession) ReadPackets(bufs [][]byte, sizes []int) (int, error) {
	n, err := s.ReadPacket(bufs[0])
	sizes[0] = n
	if err != nil {
		return 0, err
	}
	return 1, nil
}

func (s *answerSession) WritePackets(pkts [][]byte) error {
	for _, p := range pkts {
		if len(p) > 1000 {
			// The answer goes to the sender of the packet.
			a := ipv4(netip.AddrFrom4([4]byte(p[16:20])).String(), netip.AddrFrom4([4]byte(p[12:16])).String())
			a[9] = 1
			s.answers = append(s.answers, a)
			continue
		}
		if _, err := s.WritePacket(p); err != nil {
			return err
		}
	}
	return nil
}

func (s *answerSession) Answers() [][]byte {
	a := s.answers
	s.answers = nil
	return a
}

// batchChanDevice is a chanDevice that moves batches.
type batchChanDevice struct{ *chanDevice }

func (d batchChanDevice) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	n, err := d.Read(bufs[0])
	sizes[0] = n
	if err != nil {
		return 0, err
	}
	return 1, nil
}

func (d batchChanDevice) WriteBatch(pkts [][]byte) error {
	for _, p := range pkts {
		d.Write(p)
	}
	return nil
}

func isAnswer(p []byte, src, dst string) bool {
	return len(p) >= 20 && p[9] == 1 &&
		netip.AddrFrom4([4]byte(p[12:16])) == netip.MustParseAddr(src) &&
		netip.AddrFrom4([4]byte(p[16:20])) == netip.MustParseAddr(dst)
}

// The answer of a batch session to a packet it cannot carry (ICMP
// "packet too large") reaches the device the packet came from, on a
// server and on a client, as it does for a session without batches.
func TestBatchSessionAnswersReachTheDevice(t *testing.T) {
	big := func(src, dst string) []byte {
		p := make([]byte, 1200)
		copy(p, ipv4(src, dst))
		return p
	}
	wait := func(ch <-chan []byte, what string) []byte {
		t.Helper()
		select {
		case p := <-ch:
			return p
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not arrive", what)
			return nil
		}
	}

	t.Run("router", func(t *testing.T) {
		fs := newFakeSession("10.99.0.2/32", false)
		dev := batchChanDevice{newChanDevice()}
		r := NewRouter(dev, nil)
		go r.Run()
		go r.Serve(&answerSession{fakeSession: fs})
		defer func() { fs.Close(); dev.Close() }()
		for r.Sessions() < 1 {
			time.Sleep(5 * time.Millisecond)
		}
		dev.in <- big("192.168.1.1", "10.99.0.2")
		dev.in <- ipv4("192.168.1.1", "10.99.0.2")
		if p := wait(dev.out, "the answer"); !isAnswer(p, "10.99.0.2", "192.168.1.1") {
			t.Fatalf("the device got % x, want the answer", p[:20])
		}
		if p := wait(fs.fromDev, "the small packet"); len(p) != 28 {
			t.Fatalf("the session carried %d bytes, want the small packet", len(p))
		}
	})

	t.Run("pump", func(t *testing.T) {
		fs := newFakeSession("10.99.0.2/32", false)
		dev := batchChanDevice{newChanDevice()}
		done := make(chan error, 1)
		go func() { done <- Pump(t.Context(), dev, &answerSession{fakeSession: fs}) }()
		defer func() { fs.Close(); dev.Close() }()
		dev.in <- big("10.99.0.2", "192.168.1.1")
		dev.in <- ipv4("10.99.0.2", "192.168.1.1")
		if p := wait(dev.out, "the answer"); !isAnswer(p, "192.168.1.1", "10.99.0.2") {
			t.Fatalf("the device got % x, want the answer", p[:20])
		}
		if p := wait(fs.fromDev, "the small packet"); len(p) != 28 {
			t.Fatalf("the session carried %d bytes, want the small packet", len(p))
		}
	})
}
