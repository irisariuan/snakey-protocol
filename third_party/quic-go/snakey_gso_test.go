package quic

// SNAKEY PATCH: tests of what snakey changed in sendPacketsWithGSO (the
// tests of quic-go itself are not part of this copy).

import (
	"math/rand/v2"
	"net"
	"testing"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/utils"
)

// gsoPacker packs packets of the given sizes, one per call. Every byte
// of packet i is byte(i), so that a packet cut at the wrong place shows.
type gsoPacker struct {
	packer
	sizes []protocol.ByteCount
	next  int
}

func (p *gsoPacker) AppendPacket(buf *udp.PacketBuffer, _ protocol.ByteCount, _ monotime.Time, _ protocol.Version) (shortHeaderPacket, error) {
	if p.next == len(p.sizes) {
		return shortHeaderPacket{}, errNothingToPack
	}
	size := p.sizes[p.next]
	for range size {
		buf.Data = append(buf.Data, byte(p.next))
	}
	p.next++
	return shortHeaderPacket{PacketNumber: protocol.PacketNumber(p.next), Length: size}, nil
}

// gsoHandler lets everything be sent.
type gsoHandler struct{ ackhandler.SentPacketHandler }

func (gsoHandler) SentPacket(monotime.Time, protocol.PacketNumber, protocol.PacketNumber, []ackhandler.StreamFrame, []ackhandler.Frame, protocol.EncryptionLevel, protocol.ECN, protocol.ByteCount, bool, bool) {
}
func (gsoHandler) SendMode(monotime.Time) ackhandler.SendMode { return ackhandler.SendAny }
func (gsoHandler) ECNMode(bool) protocol.ECN                  { return protocol.ECNNon }

// gsoSender is a send queue that nothing empties while the test runs,
// which is the least room a connection can find.
type gsoSender struct {
	t      *testing.T
	queued int // entries in the queue, of sendQueueCapacity
	sent   []gsoSend
}

type gsoSend struct {
	data    []byte
	segSize int
}

func (s *gsoSender) Send(p *udp.PacketBuffer, gsoSize uint16, _ protocol.ECN) {
	if s.queued == sendQueueCapacity {
		s.t.Fatal("Send on a full send queue (the real queue panics)")
	}
	s.queued++
	s.sent = append(s.sent, gsoSend{data: append([]byte(nil), p.Data...), segSize: int(gsoSize)})
	p.Release()
}
func (s *gsoSender) SendProbe(*udp.PacketBuffer, net.Addr, udp.PacketInfo) {}
func (s *gsoSender) Run() error                                            { return nil }
func (s *gsoSender) WouldBlock() bool                                      { return s.queued == sendQueueCapacity }
func (s *gsoSender) CanTakeTwo() bool                                      { return s.queued <= sendQueueCapacity-2 }
func (s *gsoSender) Available() <-chan struct{}                            { return nil }
func (s *gsoSender) Close()                                                {}

const gsoTestMaxSize = 1280

// sendWithGSO runs sendPacketsWithGSO over packets of the given sizes,
// with queued entries already in the send queue, and returns the sizes
// of the packets of every send, as the kernel would cut them. It fails
// the test for a send that the kernel would refuse or cut wrongly.
func sendWithGSO(t *testing.T, sizes []protocol.ByteCount, queued int) [][]int {
	t.Helper()
	sender := &gsoSender{t: t, queued: queued}
	c := &Conn{
		perspective:       protocol.PerspectiveClient,
		config:            &Config{InitialPacketSize: gsoTestMaxSize},
		packer:            &gsoPacker{sizes: sizes},
		sentPacketHandler: gsoHandler{},
		sendQueue:         sender,
		connIDManager:     &connIDManager{},
		logger:            utils.DefaultLogger,
	}
	if err := c.sendPacketsWithGSO(monotime.Now()); err != nil {
		t.Fatal(err)
	}
	var sends [][]int
	next := 0 // the packet that has to come next
	for i, s := range sender.sent {
		if s.segSize == 0 || len(s.data) == 0 {
			t.Fatalf("send %d: %d bytes in packets of %d", i, len(s.data), s.segSize)
		}
		var segs []int
		for data := s.data; len(data) > 0; {
			seg := data[:min(s.segSize, len(data))]
			data = data[len(seg):]
			if next == len(sizes) {
				t.Fatalf("send %d: more packets were sent than were packed", i)
			}
			if len(seg) != int(sizes[next]) {
				t.Fatalf("send %d: packet %d left as %d bytes, it has %d", i, next, len(seg), sizes[next])
			}
			for _, b := range seg {
				if b != byte(next) {
					t.Fatalf("send %d: packet %d carries bytes of another packet", i, next)
				}
			}
			segs = append(segs, len(seg))
			next++
		}
		if len(segs) > maxGSOSegments {
			t.Fatalf("send %d: %d packets in one send, the kernel takes %d", i, len(segs), maxGSOSegments)
		}
		sends = append(sends, segs)
	}
	// What was not sent must be what the full queue kept back.
	if next != len(sizes) && !sender.WouldBlock() {
		t.Fatalf("%d of %d packets were sent, and the send queue had room", next, len(sizes))
	}
	return sends
}

func repeat(size protocol.ByteCount, n int) []protocol.ByteCount {
	s := make([]protocol.ByteCount, n)
	for i := range s {
		s[i] = size
	}
	return s
}

func counts(sends [][]int) []int {
	c := make([]int, len(sends))
	for i, s := range sends {
		c[i] = len(s)
	}
	return c
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestGSOJoinsPacketsOfOneSize(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes []protocol.ByteCount
		want  []int // packets per send
	}{
		// Stock quic-go: full-size packets, as many as the buffer holds.
		{"full size", repeat(gsoTestMaxSize, 20), []int{16, 4}},
		// A shorter packet may end a send.
		{"full size and a short one", append(repeat(gsoTestMaxSize, 3), 200), []int{4}},
		// SNAKEY PATCH: packets a little under full size (one DATAGRAM
		// frame each) are joined too.
		{"one size below full", repeat(1245, 10), []int{10}},
		// A larger packet cannot follow smaller ones in one send.
		{"small then large", append(repeat(100, 5), repeat(1245, 5)...), []int{5, 5}},
		{"large, small, large", []protocol.ByteCount{1245, 1245, 80, 1245, 1245}, []int{3, 2}},
		{"growing", []protocol.ByteCount{100, 200, 300, 400}, []int{1, 1, 1, 1}},
		{"shrinking", []protocol.ByteCount{400, 300, 200, 100}, []int{2, 2}},
		// The kernel takes 64 packets in one send, however small.
		{"many small", repeat(60, 200), []int{64, 64, 64, 8}},
		{"one", []protocol.ByteCount{700}, []int{1}},
		{"none", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := counts(sendWithGSO(t, tc.sizes, 0))
			if !equalInts(got, tc.want) {
				t.Fatalf("packets per send: %v, want %v", got, tc.want)
			}
		})
	}
}

// With one free place in the send queue, packets below full size go
// out one per send: a larger packet behind them would need a second
// place. Full-size packets are joined as before.
func TestGSOKeepsToTheSendQueue(t *testing.T) {
	got := counts(sendWithGSO(t, repeat(700, 10), sendQueueCapacity-1))
	if !equalInts(got, []int{1}) {
		t.Fatalf("below full size: packets per send %v, want [1]", got)
	}
	got = counts(sendWithGSO(t, repeat(gsoTestMaxSize, 10), sendQueueCapacity-1))
	if !equalInts(got, []int{10}) {
		t.Fatalf("full size: packets per send %v, want [10]", got)
	}
	// Two free places: the small packets, then the large one.
	got = counts(sendWithGSO(t, append(repeat(100, 5), repeat(1245, 5)...), sendQueueCapacity-2))
	if !equalInts(got, []int{5, 1}) {
		t.Fatalf("small then large: packets per send %v, want [5 1]", got)
	}
}

// Any order of sizes and any fill of the send queue: every packet
// leaves whole, in order and once, no send is one the kernel refuses,
// and nothing is sent to a full queue (sendWithGSO checks all three).
func TestGSORandomSizes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pick := []protocol.ByteCount{60, 60, 60, 700, 1245, 1245, gsoTestMaxSize, gsoTestMaxSize}
	for range 3000 {
		sizes := make([]protocol.ByteCount, rng.IntN(300))
		for i := 0; i < len(sizes); {
			size := pick[rng.IntN(len(pick))]
			if rng.IntN(8) == 0 {
				size = protocol.ByteCount(1 + rng.IntN(gsoTestMaxSize))
			}
			for run := 1 + rng.IntN(100); run > 0 && i < len(sizes); run-- {
				sizes[i] = size
				i++
			}
		}
		sendWithGSO(t, sizes, rng.IntN(sendQueueCapacity))
	}
}

// scriptedHandler stops the sending at random points and changes the
// ECN marking between packets, as pacing and ECN validation do.
type scriptedHandler struct {
	ackhandler.SentPacketHandler
	rng *rand.Rand
	ecn protocol.ECN
	// registered[i] is the marking packet i was registered with.
	registered []protocol.ECN
}

func (h *scriptedHandler) SentPacket(_ monotime.Time, _, _ protocol.PacketNumber, _ []ackhandler.StreamFrame, _ []ackhandler.Frame, _ protocol.EncryptionLevel, ecn protocol.ECN, _ protocol.ByteCount, _, _ bool) {
	h.registered = append(h.registered, ecn)
	if h.rng.IntN(12) == 0 {
		h.ecn = []protocol.ECN{protocol.ECNNon, protocol.ECT0, protocol.ECT1}[h.rng.IntN(3)]
	}
}

func (h *scriptedHandler) SendMode(monotime.Time) ackhandler.SendMode {
	switch h.rng.IntN(20) {
	case 0:
		return ackhandler.SendPacingLimited
	case 1:
		return ackhandler.SendNone
	}
	return ackhandler.SendAny
}
func (h *scriptedHandler) ECNMode(bool) protocol.ECN    { return h.ecn }
func (h *scriptedHandler) TimeUntilSend() monotime.Time { return 0 }

// ecnSender is a gsoSender that also keeps the marking of every send.
type ecnSender struct {
	gsoSender
	ecns []protocol.ECN
}

func (s *ecnSender) Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) {
	s.ecns = append(s.ecns, ecn)
	s.gsoSender.Send(p, gsoSize, ecn)
}

// The connection calls sendPacketsWithGSO again and again, each call
// ends where pacing, a change of the ECN marking or the send queue
// stops it, and the queue empties in between. After every call, every
// packet that was packed has been sent: whole, in order, once, in a
// send the kernel takes, and with the marking it was registered with.
func TestGSORandomStops(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	pick := []protocol.ByteCount{60, 60, 700, 1245, 1245, gsoTestMaxSize, gsoTestMaxSize}
	for range 2000 {
		sizes := make([]protocol.ByteCount, 1+rng.IntN(400))
		for i := 0; i < len(sizes); {
			size := pick[rng.IntN(len(pick))]
			if rng.IntN(8) == 0 {
				size = protocol.ByteCount(1 + rng.IntN(gsoTestMaxSize))
			}
			for run := 1 + rng.IntN(100); run > 0 && i < len(sizes); run-- {
				sizes[i] = size
				i++
			}
		}
		pk := &gsoPacker{sizes: sizes}
		handler := &scriptedHandler{rng: rng}
		sender := &ecnSender{gsoSender: gsoSender{t: t}}
		c := &Conn{
			perspective:       protocol.PerspectiveClient,
			config:            &Config{InitialPacketSize: gsoTestMaxSize},
			packer:            pk,
			sentPacketHandler: handler,
			sendQueue:         sender,
			connIDManager:     &connIDManager{},
			logger:            utils.DefaultLogger,
		}
		checked, next := 0, 0 // sends looked at, and the packet that has to come next
		for calls := 0; pk.next < len(sizes); calls++ {
			if calls > 100*len(sizes) {
				t.Fatal("the sending makes no progress")
			}
			// The run loop only sends while the queue has room.
			sender.queued = rng.IntN(sendQueueCapacity)
			if err := c.sendPacketsWithGSO(monotime.Now()); err != nil {
				t.Fatal(err)
			}
			for ; checked < len(sender.sent); checked++ {
				s := sender.sent[checked]
				if s.segSize == 0 || len(s.data) == 0 {
					t.Fatalf("send %d: %d bytes in packets of %d", checked, len(s.data), s.segSize)
				}
				segs := 0
				for data := s.data; len(data) > 0; segs++ {
					seg := data[:min(s.segSize, len(data))]
					data = data[len(seg):]
					if next >= pk.next {
						t.Fatalf("send %d: more packets were sent than were packed", checked)
					}
					if len(seg) != int(sizes[next]) {
						t.Fatalf("send %d: packet %d left as %d bytes, it has %d", checked, next, len(seg), sizes[next])
					}
					for _, b := range seg {
						if b != byte(next) {
							t.Fatalf("send %d: packet %d carries bytes of another packet", checked, next)
						}
					}
					if sender.ecns[checked] != handler.registered[next] {
						t.Fatalf("send %d: packet %d was registered as %s and sent as %s",
							checked, next, handler.registered[next], sender.ecns[checked])
					}
					next++
				}
				if segs > maxGSOSegments {
					t.Fatalf("send %d: %d packets in one send, the kernel takes %d", checked, segs, maxGSOSegments)
				}
			}
			if next != pk.next {
				t.Fatalf("%d packets were packed and %d sent when the call returned", pk.next, next)
			}
		}
	}
}

// The real send queue says that it takes two more sends exactly while
// it does: with one free place the second Send would panic in the
// connection's run loop.
func TestSendQueueCanTakeTwo(t *testing.T) {
	q := newSendQueue(nil) // nothing runs the queue: no connection is needed
	for queued := 0; queued <= sendQueueCapacity; queued++ {
		if got, want := q.CanTakeTwo(), queued <= sendQueueCapacity-2; got != want {
			t.Fatalf("with %d of %d places taken, CanTakeTwo is %v", queued, sendQueueCapacity, got)
		}
		if got, want := q.WouldBlock(), queued == sendQueueCapacity; got != want {
			t.Fatalf("with %d of %d places taken, WouldBlock is %v", queued, sendQueueCapacity, got)
		}
		if queued < sendQueueCapacity {
			q.Send(udp.GetPacketBuffer(), 0, protocol.ECNNon)
		}
	}
}
