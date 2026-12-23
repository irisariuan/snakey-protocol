package bbr

// SNAKEY PATCH: Sender adapts Hysteria's bbrSender to the SendAlgorithmEx
// interface of quic-go v0.67.0.

import (
	internal "github.com/quic-go/quic-go/internal/congestion"
	congestion "github.com/quic-go/quic-go/internal/congestion/bbr/ccapi"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Sender is BBR (version 1, as in Chromium's QUIC and Hysteria).
type Sender struct {
	b    *bbrSender
	rtt  congestion.RTTStatsProvider
	size protocol.ByteCount
}

var _ internal.SendAlgorithmEx = (*Sender)(nil)

// New returns a BBR sender for a path that starts with the given maximum
// datagram size.
func New(rtt congestion.RTTStatsProvider, initialMaxDatagramSize protocol.ByteCount) *Sender {
	s := &Sender{rtt: rtt}
	s.reset(initialMaxDatagramSize)
	return s
}

func (s *Sender) reset(size protocol.ByteCount) {
	s.b = NewBbrSender(DefaultClock{}, size, ProfileStandard)
	s.b.SetRTTStatsProvider(s.rtt)
	s.size = size
}

func (s *Sender) TimeUntilSend() monotime.Time           { return s.b.TimeUntilSend(0) }
func (s *Sender) HasPacingBudget(now monotime.Time) bool { return s.b.HasPacingBudget(now) }
func (s *Sender) CanSend(inFlight protocol.ByteCount) bool {
	return s.b.CanSend(inFlight)
}
func (s *Sender) GetCongestionWindow() protocol.ByteCount { return s.b.GetCongestionWindow() }
func (s *Sender) MaybeExitSlowStart()                     {}

// SetMaxDatagramSize follows path MTU discovery. quic-go lowers the size
// once, when the very first write at the configured Initial size fails
// (EMSGSIZE) and it falls back to 1200 bytes; bbrSender refuses a decrease,
// so start it again at the smaller size (nothing has been learnt yet).
func (s *Sender) SetMaxDatagramSize(n protocol.ByteCount) {
	if n < s.size {
		s.reset(n)
		return
	}
	s.size = n
	s.b.SetMaxDatagramSize(n)
}

// The per-packet events carry too little for BBR; it takes the batched
// ones below instead.
func (s *Sender) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (s *Sender) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
}
func (s *Sender) OnCongestionEvent(protocol.PacketNumber)                          {}
func (s *Sender) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (s *Sender) OnSpuriousLoss(protocol.PacketNumber)                             {}

func (s *Sender) OnPacketSentEx(t monotime.Time, inFlight protocol.ByteCount, pn protocol.PacketNumber, bytes protocol.ByteCount, retransmittable bool) {
	s.b.OnPacketSent(t, inFlight, pn, bytes, retransmittable)
}

func (s *Sender) OnCongestionEventEx(priorInFlight protocol.ByteCount, t monotime.Time, acked []internal.AckedPacketInfo, lost []internal.LostPacketInfo) {
	s.b.OnCongestionEventEx(priorInFlight, t, acked, lost)
}
