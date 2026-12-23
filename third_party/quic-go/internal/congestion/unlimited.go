package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// SNAKEY PATCH: unlimited is a SendAlgorithm that never holds a packet
// back. It is used when Config.SnakeyCongestionControl is "none".
type unlimited struct{}

// NewUnlimited returns a SendAlgorithm that applies no congestion control.
func NewUnlimited() SendAlgorithm { return unlimited{} }

func (unlimited) TimeUntilSend() monotime.Time                                                { return 0 }
func (unlimited) HasPacingBudget(monotime.Time) bool                                          { return true }
func (unlimited) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (unlimited) CanSend(protocol.ByteCount) bool                                             { return true }
func (unlimited) GetCongestionWindow() protocol.ByteCount                                     { return protocol.MaxByteCount }
func (unlimited) MaybeExitSlowStart()                                                         {}
func (unlimited) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
}
func (unlimited) OnCongestionEvent(protocol.PacketNumber)                          {}
func (unlimited) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (unlimited) OnSpuriousLoss(protocol.PacketNumber)                             {}
func (unlimited) SetMaxDatagramSize(protocol.ByteCount)                            {}
