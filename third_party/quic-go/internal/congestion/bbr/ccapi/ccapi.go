// Package congestion gives the BBR code, ported from Hysteria, the names
// it used from apernet/quic-go's public congestion package, mapped onto
// quic-go's internal types. SNAKEY PATCH.
package congestion

import (
	"time"

	internal "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/protocol"
)

type (
	ByteCount       = protocol.ByteCount
	PacketNumber    = protocol.PacketNumber
	AckedPacketInfo = internal.AckedPacketInfo
	LostPacketInfo  = internal.LostPacketInfo
)

const (
	InitialPacketSize          = protocol.InitialPacketSize
	MaxPacketBufferSize        = protocol.MaxPacketBufferSize
	MinInitialPacketSize       = protocol.MinInitialPacketSize
	MaxCongestionWindowPackets = protocol.MaxCongestionWindowPackets
	PacketsPerConnectionID     = protocol.PacketsPerConnectionID
)

// MinPacingDelay matches the value quic-go's own pacer uses.
const MinPacingDelay = time.Millisecond

// RTTStatsProvider is what BBR reads from the connection's RTT statistics.
type RTTStatsProvider interface {
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
	MeanDeviation() time.Duration
	MaxAckDelay() time.Duration
	PTO(includeMaxAckDelay bool) time.Duration
}
