package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Algorithm is a congestion control algorithm.
type Algorithm uint8

const (
	// AlgorithmNewReno is NewReno (RFC 9002).
	AlgorithmNewReno Algorithm = iota
	// AlgorithmPrague is Prague (draft-briscoe-iccrg-prague-congestion-control).
	AlgorithmPrague
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend() monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	GetCongestionWindow() protocol.ByteCount
	MaybeExitSlowStart()
	OnPacketAcked(number protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time)
	OnCongestionEvent(number protocol.PacketNumber)
	// OnECNCongestionEvent is called when an ACK frame increases the CE count by newECNCE.
	OnECNCongestionEvent(largestAcked protocol.PacketNumber, newECNCE int64, eventTime monotime.Time)
	OnSpuriousLoss(number protocol.PacketNumber)
	SetMaxDatagramSize(protocol.ByteCount)
}

// SNAKEY PATCH: the types and interface below let a controller that
// needs a whole ACK at once (BBR) see it. Ported from apernet/quic-go.

// AckedPacketInfo describes one packet that an ACK newly acknowledged.
type AckedPacketInfo struct {
	PacketNumber protocol.PacketNumber
	BytesAcked   protocol.ByteCount
	ReceivedTime monotime.Time
}

// LostPacketInfo describes one packet that was declared lost.
type LostPacketInfo struct {
	PacketNumber protocol.PacketNumber
	BytesLost    protocol.ByteCount
}

// SendAlgorithmEx is a SendAlgorithm that also wants the bytes in flight
// when a packet is sent, and every ACK or loss event as one batch.
type SendAlgorithmEx interface {
	SendAlgorithm
	OnPacketSentEx(sentTime monotime.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	OnCongestionEventEx(priorInFlight protocol.ByteCount, eventTime monotime.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo)
}
