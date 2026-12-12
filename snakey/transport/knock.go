package transport

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// knockGenerator makes every connection ID of a client a knock token
// (see auth.KnockKey). quic-go uses the generator for the Source Connection
// ID of the first packet, which is where the server looks.
type knockGenerator struct{ key auth.KnockKey }

func (g knockGenerator) GenerateConnectionID() (quic.ConnectionID, error) {
	t, err := g.key.Token(time.Now())
	if err != nil {
		return quic.ConnectionID{}, err
	}
	return quic.ConnectionIDFromBytes(t), nil
}

func (knockGenerator) ConnectionIDLen() int { return auth.KnockSize }

// knockConn is the server's UDP socket with a filter in front of the QUIC
// stack. A packet with a QUIC long header (every packet of a handshake) is
// passed on only if its Source Connection ID is a valid knock. Everything
// else with a long header is dropped without a reply. Packets with a short
// header belong to connections that already passed; the QUIC stack ignores
// the ones it does not know, and no stateless reset key is configured, so
// it sends nothing back for those either.
//
// It embeds *net.UDPConn and adds ReadBatch, so quic-go keeps its fast
// socket paths (batched reads, ECN, segmentation offload, path MTU
// discovery).
type knockConn struct {
	*net.UDPConn
	key     auth.KnockKey
	batch   *ipv4.PacketConn
	dropped atomic.Uint64
}

func newKnockConn(c *net.UDPConn, key auth.KnockKey) *knockConn {
	// ipv4.PacketConn's batch read works on IPv6 sockets too; quic-go
	// relies on the same fact.
	return &knockConn{UDPConn: c, key: key, batch: ipv4.NewPacketConn(c)}
}

// allowed applies the filter to one UDP payload.
func (c *knockConn) allowed(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if b[0]&0x80 == 0 {
		return true // short header
	}
	// Long header, in the version-independent layout of RFC 8999 §5.1:
	// 1 byte flags, 4 bytes version, DCID length, DCID, SCID length, SCID.
	if len(b) < 7 {
		return false
	}
	dcidLen := int(b[5])
	if len(b) < 6+dcidLen+1 {
		return false
	}
	scidLen := int(b[6+dcidLen])
	scid := b[6+dcidLen+1:]
	if scidLen != auth.KnockSize || len(scid) < scidLen {
		return false
	}
	return c.key.Verify(scid[:scidLen], time.Now())
}

// ReadBatch is the read path quic-go uses on Linux.
func (c *knockConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		n, err := c.batch.ReadBatch(ms, flags)
		if err != nil {
			return 0, err
		}
		keep := 0
		for i := 0; i < n; i++ {
			if !c.allowed(ms[i].Buffers[0][:ms[i].N]) {
				c.dropped.Add(1)
				continue
			}
			if keep != i {
				// Move the contents, not the Message: quic-go pairs
				// each slot's buffer with its own bookkeeping.
				copy(ms[keep].Buffers[0], ms[i].Buffers[0][:ms[i].N])
				copy(ms[keep].OOB, ms[i].OOB[:ms[i].NN])
				ms[keep].N, ms[keep].NN = ms[i].N, ms[i].NN
				ms[keep].Addr, ms[keep].Flags = ms[i].Addr, ms[i].Flags
			}
			keep++
		}
		if keep > 0 {
			return keep, nil
		}
	}
}

// ReadMsgUDP is the read path quic-go uses where batch reads are not
// available.
func (c *knockConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		n, oobn, flags, addr, err = c.UDPConn.ReadMsgUDP(b, oob)
		if err != nil || c.allowed(b[:n]) {
			return
		}
		c.dropped.Add(1)
	}
}

// ReadFrom is the plain read path.
func (c *knockConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.UDPConn.ReadFrom(b)
		if err != nil || c.allowed(b[:n]) {
			return n, addr, err
		}
		c.dropped.Add(1)
	}
}
