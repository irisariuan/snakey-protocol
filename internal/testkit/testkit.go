// Package testkit has helpers shared by the tests.
package testkit

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// Identity returns a fresh identity and its pin.
func Identity(t testing.TB, name string) (tls.Certificate, string) {
	t.Helper()
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return id, pin
}

// Device is an in-memory tunnel.Device. The test plays the part of the
// operating system: packets it puts on In are "sent by the host", packets
// the tunnel delivers show up on Out.
type Device struct {
	In   chan []byte
	Out  chan []byte
	done chan struct{}
}

// NewDevice returns a device with room for n packets each way.
func NewDevice(n int) *Device {
	return &Device{In: make(chan []byte, n), Out: make(chan []byte, n), done: make(chan struct{})}
}

func (d *Device) Read(b []byte) (int, error) {
	select {
	case p := <-d.In:
		return copy(b, p), nil
	case <-d.done:
		return 0, io.EOF
	}
}

func (d *Device) Write(b []byte) (int, error) {
	p := append([]byte(nil), b...)
	select {
	case d.Out <- p:
		return len(b), nil
	case <-d.done:
		return 0, io.ErrClosedPipe
	}
}

func (d *Device) Close() error {
	select {
	case <-d.done:
	default:
		close(d.done)
	}
	return nil
}

// UDP4 builds an IPv4/UDP packet of the given total size. The first four
// payload bytes carry tag, so a test can tell packets apart.
func UDP4(src, dst netip.Addr, size int, tag uint32) []byte {
	if size < 32 {
		size = 32
	}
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
	binary.BigEndian.PutUint16(b[20:22], 40000)
	binary.BigEndian.PutUint16(b[22:24], 40001)
	binary.BigEndian.PutUint16(b[24:26], uint16(size-20))
	binary.BigEndian.PutUint32(b[28:32], tag)
	return b
}

// Tag returns the tag of a packet built by UDP4.
func Tag(p []byte) uint32 {
	if len(p) < 32 {
		return 0
	}
	return binary.BigEndian.Uint32(p[28:32])
}

// BatchDevice is a Device that also moves batches (tunnel.BatchDevice).
type BatchDevice struct{ *Device }

// NewBatchDevice returns a batch device with room for n packets each way.
func NewBatchDevice(n int) BatchDevice { return BatchDevice{NewDevice(n)} }

// ReadBatch waits for one packet, then takes what else is queued.
func (d BatchDevice) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	n, err := d.Read(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	k := 1
	for k < len(bufs) {
		select {
		case p := <-d.In:
			sizes[k] = copy(bufs[k], p)
			k++
		default:
			return k, nil
		}
	}
	return k, nil
}

// WriteBatch writes the packets in order.
func (d BatchDevice) WriteBatch(pkts [][]byte) error {
	for _, p := range pkts {
		if _, err := d.Write(p); err != nil {
			return err
		}
	}
	return nil
}
