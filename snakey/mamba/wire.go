// Package mamba is snakey's plain-UDP transport (Mamba). It is built for a
// small per-packet header and for sending data in the very first packet.
//
// The handshake is the Noise protocol Noise_IK_25519_ChaChaPoly_BLAKE2s
// (noiseprotocol.org/noise.html), implemented by github.com/flynn/noise:
//
//	client -> server  msg1: e, es, s, ss + payload (timestamp, first IP packet) + mac1
//	server -> client  msg2: e, ee, se    + payload (session parameters)    + mac1
//
// Both sides know each other by an X25519 key pair kept only for Mamba. The
// client knows the server's public key in advance (it comes in the invite),
// which is what lets message 1 already carry an encrypted IP packet: in
// Noise terms a "zero-RTT" payload (noise.md §7.7, payload security
// properties: destination level 2). Such a payload can be replayed, and its
// secrecy does not survive a later theft of the server's private key. The
// server therefore refuses a message 1 whose timestamp is not newer than the
// last one from that device, like WireGuard (wireguard.com/protocol), and
// passes on the first IP packet only if the timestamp is within a minute of
// its own clock, so a message 1 recorded earlier cannot be replayed after a
// server restart either.
//
// mac1 is a keyed BLAKE2s-128 of the message, keyed by a hash of the
// receiver's public key, as in WireGuard: a server drops a packet without a
// valid mac1 before doing any public-key work, and never answers it. A
// server says nothing to a client it does not know.
//
// A data packet is
//
//	counter (4 bytes, low 32 bits of a 64-bit counter) | ChaCha20-Poly1305(IP packet [+ padding]) | tag (16 bytes)
//
// 20 bytes on top of the IP packet. There is no type byte and no session
// index: a server finds the session by the packet's source address, and a
// packet from an address it does not know is tried against each session's
// keys (that is how a client that changed networks is found again). The
// receiver rebuilds the full counter from the low 32 bits like a QUIC packet
// number (RFC 9000 Appendix A.3), and the full counter is the AEAD nonce, so
// a nonce is never reused within one key.
package mamba

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

const (
	// KeySize is the size of a Mamba private or public key.
	KeySize = 32
	// HeaderSize is the size of a data packet's header.
	HeaderSize = 4
	// TagSize is the size of the AEAD tag at the end of every packet.
	TagSize = 16
	// Overhead is what Mamba adds to each tunnelled IP packet.
	Overhead = HeaderSize + TagSize
	// UDPOverhead is Overhead plus the outer IPv6 and UDP headers: the
	// most the network sees on top of a tunnelled packet.
	UDPOverhead = Overhead + 40 + 8

	mac1Size = 16
	version  = 1
	// msg1Min is the smallest message 1: e, s with its tag, the payload
	// header (version + timestamp) with its tag, and mac1.
	msg1Min = 32 + 32 + 16 + msg1Header + 16 + mac1Size
	// msg2Min is the smallest message 2: e, an empty payload's tag, mac1.
	msg2Min    = 32 + 16 + mac1Size
	msg1Header = 1 + 8
	// bufSize is the size of a pooled packet buffer: the largest
	// tunnel MTU and room for the header, tag and padding.
	bufSize = 9000 + 256
	// maxPacket is the largest UDP payload Mamba sends or reads.
	maxPacket = 1 << 16
)

// bufs holds packet buffers. A buffer from it has room for any packet.
var bufs = sync.Pool{New: func() any {
	b := make([]byte, 0, bufSize)
	return &b
}}

var (
	prologue = []byte("snakey-mamba/1")
	suite    = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
)

// Key is an X25519 private or public key.
type Key [KeySize]byte

// String encodes the key in standard base64, the form config files use.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether the key is unset.
func (k Key) IsZero() bool { return k == Key{} }

// ParseKey reads a key written by Key.String.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return k, errors.New("mamba: a key is 32 bytes in base64")
	}
	copy(k[:], b)
	if k.IsZero() {
		return k, errors.New("mamba: the key is all zeros")
	}
	return k, nil
}

// GenerateKey makes a new key pair.
func GenerateKey() (private, public Key, err error) {
	kp, err := noise.DH25519.GenerateKeypair(nil)
	if err != nil {
		return private, public, err
	}
	copy(private[:], kp.Private)
	copy(public[:], kp.Public)
	return private, public, nil
}

// PublicKey returns the public key of a private key.
func PublicKey(private Key) (Key, error) {
	var pub Key
	b, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return pub, fmt.Errorf("mamba: %w", err)
	}
	copy(pub[:], b)
	return pub, nil
}

func dhKey(private Key) (noise.DHKey, error) {
	pub, err := PublicKey(private)
	if err != nil {
		return noise.DHKey{}, err
	}
	return noise.DHKey{Private: private[:], Public: pub[:]}, nil
}

// macKey is the key of mac1 for messages sent to the owner of pub.
type macKey [32]byte

func newMacKey(pub Key) macKey {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("snakey-mamba mac1"))
	h.Write(pub[:])
	var k macKey
	h.Sum(k[:0])
	return k
}

func (k *macKey) hash() hash.Hash {
	h, _ := blake2s.New128(k[:])
	return h
}

// seal appends mac1 to msg.
func (k *macKey) seal(msg []byte) []byte {
	h := k.hash()
	h.Write(msg)
	return h.Sum(msg)
}

// open checks the mac1 at the end of msg and returns msg without it.
func (k *macKey) open(msg []byte) ([]byte, bool) {
	if len(msg) < mac1Size {
		return nil, false
	}
	body := msg[:len(msg)-mac1Size]
	h := k.hash()
	h.Write(body)
	var sum [mac1Size]byte
	return body, subtle.ConstantTimeCompare(h.Sum(sum[:0]), msg[len(body):]) == 1
}

// keys is one direction pair of transport keys from one handshake.
type keys struct {
	send, recv noise.Cipher
	sendCtr    uint64 // next counter to send; atomic
	window     window // touched only by the receiving goroutine
	born       int64  // unix nanoseconds
}

// seal appends a data packet carrying pt to out, using counter n.
func (k *keys) seal(out []byte, n uint64, pt []byte) []byte {
	var hdr [HeaderSize]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(n))
	out = append(out, hdr[:]...)
	return k.send.Encrypt(out, n, hdr[:], pt)
}

// open decrypts a data packet into out. It does not mark the counter as
// seen: the caller does that with accept once it keeps the packet.
func (k *keys) open(out, pkt []byte) ([]byte, uint64, bool) {
	if len(pkt) < Overhead {
		return nil, 0, false
	}
	n := decodeCounter(k.window.top, k.window.any, binary.BigEndian.Uint32(pkt))
	if !k.window.fresh(n) {
		return nil, 0, false
	}
	pt, err := k.recv.Decrypt(out, n, pkt[:HeaderSize], pkt[HeaderSize:])
	if err != nil {
		return nil, 0, false
	}
	return pt, n, true
}

// decodeCounter rebuilds a 64-bit counter from its low 32 bits, choosing
// the value closest to the next expected one (RFC 9000 Appendix A.3).
func decodeCounter(largest uint64, any bool, low uint32) uint64 {
	expected := uint64(0)
	if any {
		expected = largest + 1
	}
	const win = uint64(1) << 32
	const hwin = win / 2
	cand := expected&^(win-1) | uint64(low)
	switch {
	case cand+hwin <= expected && cand < (1<<62)-win:
		return cand + win
	case cand > expected+hwin && cand >= win:
		return cand - win
	}
	return cand
}

// windowSize is how far behind the newest packet an older one may arrive
// and still be accepted (reordering on the path).
const windowSize = 2048 - 64

// window remembers which counters arrived, to drop replayed packets.
type window struct {
	top  uint64
	any  bool
	bits [32]uint64
}

func (w *window) fresh(n uint64) bool {
	if !w.any || n > w.top {
		return true
	}
	if w.top-n >= windowSize {
		return false
	}
	return w.bits[(n/64)%32]&(1<<(n%64)) == 0
}

func (w *window) accept(n uint64) {
	if !w.any || n > w.top {
		if !w.any || n/64-w.top/64 >= 32 {
			w.bits = [32]uint64{}
		} else {
			for i := w.top/64 + 1; i <= n/64; i++ {
				w.bits[i%32] = 0
			}
		}
		w.top, w.any = n, true
	}
	w.bits[(n/64)%32] |= 1 << (n % 64)
}

// byePacket is the plaintext of a goodbye: a client that closes its
// session sends it so the server ends the session at once. A first byte of
// 0 can never start an IP packet (version 0), and an empty plaintext is a
// keepalive, so it cannot be mistaken for either. Servers that predate it
// drop it like any other packet that is not IP.
var byePacket = []byte{0}

func isBye(pt []byte) bool { return len(pt) > 0 && pt[0] == 0 }

// ipLen returns the length an IP packet says it has, or 0 if b does not
// start with an IP header. Padding after the packet is cut off with it.
func ipLen(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return 0
		}
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 20 || n > len(b) {
			return 0
		}
		return n
	case 6:
		if len(b) < 40 {
			return 0
		}
		n := 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if n > len(b) {
			return 0
		}
		return n
	}
	return 0
}
