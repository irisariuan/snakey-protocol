// Package cobra is snakey's plain-TCP transport (Cobra). It is for networks
// that block UDP, where Mamba cannot run, and is built to lose as little
// speed as TCP allows.
//
// # Handshake
//
// The handshake is Mamba's: Noise_IK_25519_ChaChaPoly_BLAKE2s
// (noiseprotocol.org/noise.html) with the same per-device and server keys,
// but its own prologue, so a message of one protocol never passes as the
// other's. On the first TCP connection:
//
//	client -> server  msg1: e | len | rest of Noise msg1 | mac1
//	server -> client  msg2: e | len | rest of Noise msg2 | mac1
//
// e is the 32-byte ephemeral public key that starts every Noise IK
// message. len is the length of the rest, 2 bytes, XORed with a mask
// derived from e and the receiver's public key, so the stream has no
// readable length field. mac1 is a BLAKE2s-128 of everything before it,
// keyed by the receiver's public key as in WireGuard and Mamba: a server
// does no public-key work for a message without it, and answers nothing
// it cannot check.
//
// msg1's payload is version | timestamp | lanes wanted | first IP packet.
// As in Mamba the IP packet is a Noise zero-RTT payload: it reaches the
// server with the first message, a timestamp newer than the device's last
// one refuses replays, and the packet is passed on only if the timestamp
// is within a minute of the server's clock.
//
// msg2's payload is lane secret (32 bytes) | lanes granted | session
// parameters (JSON). The lane secret is fresh per session. It travels
// inside msg2, after both Diffie-Hellman steps with the server's ephemeral
// key, so it is forward secret.
//
// # Lanes
//
// One TCP connection stalls every flow inside it when a single segment is
// lost: TCP delivers nothing after the gap until the gap is resent (head
// of line blocking). A Cobra session therefore runs on several TCP
// connections, its lanes. Every IP flow (same addresses, protocol and
// ports) sticks to one lane, so its packets stay in order, and a loss on
// one lane stalls only the flows on that lane.
//
// Lane 0 is the connection of the handshake. The client opens the others
// right after it, each starting with a 16-byte join token derived from
// the lane secret, the lane number and a generation number. Tokens look
// random, differ per lane, and a server accepts each one once, so a
// recorded join cannot be replayed. A lane that breaks is joined again
// with a newer generation. The server answers a join with an empty frame,
// and the client sends on a lane only after that answer.
//
// # Frames
//
// After the handshake (on lane 0) or the join token (other lanes) each
// direction of a lane is a stream of frames:
//
//	len (2 bytes, XOR keystream) | ChaCha20-Poly1305(payload) (len bytes, tag included)
//
// 18 bytes on top of each IP packet. The length is masked with a ChaCha20
// keystream of its own key and authenticated as the frame's additional
// data. The AEAD nonce is the frame's number on that lane: TCP delivers
// frames in order, so it is never sent. Each lane, generation and
// direction has its own key, derived from the lane secret, so no nonce is
// ever used twice under one key.
//
// A payload is an IP packet (padding after it is cut off by the packet's
// own length), nothing (a keepalive), or starts with a 0 byte (a control
// message; the only one is goodbye, the single byte 0).
package cobra

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

const (
	// FrameOverhead is what Cobra adds to each tunnelled IP packet, on
	// top of TCP.
	FrameOverhead = lenSize + tagSize
	// DefaultLanes is how many TCP connections a session uses unless
	// configured otherwise.
	DefaultLanes = 4
	// MaxLanes bounds the lanes of one session.
	MaxLanes = 16

	lenSize    = 2
	tagSize    = chacha20poly1305.Overhead
	mac1Size   = 16
	tokenSize  = 16
	secretSize = 32
	version    = 1
	// msg1Header is version, timestamp and lanes wanted.
	msg1Header = 1 + 8 + 1
	// msg2Header is the lane secret and lanes granted.
	msg2Header = secretSize + 1
	// restMin1 is the smallest rest of a Noise IK message 1 after e: s
	// with its tag, and a payload of msg1Header with its tag.
	restMin1 = 32 + 16 + msg1Header + 16
	// restMin2 is the smallest rest of message 2 after e.
	restMin2 = msg2Header + 16
	// maxHandshake bounds the rest of a handshake message.
	maxHandshake = 1 << 14
	// maxFrame is the largest frame body (payload and tag).
	maxFrame = bufSize
	// bufSize holds the largest tunnel MTU, padding and the tag.
	bufSize = 9000 + 512
)

var (
	prologue = []byte("snakey-cobra/1")
	suite    = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
)

// bufs holds packet buffers with room for any frame.
var bufs = sync.Pool{New: func() any {
	b := make([]byte, 0, bufSize)
	return &b
}}

func dhKey(private mamba.Key) (noise.DHKey, error) {
	pub, err := mamba.PublicKey(private)
	if err != nil {
		return noise.DHKey{}, err
	}
	return noise.DHKey{Private: private[:], Public: pub[:]}, nil
}

// macKey keys mac1 and the length mask of handshake messages sent to the
// owner of one public key.
type macKey [32]byte

func newMacKey(pub mamba.Key) macKey {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("snakey-cobra mac1"))
	h.Write(pub[:])
	var k macKey
	h.Sum(k[:0])
	return k
}

func (k *macKey) hash() hash.Hash {
	h, _ := blake2s.New128(k[:])
	return h
}

func (k *macKey) seal(msg []byte) []byte {
	h := k.hash()
	h.Write(msg)
	return h.Sum(msg)
}

func (k *macKey) check(msg, mac []byte) bool {
	h := k.hash()
	h.Write(msg)
	var sum [mac1Size]byte
	return subtle.ConstantTimeCompare(h.Sum(sum[:0]), mac) == 1
}

// lenMask is the mask of a handshake message's length field.
func (k *macKey) lenMask(e []byte) [2]byte {
	h, _ := blake2s.New256(k[:])
	h.Write([]byte("len"))
	h.Write(e)
	var sum [32]byte
	h.Sum(sum[:0])
	return [2]byte{sum[0], sum[1]}
}

// packHandshake turns a Noise message into its wire form for the owner
// of mk: e | masked length | rest | mac1.
func packHandshake(mk *macKey, msg []byte) []byte {
	e, rest := msg[:32], msg[32:]
	m := mk.lenMask(e)
	out := make([]byte, 0, len(msg)+lenSize+mac1Size)
	out = append(out, e...)
	out = append(out, byte(len(rest)>>8)^m[0], byte(len(rest))^m[1])
	out = append(out, rest...)
	return mk.seal(out)
}

var errBadHandshake = errors.New("cobra: bad handshake message")

// readHandshake reads one handshake message sent to the owner of mk and
// returns the Noise message (e | rest). first holds bytes already read.
func readHandshake(r io.Reader, mk *macKey, first []byte, minRest int) ([]byte, error) {
	hdr := make([]byte, 32+lenSize)
	n := copy(hdr, first)
	if _, err := io.ReadFull(r, hdr[n:]); err != nil {
		return nil, err
	}
	m := mk.lenMask(hdr[:32])
	l := int(hdr[32]^m[0])<<8 | int(hdr[33]^m[1])
	if l < minRest || l > maxHandshake {
		return nil, errBadHandshake
	}
	buf := make([]byte, len(hdr)+l+mac1Size)
	copy(buf, hdr)
	if _, err := io.ReadFull(r, buf[len(hdr):]); err != nil {
		return nil, err
	}
	body, mac := buf[:len(hdr)+l], buf[len(hdr)+l:]
	if !mk.check(body, mac) {
		return nil, errBadHandshake
	}
	msg := make([]byte, 0, 32+l)
	msg = append(msg, body[:32]...)
	return append(msg, body[32+lenSize:]...), nil
}

// Directions of a lane.
const (
	toServer = 0
	toClient = 1
)

// derive returns a 32-byte key for one purpose, lane, generation and
// direction from the session's lane secret.
func derive(secret *[secretSize]byte, label string, lane, gen uint32, dir byte) [32]byte {
	h, _ := blake2s.New256(secret[:])
	h.Write([]byte(label))
	var b [9]byte
	binary.BigEndian.PutUint32(b[0:], lane)
	binary.BigEndian.PutUint32(b[4:], gen)
	b[8] = dir
	h.Write(b[:])
	var k [32]byte
	h.Sum(k[:0])
	return k
}

// joinToken is the token that opens lane `lane` at generation gen.
func joinToken(secret *[secretSize]byte, lane, gen uint32) [tokenSize]byte {
	k := derive(secret, "cobra join", lane, gen, 0)
	var t [tokenSize]byte
	copy(t[:], k[:])
	return t
}

// sealer writes frames in one direction of a lane.
type sealer struct {
	aead cipher.AEAD
	mask *chacha20.Cipher
	ctr  uint64
}

// opener reads frames in one direction of a lane.
type opener struct {
	aead cipher.AEAD
	mask *chacha20.Cipher
	ctr  uint64
}

func newSealer(secret *[secretSize]byte, lane, gen uint32, dir byte) *sealer {
	a, m := frameKeys(secret, lane, gen, dir)
	return &sealer{aead: a, mask: m}
}

func newOpener(secret *[secretSize]byte, lane, gen uint32, dir byte) *opener {
	a, m := frameKeys(secret, lane, gen, dir)
	return &opener{aead: a, mask: m}
}

func frameKeys(secret *[secretSize]byte, lane, gen uint32, dir byte) (cipher.AEAD, *chacha20.Cipher) {
	dk := derive(secret, "cobra data", lane, gen, dir)
	lk := derive(secret, "cobra len", lane, gen, dir)
	a, err := chacha20poly1305.New(dk[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	m, err := chacha20.NewUnauthenticatedCipher(lk[:], make([]byte, chacha20.NonceSize))
	if err != nil {
		panic(err)
	}
	return a, m
}

func nonce(n uint64) [chacha20poly1305.NonceSize]byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], n)
	return b
}

// ptFlag marks a passthrough frame in the length field: frames are at
// most maxFrame bytes, so the top bit is free.
const ptFlag = 0x8000

// sealSplit appends one frame carrying pt to out. With split > 0 only the
// first split bytes (the packet's headers) are encrypted and the rest is
// copied as it is (passthrough):
//
//	len | 0x8000 (2) | split (1) | ChaCha20-Poly1305(pt[:split]) | rest of pt
//
// The unmasked length and the split byte are the additional data.
func (s *sealer) sealSplit(out, pt []byte, split int) []byte {
	if split <= 0 || split > 255 || split >= len(pt) {
		return s.seal(out, pt)
	}
	l := 1 + split + tagSize + len(pt) - split
	var ad [lenSize + 1]byte
	binary.BigEndian.PutUint16(ad[:], uint16(l)|ptFlag)
	ad[lenSize] = byte(split)
	nc := nonce(s.ctr)
	s.ctr++
	start := len(out)
	out = append(out, ad[:]...)
	out = s.aead.Seal(out, nc[:], pt[:split], ad[:])
	out = append(out, pt[split:]...)
	s.mask.XORKeyStream(out[start:start+lenSize], out[start:start+lenSize])
	return out
}

// seal appends one frame carrying pt to out.
func (s *sealer) seal(out, pt []byte) []byte {
	l := len(pt) + tagSize
	var hdr [lenSize]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(l))
	nc := nonce(s.ctr)
	s.ctr++
	start := len(out)
	out = append(out, hdr[:]...)
	out = s.aead.Seal(out, nc[:], pt, hdr[:])
	s.mask.XORKeyStream(out[start:start+lenSize], out[start:start+lenSize])
	return out
}

// readFrame reads one frame from r and decrypts it into out.
func (o *opener) readFrame(r io.Reader, out []byte) ([]byte, error) {
	var hdr [lenSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	o.mask.XORKeyStream(hdr[:], hdr[:])
	raw := binary.BigEndian.Uint16(hdr[:])
	l := int(raw &^ ptFlag)
	if l < tagSize || l > maxFrame {
		return nil, errBadFrame
	}
	body := out[len(out) : len(out)+l]
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	nc := nonce(o.ctr)
	o.ctr++
	if raw&ptFlag == 0 {
		pt, err := o.aead.Open(out, nc[:], body, hdr[:])
		if err != nil {
			return nil, errBadFrame
		}
		return pt, nil
	}
	// Passthrough: split | sealed headers | rest as it is. The rest is
	// moved to the front of the buffer after the headers are opened in
	// place, so nothing overlaps.
	split := int(body[0])
	end := 1 + split + tagSize
	if split == 0 || l < end {
		return nil, errBadFrame
	}
	ad := [lenSize + 1]byte{hdr[0], hdr[1], body[0]}
	hdrPT, err := o.aead.Open(body[1:1], nc[:], body[1:end], ad[:])
	if err != nil {
		return nil, errBadFrame
	}
	n := copy(out[len(out):cap(out)], hdrPT)
	n += copy(out[len(out)+n:cap(out)], body[end:])
	return out[:len(out)+n], nil
}

var errBadFrame = errors.New("cobra: bad frame")

// byePacket is the plaintext of a goodbye. A first byte of 0 can never
// start an IP packet (version 0).
var byePacket = []byte{0}

func isControl(pt []byte) bool { return len(pt) > 0 && pt[0] == 0 }

// Updates. A server that announces Updates in its session parameters
// sends changed parameters during the session, to a client that said it
// takes them (updatesNotice, sent on each lane once it is up). An update
// is
//
//	0 'u' | rev (8 bytes) | length (2 bytes) | parameters as JSON
//
// rev counts up within a session; the client keeps the newest. TCP
// delivers it, so there is no confirmation. Peers that predate updates
// ignore both messages, like any control message other than goodbye.
var updatesNotice = []byte{0, 'w'}

func isUpdatesNotice(pt []byte) bool { return len(pt) == 2 && pt[0] == 0 && pt[1] == 'w' }

func updateMessage(rev uint64, body []byte) []byte {
	b := make([]byte, 0, 12+len(body))
	b = append(b, 0, 'u')
	b = binary.BigEndian.AppendUint64(b, rev)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

func parseUpdate(pt []byte) (rev uint64, body []byte, ok bool) {
	if len(pt) < 12 || pt[0] != 0 || pt[1] != 'u' {
		return 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(pt[10:12]))
	if len(pt) < 12+n {
		return 0, nil, false
	}
	return binary.BigEndian.Uint64(pt[2:10]), pt[12 : 12+n], true
}

// ipLen returns the length an IP packet says it has, or 0 if b does not
// start with an IP header.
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

// flowHash returns the same number for every packet of one flow, in both
// directions: the addresses, the protocol and, for TCP, UDP and SCTP, the
// ports. Fragments after the first carry no ports, so a fragmented flow
// is hashed by addresses and protocol only.
func flowHash(pkt []byte) uint32 {
	var a, b []byte
	var proto byte
	var l4 []byte
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		ihl := int(pkt[0]&0x0f) * 4
		a, b, proto = pkt[12:16], pkt[16:20], pkt[9]
		frag := binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0
		if !frag && ihl >= 20 && len(pkt) >= ihl+4 {
			l4 = pkt[ihl : ihl+4]
		}
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		a, b, proto = pkt[8:24], pkt[24:40], pkt[6]
		if len(pkt) >= 44 {
			l4 = pkt[40:44]
		}
	default:
		return 0
	}
	var pa, pb []byte
	switch proto {
	case 6, 17, 132, 136: // TCP, UDP, SCTP, UDP-Lite
		if l4 != nil {
			pa, pb = l4[0:2], l4[2:4]
		}
	}
	// Order the two ends so both directions hash alike.
	if c := compareEnds(a, pa, b, pb); c > 0 {
		a, b, pa, pb = b, a, pb, pa
	}
	// FNV-1a: cheap, and spreads well enough over a handful of lanes.
	h := uint32(2166136261)
	for _, part := range [][]byte{a, pa, b, pb, {proto}} {
		for _, c := range part {
			h ^= uint32(c)
			h *= 16777619
		}
	}
	return h
}

func compareEnds(a, pa, b, pb []byte) int {
	for i := range a {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return int(pa[i]) - int(pb[i])
		}
	}
	return 0
}
