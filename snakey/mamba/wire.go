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
// packet from an address it does not know is tried against the keys of
// each session whose client could be using its counter (that is how a
// client that changed networks is found again; see Server.roam). The
// receiver rebuilds the full counter from the low 31 bits like a QUIC packet
// number (RFC 9000 Appendix A.3), and the full counter is the AEAD nonce, so
// a nonce is never reused within one key.
//
// The top bit of the counter field marks a passthrough packet (opt-in, see
// package passthru), whose payload is already encrypted end to end:
//
//	counter | 0x80000000 (4) | n (1) | ChaCha20-Poly1305(first n bytes) | tag (16) | rest of the IP packet, as it is
//
// Only the IP and transport headers are encrypted and authenticated; the
// rest crosses as it is. The 4 counter bytes and n are the AEAD's
// additional data. A side sends such packets only when it is configured
// to and the peer said it understands them (the server in its session
// parameters, the client with a notice right after each handshake), so
// older peers never see one. Senders before passthrough used all 32 bits
// for the counter, so they set the top bit only after 2^31 packets under
// one key, which rekeying every RekeyAfter rules out.
package mamba

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/flynn/noise"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/cpu"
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
	// ptFlag marks a passthrough packet in the counter field.
	ptFlag = 1 << 31
	// ptOverhead is what a passthrough packet adds: one more byte.
	ptOverhead = Overhead + 1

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
	// Set when the keys are made and only read after: both directions
	// read these for every packet.
	send, recv noise.Cipher
	born       int64 // unix nanoseconds

	// Server side only. rev is the newest update the parameters in this
	// handshake's message 2 carried (set before the keys are shared).
	// peerRx says the client said under these keys that it understands
	// passthrough packets: it says so again after each handshake.
	rev uint64
	// from is where the message 1 that made these keys came from: a
	// moved client's first packets under them come from there too (see
	// Server.roamCandidates). Set before the keys are shared.
	from   netip.AddrPort
	peerRx atomic.Bool
	_      [4]byte // keeps sendCtr at a multiple of 8 bytes on 32-bit systems

	// sendCtr is the next counter to send; atomic. The sending goroutine
	// writes it for every packet or batch, and the receiving goroutine
	// writes win and window for every packet, while both read the
	// ciphers above. On one cache line each write takes the line away
	// from the other core. So the three groups are a cache line apart:
	// what is only read, the sender's counter, the receiver's window.
	// BenchmarkBothWays shows the cost: with small packets sent and
	// received one by one on two cores, a received packet took about
	// 550 ns before and 295 ns after.
	_       linePad
	sendCtr uint64
	_       linePad

	// win guards window. A server on a bare port reads two sockets (udp4
	// and udp6), each on its own goroutine, and one session's packets can
	// arrive on either: a client moving between IPv4 and IPv6, or someone
	// replaying its packets to the other socket. Checking a counter and
	// marking it seen must then be one step, or both goroutines could
	// take the same packet. Uncontended (one socket) it costs a few ns
	// per packet.
	win    sync.Mutex
	window window
	// seen is window.top+1, or 0 while no packet was kept: a copy
	// roam can read without win (see roamDistance). Written under win
	// with window, so it sits on the receiver's line.
	seen atomic.Uint64
}

// linePad is at least one cache line on every system snakey runs on.
// x/sys/cpu's pad is 32 bytes on 32-bit ARM and MIPS, whose newer cores
// have lines of 64, so it is never taken under 64.
type linePad [max(64, unsafe.Sizeof(cpu.CacheLinePad{}))]byte

// sendCtr is used with atomic.AddUint64, which on 32-bit systems needs it
// at a multiple of 8 bytes: this line stops compiling when it is not.
var _ [-(unsafe.Offsetof(keys{}.sendCtr) % 8)]byte

// seal appends a data packet carrying pt to out, using counter n.
func (k *keys) seal(out []byte, n uint64, pt []byte) []byte {
	var hdr [HeaderSize]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(n)&^ptFlag)
	out = append(out, hdr[:]...)
	return k.send.Encrypt(out, n, hdr[:], pt)
}

// sealSplit is seal for a packet whose first split bytes are its headers
// and the rest already encrypted: with split > 0 only the headers are
// encrypted (a passthrough packet).
func (k *keys) sealSplit(out []byte, n uint64, pt []byte, split int) []byte {
	if split <= 0 || split > 255 || split >= len(pt) {
		return k.seal(out, n, pt)
	}
	var hdr [HeaderSize + 1]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(n)|ptFlag)
	hdr[HeaderSize] = byte(split)
	out = append(out, hdr[:]...)
	out = k.send.Encrypt(out, n, hdr[:], pt[:split])
	return append(out, pt[split:]...)
}

// decrypt opens a data packet, plain or passthrough, under counter n.
func (k *keys) decrypt(out []byte, n uint64, pkt []byte) ([]byte, error) {
	if pkt[0]&0x80 == 0 {
		return k.recv.Decrypt(out, n, pkt[:HeaderSize], pkt[HeaderSize:])
	}
	if len(pkt) < ptOverhead {
		return nil, errShort
	}
	split := int(pkt[HeaderSize])
	end := HeaderSize + 1 + split + TagSize
	if split == 0 || len(pkt) < end {
		return nil, errShort
	}
	out, err := k.recv.Decrypt(out, n, pkt[:HeaderSize+1], pkt[HeaderSize+1:end])
	if err != nil {
		return nil, err
	}
	return append(out, pkt[end:]...), nil
}

var errShort = errors.New("mamba: packet too short")

// counterOf returns the low 31 bits of a data packet's counter.
func counterOf(pkt []byte) uint32 { return binary.BigEndian.Uint32(pkt) &^ ptFlag }

// open decrypts a data packet into out. It does not mark the counter as
// seen: the caller does that with accept once it keeps the packet.
func (k *keys) open(out, pkt []byte) ([]byte, uint64, bool) {
	if len(pkt) < Overhead {
		return nil, 0, false
	}
	n, ok := k.counter(counterOf(pkt))
	if !ok {
		return nil, 0, false
	}
	pt, err := k.decrypt(out, n, pkt)
	if err != nil {
		return nil, 0, false
	}
	return pt, n, true
}

// counter rebuilds a packet's full counter from its low bits and reports
// whether it was not seen yet. The answer may be stale by the time the
// packet is opened: keep decides.
func (k *keys) counter(low uint32) (uint64, bool) {
	k.win.Lock()
	n, ok := k.window.check(low)
	k.win.Unlock()
	return n, ok
}

// keep marks counter n as seen, for a packet that opened under these
// keys. It reports false if n was seen already (another goroutine kept
// the same packet first): the caller drops the packet.
func (k *keys) keep(n uint64) bool {
	k.win.Lock()
	ok := k.window.fresh(n)
	if ok {
		k.acceptLocked(n)
	}
	k.win.Unlock()
	return ok
}

// acceptLocked marks counter n as seen. Call with win held.
func (k *keys) acceptLocked(n uint64) {
	k.window.accept(n)
	k.seen.Store(k.window.top + 1)
}

// decodeCounter rebuilds a 64-bit counter from its low 31 bits, choosing
// the value closest to the next expected one (RFC 9000 Appendix A.3).
func decodeCounter(largest uint64, any bool, low uint32) uint64 {
	expected := uint64(0)
	if any {
		expected = largest + 1
	}
	const win = uint64(1) << 31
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

// check is decodeCounter and fresh in one.
func (w *window) check(low uint32) (uint64, bool) {
	n := decodeCounter(w.top, w.any, low)
	return n, w.fresh(n)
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

func isBye(pt []byte) bool { return len(pt) == 1 && pt[0] == 0 }

// rxNotice is the plaintext a client sends after each handshake to say it
// understands passthrough packets. Like a goodbye it starts with 0, so it
// is never taken for an IP packet; a client sends it only to a server
// that announced passthrough, since older servers took any such packet
// for a goodbye.
var rxNotice = []byte{0, 'p'}

func isRxNotice(pt []byte) bool { return len(pt) == 2 && pt[0] == 0 && pt[1] == 'p' }

// Updates: a server that announces Updates in its session parameters
// sends changed parameters during the session, to a client that says
// after each handshake that it takes them (updatesNotice; sent only to
// such a server, for the reason given at rxNotice). An update is
//
//	0 'u' | rev (8 bytes) | length (2 bytes) | parameters as JSON
//
// and the client confirms it with 0 'a' | rev (8 bytes). rev counts up
// within a session. Older clients drop an update like any packet that is
// not IP, and never confirm it.
var updatesNotice = []byte{0, 'w'}

func isUpdatesNotice(pt []byte) bool { return len(pt) == 2 && pt[0] == 0 && pt[1] == 'w' }

// UpdateTries is how many times a server sends an update, a second apart,
// before it gives up on the client confirming it and cuts the session.
const UpdateTries = 5

var updateRetry = time.Second

// noticeWait is how long after a handshake a server waits for the
// client's notice that it takes updates before it treats the client as one
// that does not (see serverSession.Update).
var noticeWait = 5 * time.Second

// monoBase anchors monoNow, which reads the monotonic clock: unlike
// UnixNano it does not jump when the system clock is set.
var monoBase = time.Now()

// monoNow is the monotonic time in nanoseconds since monoBase.
func monoNow() int64 { return int64(time.Since(monoBase)) }

// sinceMono is how long ago monoNow returned t.
func sinceMono(t int64) time.Duration { return time.Duration(monoNow() - t) }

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

// serverBye is what a server sends a client that takes updates when it
// ends the client's session (the device was removed or its address
// changed, or the server stops): the client ends its side and connects
// again. Older clients drop it.
var serverBye = []byte{0, 'x'}

// ErrServerEnded ends a client session whose server ended it.
var ErrServerEnded = errors.New("mamba: the server ended the session")

func updateAck(rev uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0, 'a'}, rev)
}

func parseUpdateAck(pt []byte) (uint64, bool) {
	if len(pt) != 10 || pt[0] != 0 || pt[1] != 'a' {
		return 0, false
	}
	return binary.BigEndian.Uint64(pt[2:]), true
}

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
