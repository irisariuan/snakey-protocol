// Package pair lets a device and a snakey server meet without copying
// codes: the two make a throwaway key together, each screen shows the same
// 7 icons, the person checks they match and confirms on both sides, and
// then the device's public keys and the server's invite cross over the
// link that the icons proved.
//
// The key agreement follows the hash-commitment design of ZRTP (RFC 6189
// section 4.4.1.1) and Matrix's SAS verification: the device commits to its
// public key before it sees the server's, so a man in the middle has to
// pick his keys blind and gets one guess. With 7 icons out of 64 (42 bits)
// that guess works 1 time in 2^42 (about 4.4 trillion), and a failed guess
// shows different icons on the two screens.
//
// Wire format, on one TCP stream:
//
//	device -> server  "SNKP" 0x01 commit[32]        commit = SHA-256("snakey-pair-v1 commit" || devicePub)
//	server -> device  "SNKP" 0x01 serverPub[32]
//	device -> server  devicePub[32]
//
// Both then compute shared = X25519, th = SHA-256(commit || serverPub ||
// devicePub) and read HKDF-SHA256(shared, salt th, info "snakey-pair-v1"):
// 6 bytes for the icons (the first 42 bits, 7 groups of 6 bits), then a
// 32-byte key each way. After that every message is a frame: a 2-byte
// big-endian length and a ChaCha20-Poly1305 box (nonce = message counter)
// of a JSON Message.
package pair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Port is the TCP port a server listens on while it waits for a device.
const Port = 7445

// IconCount is how many icons each side shows.
const IconCount = 7

var magic = []byte{'S', 'N', 'K', 'P', 1}

const (
	commitLabel = "snakey-pair-v1 commit"
	kdfInfo     = "snakey-pair-v1"
	maxFrame    = 16 << 10
)

// ErrMismatch is returned when the device's key does not match what it
// committed to: someone changed the messages on the way.
var ErrMismatch = errors.New("pair: the device's key does not match its commitment; someone may be in the middle")

// Session is one pairing link after the key agreement. Icons are what both
// screens show; Send and Recv carry Messages over the link.
type Session struct {
	// Icons are the 7 icon numbers (0-63) to show, in order.
	Icons [IconCount]int

	conn       net.Conn
	send, recv cipherState
	sendMu     sync.Mutex
	recvMu     sync.Mutex
}

type cipherState struct {
	box   cipher
	count uint64
}

type cipher interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	NonceSize() int
}

// Dial is the device side: it connects to a server that is waiting for a
// device (snakey device pair, or the router's "Pair a device") and runs
// the key agreement. The caller sets deadlines on conn if it wants them.
func Dial(conn net.Conn) (*Session, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	devicePub := priv.PublicKey().Bytes()
	commit := commitment(devicePub)
	if _, err := conn.Write(append(append([]byte{}, magic...), commit...)); err != nil {
		return nil, err
	}
	buf := make([]byte, len(magic)+32)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("pair: no answer from the server: %w", err)
	}
	if !bytes.Equal(buf[:len(magic)], magic) {
		return nil, errors.New("pair: the other side is not a snakey server waiting for a device")
	}
	serverPub := buf[len(magic):]
	if _, err := conn.Write(devicePub); err != nil {
		return nil, err
	}
	return finish(conn, priv, serverPub, commit, serverPub, devicePub, false)
}

// Accept is the server side: it runs the key agreement with a device that
// connected.
func Accept(conn net.Conn) (*Session, error) {
	buf := make([]byte, len(magic)+32)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("pair: no hello from the device: %w", err)
	}
	if !bytes.Equal(buf[:len(magic)], magic) {
		return nil, errors.New("pair: the other side is not a snakey device")
	}
	commit := append([]byte{}, buf[len(magic):]...)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serverPub := priv.PublicKey().Bytes()
	if _, err := conn.Write(append(append([]byte{}, magic...), serverPub...)); err != nil {
		return nil, err
	}
	devicePub := make([]byte, 32)
	if _, err := io.ReadFull(conn, devicePub); err != nil {
		return nil, fmt.Errorf("pair: the device stopped: %w", err)
	}
	if subtle.ConstantTimeCompare(commitment(devicePub), commit) != 1 {
		return nil, ErrMismatch
	}
	return finish(conn, priv, devicePub, commit, serverPub, devicePub, true)
}

func commitment(devicePub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(commitLabel))
	h.Write(devicePub)
	return h.Sum(nil)
}

func finish(conn net.Conn, priv *ecdh.PrivateKey, peer, commit, serverPub, devicePub []byte, server bool) (*Session, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, fmt.Errorf("pair: bad key from the other side: %w", err)
	}
	shared, err := priv.ECDH(pub) // fails on a low-order point (all-zero result)
	if err != nil {
		return nil, fmt.Errorf("pair: bad key from the other side: %w", err)
	}
	th := sha256.New()
	th.Write(commit)
	th.Write(serverPub)
	th.Write(devicePub)
	okm, err := hkdf.Key(sha256.New, shared, th.Sum(nil), kdfInfo, 6+32+32)
	if err != nil {
		return nil, err
	}
	s := &Session{Icons: IconsFrom(okm[:6]), conn: conn}
	toServer, toDevice := okm[6:38], okm[38:70]
	if server {
		s.send.box, s.recv.box = mustAEAD(toDevice), mustAEAD(toServer)
	} else {
		s.send.box, s.recv.box = mustAEAD(toServer), mustAEAD(toDevice)
	}
	return s, nil
}

func mustAEAD(key []byte) cipher {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err) // key is always 32 bytes
	}
	return a
}

// IconsFrom turns 6 bytes into 7 icon numbers: the first 42 bits, 6 bits
// each, most significant first (as Matrix does for its emoji).
func IconsFrom(b []byte) [IconCount]int {
	var v uint64
	for _, c := range b[:6] {
		v = v<<8 | uint64(c)
	}
	var out [IconCount]int
	for i := range out {
		out[i] = int(v>>(48-6*(i+1))) & 63
	}
	return out
}

func (c *cipherState) nonce() []byte {
	n := make([]byte, c.box.NonceSize())
	binary.BigEndian.PutUint64(n[len(n)-8:], c.count)
	c.count++
	return n
}

// Send sends one message over the link.
func (s *Session) Send(m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	box := s.send.box.Seal(nil, s.send.nonce(), b, nil)
	if len(box) > maxFrame {
		return errors.New("pair: message too long")
	}
	frame := make([]byte, 2, 2+len(box))
	binary.BigEndian.PutUint16(frame, uint16(len(box)))
	_, err = s.conn.Write(append(frame, box...))
	return err
}

// Recv waits for the next message.
func (s *Session) Recv() (Message, error) {
	var m Message
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	var l [2]byte
	if _, err := io.ReadFull(s.conn, l[:]); err != nil {
		return m, err
	}
	box := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(s.conn, box); err != nil {
		return m, err
	}
	b, err := s.recv.box.Open(nil, s.recv.nonce(), box, nil)
	if err != nil {
		return m, errors.New("pair: a message was changed on the way")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("pair: bad message: %w", err)
	}
	return m, nil
}

// Close closes the link.
func (s *Session) Close() error { return s.conn.Close() }

// Message is what crosses the link once the icons are shown.
//
// The device sends Match (with its Device) once the person confirms on the
// device, or NoMatch. The server sends Match with the Invite once the
// person confirms on the server and the device's Match has arrived, or
// NoMatch. Nothing secret is sent before the person confirms on the
// sending side.
type Message struct {
	Type string `json:"t"`
	// Device is the device's public keys (with Type Match from the device).
	Device *Device `json:"device,omitempty"`
	// Invite is the server's snakey-invite: line (with Type Match from
	// the server).
	Invite string `json:"invite,omitempty"`
	// Name is the name the server listed the device under.
	Name string `json:"name,omitempty"`
	// Error says why a side gave up (with Type NoMatch).
	Error string `json:"error,omitempty"`
}

// Message types.
const (
	Match   = "match"
	NoMatch = "nomatch"
)

// Device is a device's public side: what a snakey-device: code holds.
type Device struct {
	Name     string `json:"name,omitempty"`
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
}
