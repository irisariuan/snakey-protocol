// Package pair lets a device and a snakey server meet without copying
// codes: the server shows 5 coloured icons, the person enters them on the
// device, and then the device's public keys and the server's invite cross over the
// link that the icons proved (enter.go). With a side too old for that,
// both screens show the same 7 icons instead, and the person checks they
// match and confirms on both; the rest of this comment is about the link
// and that comparison.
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
//
// X25519 ignores the top bit of a public key (RFC 7748 section 5), and
// programs that only compare icons always send it as 0. A side that can
// do more sets it in its key: that is how two sides find out, without a
// new version that older programs would refuse. The bit is part of what
// commit and th cover, so changing it on the way changes the icons.
//
// That is a Tunnel pairing. A Control pairing, which lets a device manage
// a computer instead, is the same with "SNKC" for "SNKP" and
// "snake-control-v1" for "snakey-pair-v1", so neither side can be led
// into the other kind. A Sync pairing ("SNKS", "snake-sync-v1") only lets a
// device leave and fetch what a person's devices share, and a SyncKey pairing
// ("SNKK", "snake-sync-key-v1") hands it the key to that from another device.
// In these two the icons are always entered, never compared.
package pair

import (
	"bytes"
	"context"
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
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/chacha20poly1305"
)

// Port is the TCP port a server listens on while it waits for a device.
const Port = 7445

// IconCount is how many icons both sides show when the person compares
// them, EntryCount how many the person enters.
const (
	IconCount  = 7
	EntryCount = 5
)

// ColorIcon is an icon (0-63) in a colour (0-4, ColorNames).
type ColorIcon struct {
	Icon  int
	Color int
}

// Entered are the icons that the server shows and the person enters, in
// order.
type Entered = [EntryCount]ColorIcon

// Icons are the icon numbers (0-63) to compare, in order.
type Icons = [IconCount]int

const maxFrame = 16 << 10

// Kind is what a pairing is for. Two sides of different kinds do not
// pair: the wire, the keys and the nearby list all differ.
type Kind struct {
	magic   [5]byte
	label   string
	service string // its DNS-SD service type
	// enterOnly: icons are always entered, never compared. There is no older
	// version that could not, so who says so is someone in the middle.
	enterOnly bool
}

var (
	// Tunnel pairs a device with a snakey server: it gets an invite. The
	// package's functions Dial, Accept, Announce and Browse are its.
	Tunnel = &Kind{magic: [5]byte{'S', 'N', 'K', 'P', 1}, label: "snakey-pair-v1", service: ServiceType}
	// Control pairs a device with a computer that it may manage.
	Control = &Kind{magic: [5]byte{'S', 'N', 'K', 'C', 1}, label: "snake-control-v1", service: "_snake-control._tcp.local."}
	// Sync pairs a device with a computer or router that keeps what a
	// person's devices share. It gives no right to manage it.
	Sync = &Kind{magic: [5]byte{'S', 'N', 'K', 'S', 1}, label: "snake-sync-v1", service: "_snake-sync._tcp.local.", enterOnly: true}
	// SyncKey pairs two devices that share: the one with the key to it hands
	// it to the other. The link may lead through the computer or router that
	// keeps what they share: it sees that they pair, but cannot read what they
	// send, nor take the place of one of them, as it does not see the icons.
	SyncKey = &Kind{magic: [5]byte{'S', 'N', 'K', 'K', 1}, label: "snake-sync-key-v1", service: "_snake-sync-key._tcp.local.", enterOnly: true}

	kinds = []*Kind{Tunnel, Control, Sync, SyncKey}
)

// ErrKind is returned when the other side pairs for something else.
var ErrKind = errors.New("pair: the other side is pairing for something else")

// ErrEnterOnly is returned when a side wants to compare icons in a pairing
// where they are always entered.
var ErrEnterOnly = errors.New("pair: in this pairing the icons are entered, not compared")

// ErrMismatch is returned when the device's key does not match what it
// committed to: someone changed the messages on the way.
var ErrMismatch = errors.New("pair: the device's key does not match its commitment; someone may be in the middle")

// Session is one pairing link after the key agreement. Icons are what both
// screens show; Send and Recv carry Messages over the link.
type Session struct {
	// Icons are the 7 icon numbers (0-63) to show, in order, when the
	// person compares them (Entering is false).
	Icons Icons
	// Entering says that both sides can do without comparing: the person
	// enters the server's icons on the device (Enter, Code.Check).
	Entering bool

	conn       net.Conn
	th         []byte // the hash of the key agreement's messages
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
func Dial(conn net.Conn) (*Session, error) { return Tunnel.Dial(conn) }

// Accept is the server side: it runs the key agreement with a device that
// connected.
func Accept(conn net.Conn) (*Session, error) { return Tunnel.Accept(conn) }

// checkMagic says what is wrong with the other side's first bytes.
func (k *Kind) checkMagic(b []byte, wrong string) error {
	if bytes.Equal(b, k.magic[:]) {
		return nil
	}
	for _, o := range kinds {
		if bytes.Equal(b, o.magic[:]) {
			return ErrKind
		}
	}
	return errors.New(wrong)
}

// Dial is the device side of a pairing of kind k (see Dial).
func (k *Kind) Dial(conn net.Conn) (*Session, error) { return k.dial(conn, false) }

// DialEnter is Dial for a device on which the person can enter the
// server's icons; the session's Entering says whether the server can too.
// After ErrOlderServer the link is of no use; Connect sees to that.
func (k *Kind) DialEnter(conn net.Conn) (*Session, error) {
	s, err := k.dial(conn, true)
	if err == nil && s.Entering {
		err = s.colours(true)
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Connect connects to a server with dial and runs the key agreement until
// ctx ends. enter says that the person can enter the server's icons; when
// the server is too old for that it connects a second time, to compare.
// The caller sets deadlines on the session if it wants them. Where icons are
// always entered it connects once (ErrOlderServer: the link was cut).
func (k *Kind) Connect(ctx context.Context, dial func() (net.Conn, error), enter bool) (*Session, error) {
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	agree := k.Dial
	if enter {
		agree = k.DialEnter
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	s, err := agree(conn)
	if !stop() && ctx.Err() != nil {
		conn.Close()
		return nil, context.Cause(ctx)
	}
	if err != nil {
		conn.Close()
		if errors.Is(err, ErrOlderServer) && !k.enterOnly {
			return k.Connect(ctx, dial, false)
		}
		return nil, err
	}
	return s, nil
}

// enterBit is the top bit of an X25519 public key's last byte.
const enterBit = 0x80

func publicKey(priv *ecdh.PrivateKey, enter bool) []byte {
	b := priv.PublicKey().Bytes()
	if enter {
		b[31] |= enterBit
	}
	return b
}

func (k *Kind) dial(conn net.Conn, enter bool) (*Session, error) {
	if k.enterOnly && !enter {
		return nil, ErrEnterOnly
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	devicePub := publicKey(priv, enter)
	commit := k.commitment(devicePub)
	if _, err := conn.Write(append(k.magic[:len(k.magic):len(k.magic)], commit...)); err != nil {
		return nil, err
	}
	buf := make([]byte, len(k.magic)+32)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("pair: no answer from the server: %w", err)
	}
	if err := k.checkMagic(buf[:len(k.magic)], "pair: the other side is not waiting for a device"); err != nil {
		return nil, err
	}
	serverPub := buf[len(k.magic):]
	if _, err := conn.Write(devicePub); err != nil {
		return nil, err
	}
	return k.finish(conn, priv, serverPub, commit, serverPub, devicePub, false)
}

// Accept is the server side of a pairing of kind k (see Accept).
func (k *Kind) Accept(conn net.Conn) (*Session, error) { return k.accept(conn, false, nil) }

// AcceptEnter is Accept for a server that shows icons to enter; the
// session's Entering says whether the device can take them.
// It needs a short deadline on conn: a device from before the colours says
// nothing until its person has entered icons (ErrOlderDevice).
func (k *Kind) AcceptEnter(conn net.Conn) (*Session, error) {
	s, err := k.accept(conn, true, nil)
	if err == nil && s.Entering {
		err = s.colours(false)
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// accept calls showing just before it sends the server's key. From then
// on the device can work out the icons to compare, before it has shown its
// own key: one that leaves there has had a guess at them.
func (k *Kind) accept(conn net.Conn, enter bool, showing func()) (*Session, error) {
	if k.enterOnly && !enter {
		return nil, ErrEnterOnly
	}
	buf := make([]byte, len(k.magic)+32)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("pair: no hello from the device: %w", err)
	}
	if err := k.checkMagic(buf[:len(k.magic)], "pair: the other side is not a snakey device"); err != nil {
		// Its own words for it: a device of another kind can then say so.
		if errors.Is(err, ErrKind) {
			conn.Write(append(k.magic[:len(k.magic):len(k.magic)], make([]byte, 32)...))
		}
		return nil, err
	}
	commit := append([]byte{}, buf[len(k.magic):]...)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serverPub := publicKey(priv, enter)
	if showing != nil {
		showing()
	}
	if _, err := conn.Write(append(k.magic[:len(k.magic):len(k.magic)], serverPub...)); err != nil {
		return nil, err
	}
	devicePub := make([]byte, 32)
	if _, err := io.ReadFull(conn, devicePub); err != nil {
		return nil, fmt.Errorf("pair: the device stopped: %w", err)
	}
	if subtle.ConstantTimeCompare(k.commitment(devicePub), commit) != 1 {
		return nil, ErrMismatch
	}
	return k.finish(conn, priv, devicePub, commit, serverPub, devicePub, true)
}

func (k *Kind) commitment(devicePub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(k.label + " commit"))
	h.Write(devicePub)
	return h.Sum(nil)
}

func (k *Kind) finish(conn net.Conn, priv *ecdh.PrivateKey, peer, commit, serverPub, devicePub []byte, server bool) (*Session, error) {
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
	sum := th.Sum(nil)
	okm, err := hkdf.Key(sha256.New, shared, sum, k.label, 6+32+32)
	if err != nil {
		return nil, err
	}
	s := &Session{
		Icons:    IconsFrom(okm[:6]),
		Entering: serverPub[31]&enterBit != 0 && devicePub[31]&enterBit != 0,
		conn:     conn,
		th:       sum,
	}
	if k.enterOnly && !s.Entering {
		return nil, ErrEnterOnly
	}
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
func IconsFrom(b []byte) Icons {
	var v uint64
	for _, c := range b[:6] {
		v = v<<8 | uint64(c)
	}
	var out Icons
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
	m.Error, m.Name = plain(m.Error), plain(m.Name)
	return m, nil
}

// plain makes the other side's words safe to show: one short line without
// control or formatting characters (terminal escapes, bidi overrides).
func plain(s string) string {
	n := 0
	return strings.Map(func(r rune) rune {
		if n++; n > 200 || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

// LocalAddr is this side's address on the link.
func (s *Session) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// Close closes the link.
func (s *Session) Close() error { return s.conn.Close() }

// SetDeadline is the link's net.Conn SetDeadline.
func (s *Session) SetDeadline(t time.Time) error { return s.conn.SetDeadline(t) }

// Message is what crosses the link.
//
// When the person enters the icons, Colours and Entry messages come first
// (enter.go).
// Once they are proven, the device sends Match with its Device, and the
// server answers with Match and the Invite, or NoMatch.
//
// When the person compares them:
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
	// Proof is a step of proving the entered icons (with Type Entry).
	Proof []byte `json:"proof,omitempty"`
}

// Message types.
const (
	Match   = "match"
	NoMatch = "nomatch"
	Entry   = "entry"
	Colours = "colours"
)

// Device is a device's public side: what a snakey-device: code holds.
type Device struct {
	Name     string `json:"name,omitempty"`
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
}
