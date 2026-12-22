package krait

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/flynn/noise"

	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// What the two sides tell each other through the meeting point, which can
// read none of it: one Noise IK exchange with the Mamba keys, the client's
// offer in the first message and the server's answer in the second. So the
// server knows which device is calling before it says or does anything, and
// the device knows the answer is its server's.

var (
	suite    = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	prologue = []byte("snakey-krait/1")
)

const (
	version = 1
	// padTo hides how many addresses a side has: messages are filled up
	// to a multiple of it.
	padTo = 256
)

// offer is what either side says about itself.
type offer struct {
	Version int `json:"v"`
	// Time is the sender's clock in Unix nanoseconds (offers only). The
	// server takes no offer that is not newer than the device's last.
	Time int64 `json:"t,omitempty"`
	creds
	// Candidates are the addresses the sender may be reached at.
	Candidates []netip.AddrPort `json:"c"`
}

// clock is replaced in a test.
var clock = time.Now

var errOffer = errors.New("a message that is not what it should be")

func (o offer) pack() ([]byte, error) {
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	out = append(out, b...)
	return append(out, make([]byte, (padTo-len(out)%padTo)%padTo)...), nil
}

func parseOffer(b []byte) (o offer, err error) {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) > len(b)-2 {
		return o, errOffer
	}
	if err := json.Unmarshal(b[2:2+binary.BigEndian.Uint16(b)], &o); err != nil {
		return o, errOffer
	}
	if o.Version != version || !o.creds.ok() || len(o.Candidates) > maxCandidates {
		return o, errOffer
	}
	for i, c := range o.Candidates {
		o.Candidates[i] = netip.AddrPortFrom(c.Addr().Unmap(), c.Port())
	}
	return o, nil
}

func dhKey(private mamba.Key) (noise.DHKey, error) {
	pub, err := mamba.PublicKey(private)
	if err != nil {
		return noise.DHKey{}, err
	}
	return noise.DHKey{Private: private[:], Public: pub[:]}, nil
}

// sealOffer makes a client's message and the state that opens the answer.
func sealOffer(me noise.DHKey, server mamba.Key, o offer) (*noise.HandshakeState, []byte, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Pattern: noise.HandshakeIK, Initiator: true, Prologue: prologue,
		StaticKeypair: me, PeerStatic: server[:],
	})
	if err != nil {
		return nil, nil, err
	}
	o.Version, o.Time = version, clock().UnixNano()
	p, err := o.pack()
	if err != nil {
		return nil, nil, err
	}
	msg, _, _, err := hs.WriteMessage(nil, p)
	return hs, msg, err
}

func openAnswer(hs *noise.HandshakeState, msg []byte) (offer, error) {
	p, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return offer{}, errOffer
	}
	return parseOffer(p)
}

// openOffer opens a client's message on the server and says which key it
// came from.
func openOffer(me noise.DHKey, msg []byte) (hs *noise.HandshakeState, from mamba.Key, o offer, err error) {
	hs, err = noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Pattern: noise.HandshakeIK, Prologue: prologue, StaticKeypair: me,
	})
	if err != nil {
		return nil, from, o, err
	}
	p, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, from, o, errOffer
	}
	copy(from[:], hs.PeerStatic())
	o, err = parseOffer(p)
	return hs, from, o, err
}

func sealAnswer(hs *noise.HandshakeState, o offer) ([]byte, error) {
	o.Version = version
	p, err := o.pack()
	if err != nil {
		return nil, err
	}
	msg, _, _, err := hs.WriteMessage(nil, p)
	return msg, err
}

// roomSecret is what a server shows the meeting point to wait in its room.
// It comes from the Mamba private key, so there is nothing more to store,
// and says nothing about that key.
func roomSecret(private mamba.Key) meet.Secret {
	h := hmac.New(sha256.New, private[:])
	h.Write([]byte("snakey-krait room secret/1"))
	return meet.Secret(h.Sum(nil))
}

// Room is the name of the room the server with this Mamba private key
// waits in. Its devices need it (it goes into their invite).
func Room(private mamba.Key) string { return roomSecret(private).Room() }
