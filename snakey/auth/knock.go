package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

// The knock lets a server on the fast path stay silent toward strangers.
//
// A QUIC server normally has to answer a client's first packet to run the
// handshake, so anyone can see that a QUIC server is there. snakey's client
// instead puts a short proof in a field of its first packet that QUIC sends
// in the clear and lets the client choose freely: the Source Connection ID
// (RFC 9000 §7.2, RFC 8999 §5.1). The server looks at that field before the
// QUIC stack sees the packet and drops, without any reply, every handshake
// packet that carries no valid proof.
//
// The proof is HMAC-SHA256 over a random nonce and the current time window,
// keyed with a secret both sides hold. It is not the authentication: that is
// still mutual TLS. It only decides whether the server answers at all.
//
// Known limits, stated plainly:
//   - An observer who records a knock can replay it for up to
//     KnockWindow*2 and get a QUIC handshake reply. It learns nothing it
//     had not already seen by watching the real client, and it cannot
//     finish the handshake.
//   - Both clocks must agree to within one window.

const (
	// KnockKeySize is the size of the shared knock secret in bytes.
	KnockKeySize = 32
	// KnockSize is the size of a knock token. It is also the length of the
	// QUIC connection IDs a snakey client uses (the maximum QUIC allows).
	KnockSize = 20
	// KnockWindow is the time step of the proof. A token is accepted in
	// its own window and the one before and after.
	KnockWindow = 60 * time.Second

	knockNonceSize = 8
	knockLabel     = "snakey knock v1"
)

// KnockKey is the secret shared by a server and its clients.
type KnockKey [KnockKeySize]byte

// NewKnockKey returns a fresh random key.
func NewKnockKey() (KnockKey, error) {
	var k KnockKey
	_, err := rand.Read(k[:])
	return k, err
}

// ParseKnockKey reads a key from its base64 form.
func ParseKnockKey(s string) (KnockKey, error) {
	var k KnockKey
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.StdEncoding.DecodeString(s); err != nil {
			return k, errors.New("auth: knock key is not base64")
		}
	}
	if len(b) != KnockKeySize {
		return k, errors.New("auth: knock key must be 32 bytes")
	}
	copy(k[:], b)
	return k, nil
}

func (k KnockKey) String() string { return base64.RawStdEncoding.EncodeToString(k[:]) }

func (k KnockKey) mac(nonce []byte, window uint64) []byte {
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte(knockLabel))
	h.Write(nonce)
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], window)
	h.Write(w[:])
	return h.Sum(nil)[:KnockSize-knockNonceSize]
}

// Token returns a new knock token for the time now. Two tokens cannot be
// linked to each other by someone without the key.
func (k KnockKey) Token(now time.Time) ([]byte, error) {
	t := make([]byte, KnockSize)
	if _, err := rand.Read(t[:knockNonceSize]); err != nil {
		return nil, err
	}
	copy(t[knockNonceSize:], k.mac(t[:knockNonceSize], window(now)))
	return t, nil
}

// Verify reports whether token is a valid knock at the time now.
func (k KnockKey) Verify(token []byte, now time.Time) bool {
	if len(token) != KnockSize {
		return false
	}
	w := window(now)
	ok := false
	for _, cand := range [3]uint64{w - 1, w, w + 1} {
		if hmac.Equal(token[knockNonceSize:], k.mac(token[:knockNonceSize], cand)) {
			ok = true
		}
	}
	return ok
}

func window(t time.Time) uint64 { return uint64(t.Unix()) / uint64(KnockWindow/time.Second) }
