package pair

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"filippo.io/nistec"
)

// SPAKE2 (RFC 9382) with P-256, SHA-256, HKDF and HMAC: two sides that
// know the same short secret prove it to each other. Someone who does not
// know it, on either side or in between, can test one guess per run and
// learns nothing to test more guesses with afterwards.
//
// Party A is the device, B the server.

// The RFC's M and N for P-256, compressed. Flipping the lowest bit of a
// compressed point's first byte gives its negative.
var (
	spakeM = mustHex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f")
	spakeN = mustHex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")
)

var p256Order, _ = new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var (
	errShare = errors.New("pair: bad proof from the other side")
	// errZero: the shared point is infinity. A side that sends w'*M (or
	// w'*N) for a guess w' gets this only when the guess is right, so it
	// must not show, in the answer or the time it takes, before the guess
	// is counted.
	errZero = errors.New("pair: the shared point is infinity")
)

// spake is one side of a run.
type spake struct {
	idA, idB string
	aad      []byte
	w, x     []byte // the secret and this side's random scalar, 32 bytes each
	a        bool   // party A
	share    []byte // what this side sends: pA or pB, uncompressed
}

// spakeSecret turns the shared secret into the scalar w: 40 bytes reduced
// modulo the group's order, so that it is as good as uniform. The RFC asks
// for a slow hash to protect stored passwords; this secret is random, used
// once and never stored.
func spakeSecret(secret []byte, info string) ([]byte, error) {
	b, err := hkdf.Key(sha256.New, secret, nil, info, 40)
	if err != nil {
		return nil, err
	}
	w := new(big.Int).SetBytes(b)
	return w.Mod(w, p256Order).FillBytes(make([]byte, 32)), nil
}

func newSpake(a bool, idA, idB string, w, aad []byte) (*spake, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader) // a uniform scalar, not 0
	if err != nil {
		return nil, err
	}
	return spakeWith(a, idA, idB, w, k.Bytes(), aad)
}

func spakeWith(a bool, idA, idB string, w, x, aad []byte) (*spake, error) {
	mask := spakeN
	if a {
		mask = spakeM
	}
	m, err := nistec.NewP256Point().SetBytes(mask)
	if err != nil {
		return nil, err
	}
	if m, err = m.ScalarMult(m, w); err != nil {
		return nil, err
	}
	p, err := nistec.NewP256Point().ScalarBaseMult(x)
	if err != nil {
		return nil, err
	}
	return &spake{idA: idA, idB: idB, aad: aad, w: w, x: x, a: a, share: p.Add(p, m).Bytes()}, nil
}

// spakeKeys is what a run gives: the proofs each side sends the other.
type spakeKeys struct {
	k            []byte // the shared point
	proofA       []byte
	proofB       []byte
	ke, kcA, kcB []byte
}

// checkShare says whether b can be a share at all, which has nothing to do
// with the secret.
func checkShare(b []byte) error {
	if len(b) != 65 {
		return errShare // also the point at infinity, which is 1 byte
	}
	if _, err := nistec.NewP256Point().SetBytes(b); err != nil {
		return errShare // not on the curve
	}
	return nil
}

// finish takes the other side's share.
func (s *spake) finish(peer []byte) (spakeKeys, error) {
	var out spakeKeys
	if err := checkShare(peer); err != nil {
		return out, err
	}
	p, err := nistec.NewP256Point().SetBytes(peer)
	if err != nil {
		return out, err
	}
	mask := append([]byte(nil), spakeM...)
	if s.a {
		mask = append([]byte(nil), spakeN...)
	}
	mask[0] ^= 1
	m, err := nistec.NewP256Point().SetBytes(mask)
	if err != nil {
		return out, err
	}
	if m, err = m.ScalarMult(m, s.w); err != nil {
		return out, err
	}
	k := nistec.NewP256Point().Add(p, m)
	if k, err = k.ScalarMult(k, s.x); err != nil { // P-256 has cofactor 1
		return out, err
	}
	if out.k = k.Bytes(); len(out.k) != 65 {
		return spakeKeys{}, errZero
	}
	pA, pB := s.share, peer
	if !s.a {
		pA, pB = peer, s.share
	}
	var tt []byte
	for _, f := range [][]byte{[]byte(s.idA), []byte(s.idB), pA, pB, out.k, s.w} {
		tt = binary.LittleEndian.AppendUint64(tt, uint64(len(f)))
		tt = append(tt, f...)
	}
	h := sha256.Sum256(tt)
	out.ke = h[:16]
	kc, err := hkdf.Key(sha256.New, h[16:], nil, "ConfirmationKeys"+string(s.aad), 32)
	if err != nil {
		return out, err
	}
	out.kcA, out.kcB = kc[:16], kc[16:]
	out.proofA, out.proofB = mac(out.kcA, tt), mac(out.kcB, tt)
	return out, nil
}

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
