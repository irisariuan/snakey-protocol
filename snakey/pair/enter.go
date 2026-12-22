package pair

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

// Entering the server's icons on the device. The server picks 7 random
// icons and shows them before anyone connects (NewCode). The device runs
// the key agreement, asks the person for the icons, and the two sides
// prove to each other that they know the same ones with SPAKE2
// (spake2.go), over the link and tied to it by th:
//
//	device -> server  Entry pA
//	server -> device  Entry pB
//	device -> server  Entry proof A
//	server -> device  Entry proof B, or NoMatch
//
// Nobody confirms on the server: only a device whose person sees the
// server's screen can send proof A. Someone in the middle has a different
// th with each side, so the proofs cannot be passed on. A connection that
// stops before proof A has learnt nothing: up to there the server answers
// every share alike. Proof A is the one thing that
// tests a guess at the server, and a Code takes a single one, right or
// wrong: a stranger's chance per wait is 1 in 2^42, as when the person
// compares icons. A false server likewise tests one guess for each time
// the person enters the icons.

// ErrWrongIcons is returned when the icons entered on the device and those
// of the server differ: a mistake, or a side that does not know them.
var ErrWrongIcons = errors.New("pair: these are not the server's icons")

// ErrCodeUsed is returned when a Code has already been tried.
var ErrCodeUsed = errors.New("pair: the icons were already tried; the server needs new ones")

var errStopped = errors.New("pair: the other side stopped the pairing")

// Code is the icons a server shows for one wait.
type Code struct {
	icons Icons
	mu    sync.Mutex
	used  bool
}

// NewCode picks icons at random.
func NewCode() *Code {
	var b [6]byte
	rand.Read(b[:])
	return &Code{icons: IconsFrom(b[:])}
}

// Icons are the icons to show.
func (c *Code) Icons() Icons { return c.icons }

func entrySpake(s *Session, icons Icons, device bool) (*spake, error) {
	secret := make([]byte, len(icons))
	for i, n := range icons {
		if n < 0 || n >= len(IconNames) {
			return nil, fmt.Errorf("pair: no icon %d", n)
		}
		secret[i] = byte(n)
	}
	w, err := spakeSecret(secret, "snakey-pair icons")
	if err != nil {
		return nil, err
	}
	return newSpake(device, "device", "server", w, s.th)
}

func (s *Session) recvEntry() ([]byte, error) {
	m, err := s.Recv()
	if err != nil {
		return nil, err
	}
	// The other side has proven nothing yet: its words are not passed on.
	if m.Type != Entry {
		return nil, errStopped
	}
	return m.Proof, nil
}

// Enter is the device side: it proves that the person entered the icons
// the server shows, and checks that the server knows them too. Once it
// returns nil the link is proven, and the device sends its Match.
func (s *Session) Enter(icons Icons) error {
	if !s.Entering {
		return errors.New("pair: this server cannot take icons: compare them")
	}
	p, err := entrySpake(s, icons, true)
	if err != nil {
		return err
	}
	if err := s.Send(Message{Type: Entry, Proof: p.share}); err != nil {
		return err
	}
	share, err := s.recvEntry()
	if err != nil {
		return err
	}
	k, err := p.finish(share)
	if errors.Is(err, errZero) {
		return ErrWrongIcons // an honest server's share does not do that
	}
	if err != nil {
		return err
	}
	if err := s.Send(Message{Type: Entry, Proof: k.proofA}); err != nil {
		return err
	}
	m, err := s.Recv()
	if err != nil {
		return err
	}
	switch {
	case m.Type == NoMatch && m.Error == ErrCodeUsed.Error():
		return ErrCodeUsed
	case m.Type != Entry || !hmac.Equal(m.Proof, k.proofB):
		return ErrWrongIcons
	}
	return nil
}

// Check is the server side of Enter: it waits for the person to enter the
// icons on the device of s. nil, ErrWrongIcons and ErrGone (the icons
// were right, but the device never heard) use the code up; after another
// error it can still be entered.
func (c *Code) Check(s *Session) error {
	if !s.Entering {
		return errors.New("pair: this device cannot take icons: compare them")
	}
	share, err := s.recvEntry()
	if err != nil {
		return err
	}
	p, err := entrySpake(s, c.icons, false)
	if err != nil {
		return err
	}
	k, bad := p.finish(share)
	if bad != nil && !errors.Is(bad, errZero) {
		return bad // no point on the curve, whatever the icons are
	}
	// errZero says that the device knows the icons, or guessed them: it
	// must look like any other share until the guess is counted.
	if err := s.Send(Message{Type: Entry, Proof: p.share}); err != nil {
		return err
	}
	proof, err := s.recvEntry()
	if err != nil {
		return err
	}
	c.mu.Lock()
	used := c.used
	c.used = true
	c.mu.Unlock()
	if used {
		s.Send(Message{Type: NoMatch, Error: ErrCodeUsed.Error()})
		return ErrCodeUsed
	}
	if bad != nil || !hmac.Equal(proof, k.proofA) {
		s.Send(Message{Type: NoMatch, Error: ErrWrongIcons.Error()})
		return ErrWrongIcons
	}
	if s.Send(Message{Type: Entry, Proof: k.proofB}) != nil {
		return ErrGone
	}
	return nil
}
