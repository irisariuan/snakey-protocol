package pair

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"
)

// Entering the server's icons on the device. The server picks 5 random
// icons, each in one of 5 colours, and shows them before anyone connects
// (NewCode). The device runs the key agreement, asks the person for the
// icons, and the two sides prove to each other that they know the same
// ones with SPAKE2 (spake2.go), over the link and tied to it by th:
//
//	device -> server  Colours
//	server -> device  Colours
//	(the person enters the icons)
//	device -> server  Entry pA
//	server -> device  Entry pB
//	device -> server  Entry proof A
//	server -> device  Entry proof B, or NoMatch
//
// Nobody confirms on the server: only a device whose person sees the
// server's screen can send proof A. Someone in the middle has a different
// th with each side, so the proofs cannot be passed on. A connection that
// stops before proof A has learnt nothing: up to there the server has
// not used its share. Proof A is the one thing that
// tests a guess at the server, and a Code takes a single one, right or
// wrong: a stranger's chance per wait is 1 in 320^5 (about 3.4 trillion,
// 2^41.6). A false server likewise tests one guess for each time
// the person enters the icons.
//
// The Colours messages tell apart programs from before the colours, which
// enter 7 plain icons and set the same bit in their keys. Such a server
// closes the link when it gets one, and the device then connects again to
// compare icons (Connect). Such a device sends none, but waits for its
// person: the server gives up on it after coloursTime, and lets it compare
// when it connects again (Waiter).

// coloursTime is how long the server waits for the device's Colours,
// which comes right after its key (tests change it).
var coloursTime = 5 * time.Second

// ErrOlderServer is returned by DialEnter when the server closed the link
// at the first Colours message, as one does that does not know them (a
// connection cut just then looks the same): Dial it again, without
// entering.
var ErrOlderServer = errors.New("pair: the server has an older version, or the connection was cut")

// ErrOlderDevice is returned by AcceptEnter when the device does not know
// the colours, and asks its person for icons that no server shows.
var ErrOlderDevice = errors.New("pair: the device has an older version")

// ErrWrongIcons is returned when the icons entered on the device and those
// of the server differ: a mistake, or a side that does not know them.
var ErrWrongIcons = errors.New("pair: these are not the server's icons")

// ErrCodeUsed is returned when a Code has already been tried.
var ErrCodeUsed = errors.New("pair: the icons were already tried; the server needs new ones")

var errStopped = errors.New("pair: the other side stopped the pairing")

// Code is the icons a server shows for one wait.
type Code struct {
	icons Entered
	mu    sync.Mutex
	used  bool
}

// NewCode picks icons at random.
func NewCode() *Code {
	c := &Code{}
	for i := range c.icons {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(IconNames)*len(ColorNames)))) // never fails
		c.icons[i] = ColorIcon{Icon: int(n.Int64()) % len(IconNames), Color: int(n.Int64()) / len(IconNames)}
	}
	return c
}

// Icons are the icons to show.
func (c *Code) Icons() Entered { return c.icons }

func entrySpake(s *Session, icons Entered, device bool) (*spake, error) {
	secret := make([]byte, 0, 2*len(icons))
	for _, c := range icons {
		if c.Icon < 0 || c.Icon >= len(IconNames) || c.Color < 0 || c.Color >= len(ColorNames) {
			return nil, fmt.Errorf("pair: no icon %d in colour %d", c.Icon, c.Color)
		}
		secret = append(secret, byte(c.Icon), byte(c.Color))
	}
	w, err := spakeSecret(secret, "snakey-pair coloured icons")
	if err != nil {
		return nil, err
	}
	return newSpake(device, "device", "server", w, s.th)
}

// colours tells the other side that this one knows the colours, and
// checks that it does too.
func (s *Session) colours(device bool) error {
	if device {
		if err := s.Send(Message{Type: Colours}); err != nil {
			return ErrOlderServer
		}
	}
	m, err := s.Recv()
	late := errors.Is(err, os.ErrDeadlineExceeded)
	switch {
	case device && late:
		return err // an older server closes the link
	case device && (err != nil || m.Type != Colours):
		return ErrOlderServer
	case device:
		return nil
	case late || err == nil && m.Type != Colours:
		return ErrOlderDevice
	case err != nil:
		return err
	}
	return s.Send(Message{Type: Colours})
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
func (s *Session) Enter(icons Entered) error {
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
	if err := checkShare(share); err != nil {
		return err
	}
	p, err := entrySpake(s, c.icons, false)
	if err != nil {
		return err
	}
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
	// Only now that the guess counts is its share used: what comes out of
	// it, and how long that takes, depends on whether it is right.
	k, err := p.finish(share)
	if err != nil || !hmac.Equal(proof, k.proofA) {
		s.Send(Message{Type: NoMatch, Error: ErrWrongIcons.Error()})
		return ErrWrongIcons
	}
	if s.Send(Message{Type: Entry, Proof: k.proofB}) != nil {
		return ErrGone
	}
	return nil
}
