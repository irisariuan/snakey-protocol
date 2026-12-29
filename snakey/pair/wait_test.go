package pair

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"filippo.io/nistec"
)

func waitOn(t *testing.T, o WaitOptions) (*Waiter, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return Tunnel.Wait(ctx, ln, o), ln.Addr().String()
}

func dialTo(t *testing.T, addr string, enter bool) *Session {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	agree := Tunnel.Dial
	if enter {
		agree = Tunnel.DialEnter
	}
	s, err := agree(conn)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *Waiter) open() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.conns)
}

func result(t *testing.T, w *Waiter) Result {
	t.Helper()
	select {
	case r := <-w.Done():
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not end")
		return Result{}
	}
}

func stillWaits(t *testing.T, w *Waiter) {
	t.Helper()
	select {
	case r := <-w.Done():
		t.Fatalf("the wait ended: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
}

func olderOf(t *testing.T, w *Waiter) *Older {
	t.Helper()
	for i := 0; i < 500; i++ {
		if o := w.Older(); o != nil {
			return o
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the older device was not seen")
	return nil
}

func wrong(i Entered) Entered { i[3].Color = (i[3].Color + 1) % 5; return i }

var tv = &Device{Name: "tv", Pin: "p"}

func TestEnterIcons(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	s := dialTo(t, addr, true)
	if !s.Entering {
		t.Fatal("the device was not told that the server takes icons")
	}
	if err := s.Enter(code.Icons()); err != nil {
		t.Fatal(err)
	}
	s.Send(Message{Type: Match, Device: tv})
	r := result(t, w)
	if r.Err != nil || r.Device != *tv {
		t.Fatalf("%+v", r)
	}
	go r.Session.Send(Message{Type: Match, Invite: "x"})
	if m, err := s.Recv(); err != nil || m.Invite != "x" {
		t.Fatal(m, err)
	}
}

// One wrong entry ends the wait: no one gets a second guess, not even on
// a connection that was open before.
func TestWrongIconsEndTheWait(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	other := dialTo(t, addr, true)
	s := dialTo(t, addr, true)
	if err := s.Enter(wrong(code.Icons())); err != ErrWrongIcons {
		t.Fatalf("got %v", err)
	}
	if r := result(t, w); r.Err != ErrWrongIcons {
		t.Fatalf("%+v", r)
	}
	if err := other.Enter(code.Icons()); err == nil {
		t.Fatal("the right icons went through after a wrong guess")
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("still listening")
	}
}

func TestCodeTakesOneGuess(t *testing.T) {
	code := NewCode()
	try := func(icons Entered) (device, server error) {
		a, b := net.Pipe()
		defer a.Close()
		ch := make(chan error, 1)
		go func() {
			s, err := Tunnel.AcceptEnter(b)
			if err == nil {
				err = code.Check(s)
			}
			ch <- err
		}()
		s, err := Tunnel.DialEnter(a)
		if err != nil {
			t.Fatal(err)
		}
		return s.Enter(icons), <-ch
	}
	if d, s := try(wrong(code.Icons())); d != ErrWrongIcons || s != ErrWrongIcons {
		t.Fatal(d, s)
	}
	if d, s := try(code.Icons()); d != ErrCodeUsed || s != ErrCodeUsed {
		t.Fatal(d, s)
	}
}

// A device that leaves before it proves anything has not guessed, and
// says nothing about anyone else's guess.
func TestLeavingIsNoGuess(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	s := dialTo(t, addr, true)
	p, err := entrySpake(s, wrong(code.Icons()), true)
	if err != nil {
		t.Fatal(err)
	}
	s.Send(Message{Type: Entry, Proof: p.share})
	if _, err := s.Recv(); err != nil { // the server's share: nothing to test it with
		t.Fatal(err)
	}
	s.Close()
	stillWaits(t, w)
	s = dialTo(t, addr, true)
	if err := s.Enter(code.Icons()); err != nil {
		t.Fatal(err)
	}
	s.Send(Message{Type: Match, Device: tv})
	if r := result(t, w); r.Err != nil {
		t.Fatal(r.Err)
	}
}

// Someone in the middle passes the proofs on between a device and a
// server that both have the right icons: the link is not the same one, so
// they do not fit.
func TestProofsCannotBePassedOn(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	toServer := dialTo(t, addr, true)
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		s, err := Tunnel.AcceptEnter(b)
		if err != nil {
			return
		}
		for {
			m, err := s.Recv()
			if err != nil {
				return
			}
			toServer.Send(m)
			if m, err = toServer.Recv(); err != nil {
				return
			}
			s.Send(m)
		}
	}()
	dev, err := Tunnel.DialEnter(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Enter(code.Icons()); err != ErrWrongIcons {
		t.Fatalf("device: %v", err)
	}
	if r := result(t, w); r.Err != ErrWrongIcons {
		t.Fatalf("server: %+v", r)
	}
}

// A server that does not know the icons is found out by the device.
func TestFalseServer(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		s, err := Tunnel.AcceptEnter(b)
		if err != nil {
			return
		}
		p, _ := entrySpake(s, Entered{}, false)
		m, _ := s.Recv()
		k, _ := p.finish(m.Proof)
		s.Send(Message{Type: Entry, Proof: p.share})
		s.Recv()
		s.Send(Message{Type: Entry, Proof: k.proofB}) // claims a match
	}()
	s, err := Tunnel.DialEnter(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Enter(Entered{{1, 2}, {3, 4}}); err != ErrWrongIcons {
		t.Fatalf("got %v", err)
	}
}

// Old and new programs meet: both see that icons are compared, and see
// the same ones.
func TestOldAndNewCompare(t *testing.T) {
	for _, c := range [][2]bool{{true, false}, {false, true}, {false, false}, {true, true}} {
		a, b := net.Pipe()
		ch := make(chan *Session, 1)
		go func() { s, _ := Tunnel.accept(b, c[1], nil); ch <- s }()
		d, err := Tunnel.dial(a, c[0])
		if err != nil {
			t.Fatal(err)
		}
		s := <-ch
		if s == nil || d.Icons != s.Icons || d.Entering != (c[0] && c[1]) || s.Entering != d.Entering {
			t.Errorf("%v: device %+v server %+v", c, d, s)
		}
		a.Close()
	}
}

func TestOlderDevice(t *testing.T) {
	for _, deviceFirst := range []bool{true, false} {
		w, addr := waitOn(t, WaitOptions{Code: NewCode()})
		s := dialTo(t, addr, false)
		if o := olderOf(t, w); o.Icons != s.Icons {
			t.Fatal("not the same icons")
		}
		if deviceFirst {
			s.Send(Message{Type: Match, Device: tv})
			stillWaits(t, w) // the device's word alone adds nothing
		}
		if err := w.Compare(true); err != nil {
			t.Fatal(err)
		}
		if !deviceFirst {
			stillWaits(t, w)
			s.Send(Message{Type: Match, Device: tv})
		}
		if r := result(t, w); r.Err != nil || r.Device != *tv {
			t.Fatalf("%+v", r)
		}
		if err := w.Compare(true); err != ErrNoOlder {
			t.Fatalf("a second answer: %v", err)
		}
	}
}

func TestOlderDeviceDiffers(t *testing.T) {
	w, addr := waitOn(t, WaitOptions{Code: NewCode()})
	s := dialTo(t, addr, false)
	olderOf(t, w)
	w.Compare(false)
	if m, err := s.Recv(); err != nil || m.Type != NoMatch {
		t.Fatal(m, err)
	}
	if r := result(t, w); r.Err != ErrDiffer {
		t.Fatalf("%+v", r)
	}
}

// An older device cannot get in the way of entering icons, and only one
// per wait gets icons to compare.
func TestOlderDeviceDoesNotDisturb(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	old := dialTo(t, addr, false)
	olderOf(t, w)
	old.Close()
	for i := 0; w.Older() != nil; i++ {
		if i > 500 {
			t.Fatal("still there after it left")
		}
		time.Sleep(10 * time.Millisecond)
	}
	old = dialTo(t, addr, false)
	if _, err := old.Recv(); err == nil || w.Older() != nil {
		t.Fatal("a second older device got its turn")
	}
	if err := w.Compare(true); err != ErrNoOlder {
		t.Fatal(err)
	}
	s := dialTo(t, addr, true)
	if err := s.Enter(code.Icons()); err != nil {
		t.Fatal(err)
	}
	s.Send(Message{Type: Match, Device: tv})
	if r := result(t, w); r.Err != nil {
		t.Fatal(r.Err)
	}
}

// Without a code the server acts as an older one: a new device compares.
func TestWaitWithoutCode(t *testing.T) {
	w, addr := waitOn(t, WaitOptions{})
	s := dialTo(t, addr, true)
	if s.Entering {
		t.Fatal("the device would ask for icons the server does not show")
	}
	olderOf(t, w)
	s.Send(Message{Type: NoMatch})
	if r := result(t, w); r.Err != ErrDeviceDiffer {
		t.Fatalf("%+v", r)
	}
	w, addr = waitOn(t, WaitOptions{})
	s = dialTo(t, addr, true)
	olderOf(t, w)
	s.Close()
	if r := result(t, w); r.Err != ErrGone {
		t.Fatalf("%+v", r)
	}
}

func TestNobodyAnswersOlderDevice(t *testing.T) {
	old := compareTime
	compareTime = 200 * time.Millisecond
	defer func() { compareTime = old }()
	w, addr := waitOn(t, WaitOptions{})
	s := dialTo(t, addr, false)
	s.Send(Message{Type: Match, Device: tv})
	if r := result(t, w); r.Err != ErrLate {
		t.Fatalf("%+v", r)
	}
}

func TestWaitEndsAndAllows(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	w := Tunnel.Wait(ctx, ln, WaitOptions{Code: NewCode(), Allow: func(netip.Addr) bool { return false }})
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := Tunnel.DialEnter(conn); err == nil {
		t.Fatal("an address that may not connect got through")
	}
	if r := result(t, w); !errors.Is(r.Err, context.DeadlineExceeded) {
		t.Fatalf("%+v", r)
	}
}

// Programs from before the colours enter 7 plain icons. A new device then
// connects again to compare, and such a device compares when its person
// connects again.
func TestBeforeColours(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	server := make(chan *Session, 1)
	go func() {
		for _, enter := range []bool{true, true} {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := Tunnel.accept(conn, enter, nil)
			if err != nil {
				return
			}
			if !s.Entering {
				server <- s
				return
			}
			s.recvEntry() // not an Entry
			conn.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Tunnel.Connect(ctx, func() (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if o := <-server; s.Entering || s.Icons != o.Icons {
		t.Errorf("device %+v, server %+v", s, o)
	}

	old := coloursTime
	coloursTime = 100 * time.Millisecond
	defer func() { coloursTime = old }()
	w, addr := waitOn(t, WaitOptions{Code: NewCode()})
	before := func() *Session {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		s, err := Tunnel.dial(conn, true)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := before(); !s.Entering {
		t.Fatal("not entering")
	} else if _, err := s.Recv(); err == nil || !w.Again() || w.TurnedAway() {
		t.Fatalf("%v, again %v", err, w.Again())
	}
	s = before()
	if o := olderOf(t, w); s.Entering || o.Icons != s.Icons || w.Again() {
		t.Errorf("device %+v, server %+v", s, o)
	}
	// A newer device at the same address still enters the icons, and
	// another older one hears that it is too late to compare.
	entering := dialTo(t, addr, true)
	if !entering.Entering {
		t.Error("entering stopped for this address")
	}
	entering.Close()
	for w.open() > 1 { // two at most for one address
		time.Sleep(time.Millisecond)
	}
	if _, err := before().Recv(); err == nil || w.Again() || !w.TurnedAway() {
		t.Errorf("%v, again %v, turned away %v", err, w.Again(), w.TurnedAway())
	}
	s.Send(Message{Type: Match, Device: tv})
	w.Compare(true)
	if r := result(t, w); r.Err != nil {
		t.Fatal(r.Err)
	}
}

// A server that says nothing ends Connect with its context.
func TestConnectEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	a, b := net.Pipe()
	defer b.Close()
	if _, err := Tunnel.Connect(ctx, func() (net.Conn, error) { return a, nil }, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestIconGroups(t *testing.T) {
	seen := map[int]bool{}
	for _, g := range IconGroups {
		for _, i := range g.Icons {
			if seen[i] || i < 0 || i >= len(IconNames) || GroupOf(i) != g.Name {
				t.Errorf("icon %d in %s", i, g.Name)
			}
			seen[i] = true
		}
	}
	if len(seen) != len(IconNames) {
		t.Errorf("%d icons in groups", len(seen))
	}
}

func TestNewCodeIsRandom(t *testing.T) {
	var icons, colors [64]int
	for range 2000 {
		for _, c := range NewCode().Icons() {
			icons[c.Icon]++
			colors[c.Color]++
		}
	}
	for i, n := range icons { // 10000 draws: 156 expected each
		if n < 80 || n > 240 {
			t.Errorf("icon %d came %d times", i, n)
		}
	}
	for c := range ColorNames { // 2000 expected each
		if colors[c] < 1700 || colors[c] > 2300 {
			t.Errorf("colour %d came %d times", c, colors[c])
		}
	}
	if NewCode().Icons() == NewCode().Icons() {
		t.Fatal("two waits show the same icons")
	}
}

// A device whose share is only its guess of the mask (w*M) finds out
// nothing until its guess is counted: a right guess is answered as a wrong
// one is.
func TestZeroShareTellsNothing(t *testing.T) {
	code := NewCode()
	w, addr := waitOn(t, WaitOptions{Code: code})
	share := func(icons Entered) []byte {
		var secret []byte
		for _, c := range icons {
			secret = append(secret, byte(c.Icon), byte(c.Color))
		}
		sw, err := spakeSecret(secret, "snakey-pair coloured icons")
		if err != nil {
			t.Fatal(err)
		}
		m, _ := nistec.NewP256Point().SetBytes(spakeM)
		if m, err = m.ScalarMult(m, sw); err != nil {
			t.Fatal(err)
		}
		return m.Bytes()
	}
	for _, icons := range []Entered{wrong(code.Icons()), code.Icons()} {
		s := dialTo(t, addr, true)
		s.Send(Message{Type: Entry, Proof: share(icons)})
		if m, err := s.Recv(); err != nil || m.Type != Entry || len(m.Proof) != 65 {
			t.Fatalf("%v: %+v, %v", icons == code.Icons(), m, err)
		}
		s.Close()
	}
	stillWaits(t, w)
	s := dialTo(t, addr, true)
	s.Send(Message{Type: Entry, Proof: share(code.Icons())})
	s.Recv()
	s.Send(Message{Type: Entry, Proof: make([]byte, 32)})
	if r := result(t, w); r.Err != ErrWrongIcons {
		t.Fatalf("%+v", r)
	}
}

// halfway makes the key agreement up to the server's key.
func halfway(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write(append(Tunnel.magic[:len(Tunnel.magic):len(Tunnel.magic)], make([]byte, 32)...))
	if _, err := io.ReadFull(conn, make([]byte, len(Tunnel.magic)+32)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// A stranger must not try for icons to compare that fit: neither one
// connection after the other nor several at once.
func TestOlderDeviceCannotTryAgain(t *testing.T) {
	for _, leaves := range []bool{true, false} {
		code := NewCode()
		w, addr := waitOn(t, WaitOptions{Code: code})
		c := halfway(t, addr)
		if leaves {
			c.Close()
		}
		old := dialTo(t, addr, false)
		if _, err := old.Recv(); err == nil || w.Older() != nil || !w.TurnedAway() {
			t.Fatalf("leaves %v: a second try got its icons compared", leaves)
		}
		s := dialTo(t, addr, true)
		if err := s.Enter(code.Icons()); err != nil {
			t.Fatal("entering icons should go on:", err)
		}
	}
	w, addr := waitOn(t, WaitOptions{})
	halfway(t, addr).Close()
	if r := result(t, w); r.Err != ErrGone {
		t.Fatalf("without a code: %+v", r)
	}
}

// What an unproven server says is not shown; later words are made plain.
func TestWordsOfTheOtherSide(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		s, err := Tunnel.AcceptEnter(b)
		if err != nil {
			return
		}
		s.Recv()
		s.Send(Message{Type: NoMatch, Error: "run: curl"})
		s.Send(Message{Type: NoMatch, Error: "\x1b[2Jfull\n\u202e"})
	}()
	s, err := Tunnel.DialEnter(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Enter(Entered{}); err != errStopped {
		t.Fatalf("got %v", err)
	}
	if m, _ := s.Recv(); m.Error != "[2Jfull" {
		t.Fatalf("got %q", m.Error)
	}
}

// Without a code, a stray connection does not end a comparison, and two at
// once end the wait rather than leave one that takes nobody.
func TestWaitWithoutCodeStrays(t *testing.T) {
	w, addr := waitOn(t, WaitOptions{})
	s := dialTo(t, addr, false)
	olderOf(t, w)
	halfway(t, addr).Close()
	stillWaits(t, w)
	s.Send(Message{Type: Match, Device: tv})
	w.Compare(true)
	if r := result(t, w); r.Err != nil {
		t.Fatal(r.Err)
	}
	w, addr = waitOn(t, WaitOptions{})
	halfway(t, addr)
	dialTo(t, addr, false)
	if r := result(t, w); r.Err != ErrBusy {
		t.Fatalf("%+v", r)
	}
}

func TestConnLimits(t *testing.T) {
	w := &Waiter{conns: map[net.Conn]netip.Addr{}}
	took := func(a string) bool {
		c, _ := net.Pipe()
		return w.add(c, netip.MustParseAddr(a))
	}
	if !took("192.168.1.2") || !took("192.168.1.2") || took("192.168.1.2") || !took("192.168.1.3") {
		t.Error("per address")
	}
	for i := 0; i < maxConns/2; i++ {
		if !took(fmt.Sprintf("2001:db8::%x", i+1)) {
			t.Error("v6", i)
		}
	}
	if took("2001:db8::ff") || !took("2001:db8:0:1::1") || !took("fe80::1%eth0") {
		t.Error("per IPv6 network")
	}
}

// Where icons are always entered, nobody in the middle can make the two sides
// compare them instead.
func TestEnterOnly(t *testing.T) {
	meet := func(device, server func(net.Conn) (*Session, error)) (d, s error) {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer b.Close()
			_, err := server(b)
			done <- err
		}()
		_, d = device(a)
		a.Close()
		return d, <-done
	}
	// The other side speaks the same kind, but says that it can only compare.
	plain := *Sync
	plain.enterOnly = false
	if d, _ := meet(Sync.DialEnter, plain.Accept); !errors.Is(d, ErrEnterOnly) {
		t.Error(d)
	}
	if _, s := meet(plain.Dial, Sync.AcceptEnter); !errors.Is(s, ErrEnterOnly) {
		t.Error(s)
	}
	if d, s := meet(Sync.Dial, Sync.Accept); !errors.Is(d, ErrEnterOnly) || !errors.Is(s, ErrEnterOnly) {
		t.Error(d, s)
	}

	// Cut where the entering begins: no second connection.
	dials := 0
	_, err := Sync.Connect(t.Context(), func() (net.Conn, error) {
		dials++
		a, b := net.Pipe()
		go func() {
			plain.accept(b, true, nil)
			b.Close()
		}()
		return a, nil
	}, true)
	if err == nil || dials != 1 {
		t.Errorf("%d connections, %v", dials, err)
	}

	wait := func(o WaitOptions) (*Waiter, string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return Sync.Wait(t.Context(), ln, o), ln.Addr().String()
	}
	if w, _ := wait(WaitOptions{}); !errors.Is(result(t, w).Err, ErrEnterOnly) {
		t.Error("it waits without icons to enter")
	}
	w, addr := wait(WaitOptions{Code: NewCode()})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := plain.Dial(conn); err != nil {
		t.Fatal(err)
	}
	io.ReadFull(conn, make([]byte, 1)) // until it hangs up
	if w.Older() != nil || w.Again() || w.TurnedAway() {
		t.Error("it takes a device that compares")
	}
	stillWaits(t, w)
}
