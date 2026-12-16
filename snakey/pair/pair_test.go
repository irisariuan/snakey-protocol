package pair

import (
	"net"
	"testing"
)

func pairUp(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	type res struct {
		s   *Session
		err error
	}
	ch := make(chan res, 1)
	go func() { s, err := Accept(b); ch <- res{s, err} }()
	dev, err := Dial(a)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	return dev, r.s
}

func TestSameIconsAndMessages(t *testing.T) {
	dev, srv := pairUp(t)
	defer dev.Close()
	if dev.Icons != srv.Icons {
		t.Fatalf("icons differ: %v vs %v", dev.Icons, srv.Icons)
	}
	go dev.Send(Message{Type: Match, Device: &Device{Name: "tv", Pin: "p"}})
	m, err := srv.Recv()
	if err != nil || m.Type != Match || m.Device.Name != "tv" {
		t.Fatalf("server got %+v, %v", m, err)
	}
	go srv.Send(Message{Type: Match, Invite: "snakey-invite:x"})
	m, err = dev.Recv()
	if err != nil || m.Invite != "snakey-invite:x" {
		t.Fatalf("device got %+v, %v", m, err)
	}
	// Second message each way uses the next nonce.
	go dev.Send(Message{Type: NoMatch})
	if m, err := srv.Recv(); err != nil || m.Type != NoMatch {
		t.Fatalf("second message: %+v, %v", m, err)
	}
}

func TestFreshIconsEachTime(t *testing.T) {
	a, _ := pairUp(t)
	b, _ := pairUp(t)
	if a.Icons == b.Icons {
		t.Fatal("two pairings showed the same icons")
	}
}

// A relay in the middle that runs its own key agreement with each side
// gets different icons on the two screens.
func TestManInTheMiddleShowsDifferentIcons(t *testing.T) {
	for i := 0; i < 20; i++ {
		devConn, mitmA := net.Pipe()
		mitmB, srvConn := net.Pipe()
		type res struct {
			s   *Session
			err error
		}
		srvCh, mitmSrvCh, mitmDevCh := make(chan res, 1), make(chan res, 1), make(chan res, 1)
		go func() { s, err := Accept(srvConn); srvCh <- res{s, err} }()
		go func() { s, err := Dial(mitmB); mitmDevCh <- res{s, err} }()
		go func() { s, err := Accept(mitmA); mitmSrvCh <- res{s, err} }()
		dev, err := Dial(devConn)
		if err != nil {
			t.Fatal(err)
		}
		srv := <-srvCh
		<-mitmSrvCh
		<-mitmDevCh
		if srv.err != nil {
			t.Fatal(srv.err)
		}
		if dev.Icons == srv.s.Icons {
			t.Fatalf("round %d: the device and the server show the same icons through a relay", i)
		}
	}
}

func TestChangedDeviceKeyRefused(t *testing.T) {
	a, b := net.Pipe()
	errCh := make(chan error, 1)
	go func() { _, err := Accept(b); errCh <- err }()
	// A device that commits to one key and sends another.
	a.Write(append(append([]byte{}, magic...), make([]byte, 32)...))
	buf := make([]byte, len(magic)+32)
	if _, err := a.Read(buf); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 9
	a.Write(key)
	if err := <-errCh; err != ErrMismatch {
		t.Fatalf("got %v, want ErrMismatch", err)
	}
}

func TestChangedMessageRefused(t *testing.T) {
	dev, srv := pairUp(t)
	dev.send.count++ // as if a message was dropped or replayed
	go dev.Send(Message{Type: Match})
	if _, err := srv.Recv(); err == nil {
		t.Fatal("a message under the wrong nonce was taken")
	}
}

func TestIconsFrom(t *testing.T) {
	all := IconsFrom([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	for _, v := range all {
		if v != 63 {
			t.Fatalf("all ones: %v", all)
		}
	}
	// 000001 000010 000011 000100 000101 000110 000111 + 6 spare bits
	got := IconsFrom([]byte{0x04, 0x20, 0xc4, 0x14, 0x61, 0xc0})
	want := [IconCount]int{1, 2, 3, 4, 5, 6, 7}
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if IconName(0) != "Fork" || IconName(63) != "User" {
		t.Fatal("icon names")
	}
}

func TestEveryIconHasAPicture(t *testing.T) {
	for i := range IconNames {
		b, err := IconSVG(i)
		if err != nil || len(b) == 0 {
			t.Fatalf("icon %d: %v", i, err)
		}
	}
}
