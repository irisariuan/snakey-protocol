package pair

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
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
	a.Write(append(append([]byte{}, Tunnel.magic[:]...), make([]byte, 32)...))
	buf := make([]byte, len(Tunnel.magic)+32)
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

// The wire and the key labels of a tunnel pairing are what the devices
// and servers out there use; the other kinds share none of them.
func TestKinds(t *testing.T) {
	if Tunnel.magic != [5]byte{'S', 'N', 'K', 'P', 1} || Tunnel.label != "snakey-pair-v1" || Tunnel.service != "_snakey-pair._tcp.local." {
		t.Errorf("the tunnel kind changed: %+v", Tunnel)
	}
	type end struct {
		s   *Session
		err error
	}
	meet := func(device, server *Kind) (d, s end) {
		a, b := net.Pipe()
		done := make(chan end, 1)
		go func() {
			defer b.Close() // net.Pipe: a waiting other side must not hang
			accept := server.Accept
			if server.enterOnly {
				accept = server.AcceptEnter
			}
			ss, err := accept(b)
			done <- end{ss, err}
		}()
		dial := device.Dial
		if device.enterOnly {
			dial = device.DialEnter
		}
		ds, err := dial(a)
		a.Close()
		return end{ds, err}, <-done
	}
	for i, k := range kinds {
		if len(strings.Split(k.service, ".")[0]) > 16 { // RFC 6763: 15 and the _
			t.Errorf("the name %s is too long", k.service)
		}
		for j, o := range kinds {
			d, s := meet(k, o)
			switch {
			case i == j && (d.err != nil || s.err != nil || d.s.Icons != s.s.Icons):
				t.Errorf("%s: %v, %v", k.label, d.err, s.err)
			case i != j && (!errors.Is(d.err, ErrKind) || !errors.Is(s.err, ErrKind)):
				t.Errorf("%s with %s: %v, %v", k.label, o.label, d.err, s.err)
			case i != j && (k.label == o.label || k.service == o.service):
				t.Errorf("%+v and %+v share a name", k, o)
			}
		}
	}
}

// A control pairing's waiting computer is not in the list of snakey
// servers, nor the other way round.
func TestKindsAreListedApart(t *testing.T) {
	a := &Announcer{name: "Mac", port: 7445, host: "mac.local.", svc: Control.service, addrs: nil}
	ask := func(k *Kind) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(k.service), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
		q, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	if r, _ := a.answer(ask(Tunnel), true); r != nil {
		t.Error("answered a question for snakey servers")
	}
	r, _ := a.answer(ask(Control), true)
	from := netip.MustParseAddr("192.168.1.2")
	if got := Control.parseReply(r, from); len(got) != 1 || got[0].Name != "Mac" || got[0].Addr.Port() != 7445 {
		t.Errorf("listed as %+v", got)
	}
	if got := Tunnel.parseReply(r, from); len(got) != 0 {
		t.Errorf("among the snakey servers: %+v", got)
	}
}

func TestParseIcons(t *testing.T) {
	want := Entered{{6, 0}, {8, 3}, {43, 1}, {14, 4}, {8, 2}}
	for _, in := range []string{
		"Red Key · Blue Private Route · Yellow Pin · Purple Through · Green Private Route",
		"r key, b private, y pin, p thr, g priv",
		" RED KEY blue private route yel PIN. purple through green private",
	} {
		if got, err := ParseIcons(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "red key", "key red key red key red key red key red", "red p red p red p red p red p",
		strings.Repeat("red key ", 6), "red key red key red key red key red", "red key red key red key red key red shark"} {
		if _, err := ParseIcons(in); err == nil {
			t.Errorf("took %q", in)
		}
	}
	for i := range IconNames {
		c := ColorIcon{Icon: i, Color: i % len(ColorNames)}
		if got, err := ParseIcons(strings.Repeat(c.String()+" ", EntryCount)); err != nil || got != (Entered{c, c, c, c, c}) {
			t.Errorf("%s: %v, %v", c, got, err)
		}
	}
}
