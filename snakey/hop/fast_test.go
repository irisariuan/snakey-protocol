package hop

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// TestTakeNew: only flows that begin while there is a direct session take
// it, and none changes its way.
func TestTakeNew(t *testing.T) {
	n := NewNext(Rule{}, nil, func([]byte) {})
	now := time.Now()
	n.nat.now = func() time.Time { return now }
	n.Direct(func(a netip.Addr) bool { return a != ip("8.8.8.8") })
	all := nets("0.0.0.0/0")
	direct := func(b []byte) bool { return len(n.TakeNew([][]byte{b})) == 0 }
	u := func(port uint16) []byte { return build(protoUDP, in4, peer4, udp(port, 53, "x"), false) }
	seg := func(port uint16, flags byte) []byte {
		return build(protoTCP, in4, peer4, tcp(port, 443, flags), false)
	}

	if direct(u(1)) || direct(seg(1, 2)) {
		t.Fatal("took a packet without a session")
	}
	l := &link{v4: true, mtu: 1280, q: make(chan []byte, 64), ctx: t.Context()}
	l.routes.Store(&all)
	n.nat.setOuter(ip(out4), netip.Addr{})
	n.link.Store(l)
	if direct(u(1)) || direct(seg(1, 0x10)) {
		t.Error("a flow from before changed its way")
	}
	if !direct(u(2)) || !direct(seg(2, 2)) || !direct(seg(2, 0x10)) || !direct(build(protoICMP, in4, peer4, echo(8, 3), false)) {
		t.Error("a new flow did not go direct")
	}
	if direct(build(protoUDP, in4, "8.8.8.8", udp(2, 53, "x"), false)) || direct(build(protoUDP, in6, peer6, udp(2, 53, "x"), false)) {
		t.Error("took what the direct session does not carry")
	}
	if len(l.q) != 4 {
		t.Errorf("%d packets went out", len(l.q))
	}
	// Parts follow the first one.
	one, two := split(u(4), 8)
	if !direct(one) || !direct(two) {
		t.Error("parts did not go together")
	}

	// The session is down for a moment: its flows wait, new ones do not.
	n.link.Store(nil)
	if !direct(seg(2, 0x10)) || !direct(u(2)) || direct(seg(5, 2)) || direct(u(5)) {
		t.Error("wrong way while the direct session is down")
	}
	n.link.Store(l)
	if !direct(seg(2, 0x10)) || direct(u(5)) || direct(seg(5, 0x10)) {
		t.Error("wrong way after it came back")
	}
	// Quiet for long enough, it counts as new.
	now = now.Add(udpIdle + time.Second)
	if !direct(u(5)) {
		t.Error("an old flow is remembered for ever")
	}
	// Gone for good.
	n.link.Store(nil)
	n.Forget()
	if direct(seg(2, 0x10)) || direct(u(2)) {
		t.Error("a flow is held back although its session is gone")
	}
}

type listDevice struct {
	tunnel.BatchDevice
	pkts [][]byte
}

func (d *listDevice) ReadBatch(bufs [][]byte, sizes []int) (n int, err error) {
	for n < min(len(bufs), len(d.pkts)) {
		sizes[n] = copy(bufs[n], d.pkts[n])
		n++
	}
	d.pkts = d.pkts[n:]
	return n, nil
}

func TestTakingDevice(t *testing.T) {
	n := NewNext(Rule{}, nil, func([]byte) {})
	n.Direct(func(a netip.Addr) bool { return a == ip(peer4) })
	all := nets("0.0.0.0/0")
	l := &link{v4: true, mtu: 1280, q: make(chan []byte, 64), ctx: t.Context()}
	l.routes.Store(&all)
	n.nat.setOuter(ip(out4), netip.Addr{})
	n.link.Store(l)
	d := &listDevice{}
	var want []string
	for i := range uint16(9) {
		dst := peer4
		if i > 2 && i%2 == 0 {
			dst = "9.9.9.9"
			want = append(want, string(build(protoUDP, in4, dst, udp(i, 53, string(make([]byte, i))), false)))
		}
		d.pkts = append(d.pkts, build(protoUDP, in4, dst, udp(i, 53, string(make([]byte, i))), false))
	}
	bufs, sizes := make([][]byte, 3), make([]int, 3)
	for i := range bufs {
		bufs[i] = make([]byte, 2000)
	}
	var got []string
	td := &TakingDevice{BatchDevice: d, Next: n}
	for {
		k, _ := td.ReadBatch(bufs, sizes)
		if k == 0 {
			break
		}
		for i := range k {
			got = append(got, string(bufs[i][:sizes[i]]))
		}
	}
	if len(got) != len(want) || len(l.q) != 6 {
		t.Fatalf("%d stay, %d taken", len(got), len(l.q))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("packet %d changed", i)
		}
	}
}
