package cdn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

var (
	gateway    = netip.MustParseAddr("10.99.0.1")
	clientAddr = netip.MustParseAddr("10.99.0.2")
	lanHost    = netip.MustParseAddr("192.168.50.7")
)

const secretPath = "/a-long-random-path"

// tap is a stand-in for the CDN: it sits where the outer TLS ends and
// records every byte that passes in both directions.
type tap struct {
	mu   sync.Mutex
	seen bytes.Buffer
}

func (t *tap) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&tapWriter{ResponseWriter: w, t: t}, r)
	})
}

type tapWriter struct {
	http.ResponseWriter
	t *tap
}

func (w *tapWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &tapConn{Conn: c, t: w.t}, rw, nil
}

type tapConn struct {
	net.Conn
	t *tap
}

func (c *tapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.t.mu.Lock()
	c.t.seen.Write(b[:n])
	c.t.mu.Unlock()
	return n, err
}

func (c *tapConn) Write(b []byte) (int, error) {
	c.t.mu.Lock()
	c.t.seen.Write(b)
	c.t.mu.Unlock()
	return c.Conn.Write(b)
}

type world struct {
	url       string
	srvDev    *testkit.Device
	serverPin string
	clientID  tls.Certificate
	router    *tunnel.Router
	tap       *tap
}

func newWorld(t *testing.T, policy shape.Policy) *world {
	t.Helper()
	return newWorldOn(t, policy, nil)
}

// newWorldOn is newWorld with the server's device wrapped by wrap (nil
// leaves it as it is).
func newWorldOn(t *testing.T, policy shape.Policy, wrap func(*testkit.Device) tunnel.Device) *world {
	t.Helper()
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	dev := testkit.NewDevice(4096)
	var rdev tunnel.Device = dev
	if wrap != nil {
		rdev = wrap(dev)
	}
	router := tunnel.NewRouter(rdev, nil)
	go router.Run()
	ep := &tunnel.Endpoint{
		Identity: serverID,
		Allow:    allow,
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(clientAddr, 32)},
				Routes:    []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
				DNS:       []netip.Addr{gateway},
			}, true
		},
		Gateways: []netip.Addr{gateway},
		Shape:    policy,
		Serve:    router.Serve,
	}
	tp := &tap{}
	hs := httptest.NewServer(tp.wrap(Handler(secretPath, ep)))
	t.Cleanup(func() { hs.Close(); dev.Close() })
	return &world{
		url:    "ws" + strings.TrimPrefix(hs.URL, "http") + secretPath,
		srvDev: dev, serverPin: serverPin, clientID: clientID, router: router, tap: tp,
	}
}

func (w *world) dial(t *testing.T, policy shape.Policy) tunnel.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Dial(ctx, Target{URL: w.url}, &tunnel.Dialer{Identity: w.clientID, ServerPin: w.serverPin, Shape: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func recv(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no packet arrived")
		return nil
	}
}

func TestWSCarriesPacketsBothWays(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		w := newWorld(t, policy)
		s := w.dial(t, policy)
		p := s.Params()
		if len(p.Addresses) != 1 || p.Addresses[0].Addr() != clientAddr || p.MTU != tunnel.DefaultMTU ||
			len(p.Routes) != 1 || len(p.DNS) != 1 || len(p.Gateways) != 1 || p.Gateways[0] != gateway {
			t.Fatalf("params = %+v", p)
		}
		cliDev := testkit.NewDevice(4096)
		go tunnel.Pump(context.Background(), cliDev, s)
		defer cliDev.Close()

		marker := []byte("PLAINTEXT-MARKER-THE-CDN-MUST-NOT-SEE")
		for i := range 100 {
			size := 64 + i*12
			if i%10 == 0 {
				size = tunnel.DefaultMTU
			}
			up := testkit.UDP4(clientAddr, lanHost, size, uint32(i+1))
			copy(up[32:], marker)
			cliDev.In <- up
			got := recv(t, w.srvDev.Out)
			if !bytes.Equal(got, up) {
				t.Fatalf("up packet %d changed in transit", i)
			}
			down := testkit.UDP4(lanHost, clientAddr, size, uint32(i+1000))
			copy(down[32:], marker)
			w.srvDev.In <- down
			got = recv(t, cliDev.Out)
			if !bytes.Equal(got, down) {
				t.Fatalf("down packet %d changed in transit", i)
			}
		}
		// What the CDN's position saw must not contain the payload.
		w.tap.mu.Lock()
		seen := w.tap.seen.Bytes()
		w.tap.mu.Unlock()
		if len(seen) < 100*64 {
			t.Fatalf("the tap saw only %d bytes; it is not in the path", len(seen))
		}
		if bytes.Contains(seen, marker) {
			t.Fatal("the middle of the path could read tunnelled data")
		}
	}
}

func TestWSRefusesSpoofedSource(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	s.WritePacket(testkit.UDP4(netip.MustParseAddr("10.99.0.77"), lanHost, 200, 1))
	s.WritePacket(testkit.UDP4(clientAddr, lanHost, 200, 2))
	if got := recv(t, w.srvDev.Out); testkit.Tag(got) != 2 {
		t.Fatalf("spoofed packet was forwarded (tag %d)", testkit.Tag(got))
	}
}

func TestWSTellsStrangersNothing(t *testing.T) {
	w := newWorld(t, shape.Off)
	base := "http" + strings.TrimPrefix(strings.TrimSuffix(w.url, secretPath), "ws")

	// Reference: what the same server says for a path that does not exist.
	want := get(t, base+"/nothing-here")
	for _, u := range []string{base + "/", base + secretPath, base + secretPath + "/", base + "/.well-known/masque/ip/*/*/"} {
		if got := get(t, u); got != want {
			t.Fatalf("%s answered differently from a missing page:\n%s\nvs\n%s", u, got, want)
		}
	}

	// A stranger who knows the path gets a WebSocket but no data: the
	// server waits for a TLS handshake and sends nothing first.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, w.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 500*time.Millisecond)
	if _, data, err := ws.Read(rctx); err == nil {
		t.Fatalf("the server spoke first: %d bytes", len(data))
	}
	rcancel()
	ws.CloseNow()

	// Sending something that is not a TLS handshake gets the connection
	// closed, with no snakey data.
	ws, _, err = websocket.Dial(ctx, w.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.Write(ctx, websocket.MessageBinary, []byte("hello, what are you?"))
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		// A TLS alert record (type 21) is all a non-TLS peer may get.
		if len(data) == 0 || data[0] != 21 {
			t.Fatalf("unexpected data for a stranger: %x", data)
		}
	}
	ws.CloseNow()

	// A device with a key the server does not list.
	strangerID, _ := testkit.Identity(t, "stranger")
	if _, err := Dial(ctx, Target{URL: w.url}, &tunnel.Dialer{Identity: strangerID, ServerPin: w.serverPin}); err == nil {
		t.Fatal("unknown device got a session")
	}
	// A client that expects another server key.
	_, otherPin := testkit.Identity(t, "other")
	if _, err := Dial(ctx, Target{URL: w.url}, &tunnel.Dialer{Identity: w.clientID, ServerPin: otherPin}); err == nil {
		t.Fatal("client accepted a server with the wrong key")
	}
	if w.router.Sessions() != 0 {
		t.Fatal("a refused peer left a session behind")
	}
}

func get(t *testing.T, u string) string {
	t.Helper()
	rsp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer rsp.Body.Close()
	body, _ := io.ReadAll(rsp.Body)
	rsp.Header.Del("Date")
	var b strings.Builder
	b.WriteString(rsp.Status + "\n")
	rsp.Header.Write(&b)
	b.Write(body)
	return b.String()
}

func TestPaddingHidesEarlySizes(t *testing.T) {
	// Early frames of the same packet size must not all have the same
	// length on the wire; later frames are sent as they are.
	p := shape.Default
	sizes := map[int]bool{}
	for range 200 {
		sizes[p.PadLen(100, tunnel.DefaultMTU+p.MaxPad)] = true
	}
	if len(sizes) < 50 {
		t.Fatalf("only %d different padding lengths in 200 draws", len(sizes))
	}
	buf, err := appendFrame(nil, framePadded, []byte("packet"), 37)
	if err != nil {
		t.Fatal(err)
	}
	if len(buf) != frameHeader+2+6+37 {
		t.Fatalf("padded frame is %d bytes", len(buf))
	}
	typ, body, err := readFrame(bytes.NewReader(buf), make([]byte, maxFrameBody))
	if err != nil || typ != framePadded || string(body) != "packet" {
		t.Fatalf("padded frame did not round-trip: %v %d %q", err, typ, body)
	}
	if !p.Active(0) || p.Active(uint64(p.Packets)) {
		t.Fatal("the policy does not stop after the first packets")
	}
}

func TestMalformedFrames(t *testing.T) {
	for _, raw := range [][]byte{
		{framePadded, 0, 1, 0},       // too short for the inner length
		{framePadded, 0, 3, 0, 9, 1}, // inner length beyond the body
		{framePacket, 0, 5, 1, 2},    // truncated
	} {
		if _, _, err := readFrame(bytes.NewReader(raw), make([]byte, 64)); err == nil {
			t.Fatalf("frame %x was accepted", raw)
		}
	}
	if _, _, err := readFrame(bytes.NewReader([]byte{framePacket, 0, 100}), make([]byte, 64)); err == nil {
		t.Fatal("an oversized frame was accepted")
	}
}

// batchSizes is a batch device that notes the size of each batch written
// to it.
type batchSizes struct {
	testkit.BatchDevice
	mu    sync.Mutex
	sizes []int
}

func (d *batchSizes) WriteBatch(pkts [][]byte) error {
	d.mu.Lock()
	d.sizes = append(d.sizes, len(pkts))
	d.mu.Unlock()
	return d.BatchDevice.WriteBatch(pkts)
}

func (d *batchSizes) largest() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, s := range d.sizes {
		n = max(n, s)
	}
	return n
}

// Batches arrive whole, in order and unchanged, in both directions, with
// and without the shaped start; the receiver takes several packets per
// read, and the middle of the path still sees no tunnelled data.
func TestWSBatches(t *testing.T) {
	for _, policy := range []shape.Policy{shape.Off, shape.Default} {
		var srv *batchSizes
		w := newWorldOn(t, policy, func(d *testkit.Device) tunnel.Device {
			srv = &batchSizes{BatchDevice: testkit.BatchDevice{Device: d}}
			return srv
		})
		s := w.dial(t, policy)
		bs, ok := s.(tunnel.BatchSession)
		if !ok {
			t.Fatal("the session does not take batches")
		}
		marker := []byte("PLAINTEXT-MARKER-THE-CDN-MUST-NOT-SEE")
		const total = 600
		mk := func(from, to netip.Addr, i int) []byte {
			size := 64 + (i*37)%(tunnel.DefaultMTU-64)
			if i%3 == 0 {
				size = tunnel.DefaultMTU
			}
			p := testkit.UDP4(from, to, size, uint32(i+1))
			copy(p[32:], marker)
			return p
		}

		// Up: batches of many sizes, among them one larger than a
		// write takes at once and one with packets the session must
		// skip.
		var want [][]byte
		for i := 0; i < total; {
			n := min(1+i%97, total-i)
			batch := make([][]byte, 0, n+2)
			for range n {
				p := mk(clientAddr, lanHost, i)
				want = append(want, p)
				batch = append(batch, bytes.Clone(p))
				i++
			}
			batch = append(batch, nil, make([]byte, tunnel.DefaultMTU+1))
			if err := bs.WritePackets(batch); err != nil {
				t.Fatal(err)
			}
		}
		for i, p := range want {
			if got := recv(t, w.srvDev.Out); !bytes.Equal(got, p) {
				t.Fatalf("up packet %d changed in transit or came out of order (tag %d)", i, testkit.Tag(got))
			}
		}
		if n := srv.largest(); n < 2 {
			t.Fatalf("the server read at most %d packet per call", n)
		}

		// Down: the router sends what queued up as batches; the
		// client reads them as batches. The sender never runs more
		// than 256 packets ahead of the reader: the router drops
		// what does not fit a session's queue (tunnel.QueueLen).
		want = want[:0]
		for i := range total {
			want = append(want, mk(lanHost, clientAddr, i))
		}
		stuck := time.AfterFunc(20*time.Second, func() { s.Close() })
		defer stuck.Stop()
		type result struct {
			largest int
			err     error
		}
		done := make(chan result, 1)
		var read atomic.Int64
		go func() {
			bufs, sizes := make([][]byte, 64), make([]int, 64)
			for i := range bufs {
				bufs[i] = make([]byte, tunnel.MaxMTU)
			}
			got, largest := 0, 0
			for got < total {
				n, err := bs.ReadPackets(bufs, sizes)
				if err != nil {
					done <- result{err: fmt.Errorf("after %d packets: %w", got, err)}
					return
				}
				read.Add(int64(n))
				largest = max(largest, n)
				for k := range n {
					if !bytes.Equal(bufs[k][:sizes[k]], want[got]) {
						done <- result{err: fmt.Errorf("down packet %d changed in transit or came out of order", got)}
						return
					}
					got++
				}
			}
			done <- result{largest: largest}
		}()
		for i, p := range want {
			for int64(i)-read.Load() >= 256 && !t.Failed() {
				select {
				case r := <-done:
					t.Fatal(r.err)
				case <-time.After(time.Millisecond):
				}
			}
			w.srvDev.In <- p
		}
		r := <-done
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.largest < 2 {
			t.Fatalf("the client read at most %d packet per call", r.largest)
		}

		w.tap.mu.Lock()
		seen := w.tap.seen.Bytes()
		w.tap.mu.Unlock()
		if bytes.Contains(seen, marker) {
			t.Fatal("the middle of the path could read tunnelled data")
		}
	}
}

// Packets sent one at a time arrive one at a time: a batch read returns
// the one packet that is there and does not wait for more.
func TestWSBatchReadDoesNotWait(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	bs := s.(tunnel.BatchSession)
	for i := range 50 {
		if _, err := s.WritePacket(testkit.UDP4(clientAddr, lanHost, 300, uint32(i+1))); err != nil {
			t.Fatal(err)
		}
		if got := recv(t, w.srvDev.Out); testkit.Tag(got) != uint32(i+1) {
			t.Fatalf("packet %d: tag %d", i, testkit.Tag(got))
		}
	}
	bufs, sizes := [][]byte{make([]byte, tunnel.MaxMTU), make([]byte, tunnel.MaxMTU)}, make([]int, 2)
	for i := range 50 {
		w.srvDev.In <- testkit.UDP4(lanHost, clientAddr, 300, uint32(i+1))
		n, err := bs.ReadPackets(bufs, sizes)
		if err != nil || n != 1 || testkit.Tag(bufs[0][:sizes[0]]) != uint32(i+1) {
			t.Fatalf("packet %d: n=%d err=%v", i, n, err)
		}
	}
}

// The very first packets of a session are one TLS record each, also
// at full size with the most padding, from either end: nothing has
// been written to the inner session before them (a server that takes
// no updates gets no notice first). Go's TLS would cut the first
// record at about 1.2 KiB.
func TestWSFirstPacketsAreOneRecordEach(t *testing.T) {
	policy := shape.Default
	s, rec, frames := writerAndOldReader(t, policy)
	const total = 12
	for i := range total {
		if _, err := s.WritePacket(testkit.UDP4(clientAddr, lanHost, tunnel.DefaultMTU, uint32(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	for i := range total {
		select {
		case f := <-frames:
			if f.typ != framePadded || len(f.body) != tunnel.DefaultMTU || testkit.Tag(f.body) != uint32(i+1) {
				t.Fatalf("frame %d: type %d, %d bytes, tag %d", i, f.typ, len(f.body), testkit.Tag(f.body))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("frame %d did not arrive", i)
		}
	}
	rec.mu.Lock()
	sizes := append([]int(nil), rec.sizes...)
	rec.mu.Unlock()
	if len(sizes) != total {
		t.Fatalf("%d packets left as %d TLS records: %v", total, len(sizes), sizes)
	}
	const recordOverhead = 5 + 1 + 16
	lo := recordOverhead + frameHeader + 2 + tunnel.DefaultMTU
	for i, n := range sizes {
		if n < lo || n > lo+policy.MaxPad {
			t.Fatalf("record %d is %d bytes: not one padded packet (%d to %d)", i, n, lo, lo+policy.MaxPad)
		}
	}
}

// The server's configuration cuts nothing either: its first write of
// 4 KiB is one record.
func TestWSServerWritesOneRecordPerWrite(t *testing.T) {
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conf, err := clientInner(&tunnel.Dialer{Identity: clientID, ServerPin: serverPin}, "snakey")
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(a, conf)
	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 8192)
		n, _ := io.ReadFull(client, buf[:4096])
		got <- n
	}()
	rec := &writeSizes{Conn: b}
	server := tls.Server(rec, serverInner(&tunnel.Endpoint{Identity: serverID, Allow: allow}))
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	rec.on = true
	rec.mu.Unlock()
	if _, err := server.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	if n := <-got; n != 4096 {
		t.Fatalf("the client read %d bytes", n)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.sizes) != 1 || rec.sizes[0] != 4096+5+1+16 {
		t.Fatalf("one write of 4096 bytes left as records of %v bytes", rec.sizes)
	}
}

// writeSizes notes the size of every write to a connection once on is
// set: under a tls.Conn that is one TLS record per write.
type writeSizes struct {
	net.Conn
	mu    sync.Mutex
	on    bool
	sizes []int
}

func (c *writeSizes) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.on {
		c.sizes = append(c.sizes, len(b))
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// oldFrame is what a reader from before batches gets from the stream.
type oldFrame struct {
	typ  byte
	body []byte
}

// writerAndOldReader returns a session that writes into an inner TLS
// stream, the sizes of the TLS records it writes, and the frames a peer
// reads from that stream the way every version before batches does: one
// readFrame after another, straight from the TLS connection.
func writerAndOldReader(t *testing.T, policy shape.Policy) (*session, *writeSizes, <-chan oldFrame) {
	t.Helper()
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	frames := make(chan oldFrame, 1024)
	go func() {
		defer close(frames)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := tls.Server(c, serverInner(&tunnel.Endpoint{Identity: serverID, Allow: allow}))
		buf := make([]byte, maxFrameBody)
		for {
			typ, body, err := readFrame(tc, buf)
			if err != nil {
				return
			}
			frames <- oldFrame{typ, bytes.Clone(body)}
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conf, err := clientInner(&tunnel.Dialer{Identity: clientID, ServerPin: serverPin}, "snakey")
	if err != nil {
		t.Fatal(err)
	}
	rec := &writeSizes{Conn: c}
	tc := tls.Client(rec, conf)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	rec.on = true
	rec.mu.Unlock()
	s := newSession(tc, tunnel.Params{MTU: tunnel.DefaultMTU}, "test", policy, nil)
	t.Cleanup(func() { s.Close() })
	return s, rec, frames
}

// The shaped start of a session survives batches: each of the first
// packets is its own padded TLS record, however the packets are handed
// over, and only the packets after them are joined. A reader from before
// batches reads all of it.
func TestWSBatchKeepsShapedStart(t *testing.T) {
	policy := shape.Policy{Packets: 10, MaxPad: 300}
	s, rec, frames := writerAndOldReader(t, policy)
	const size, total = 300, 64
	var want [][]byte
	for i := range total {
		want = append(want, testkit.UDP4(clientAddr, lanHost, size, uint32(i+1)))
	}
	clone := func(pkts [][]byte) [][]byte {
		out := make([][]byte, len(pkts))
		for i, p := range pkts {
			out[i] = bytes.Clone(p)
		}
		return out
	}
	// Four packets one by one, then two batches: the shaped start
	// ends in the middle of the first batch.
	for _, p := range want[:4] {
		if _, err := s.WritePacket(bytes.Clone(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WritePackets(clone(want[4:20])); err != nil {
		t.Fatal(err)
	}
	if err := s.WritePackets(clone(want[20:])); err != nil {
		t.Fatal(err)
	}
	for i, p := range want {
		var f oldFrame
		select {
		case f = <-frames:
		case <-time.After(5 * time.Second):
			t.Fatalf("frame %d did not arrive", i)
		}
		wantTyp := byte(framePacket)
		if i < policy.Packets {
			wantTyp = framePadded
		}
		if f.typ != wantTyp || !bytes.Equal(f.body, p) {
			t.Fatalf("frame %d: type %d (want %d), packet intact: %v", i, f.typ, wantTyp, bytes.Equal(f.body, p))
		}
	}
	rec.mu.Lock()
	sizes := append([]int(nil), rec.sizes...)
	rec.mu.Unlock()
	// A TLS 1.3 record adds a 5-byte header, one type byte and a
	// 16-byte tag (RFC 8446 section 5.2) to what it carries.
	const recordOverhead = 5 + 1 + 16
	lo := recordOverhead + frameHeader + 2 + size
	if len(sizes) < policy.Packets {
		t.Fatalf("only %d records for %d shaped packets", len(sizes), policy.Packets)
	}
	seen := map[int]bool{}
	for i, n := range sizes[:policy.Packets] {
		if n < lo || n > lo+policy.MaxPad {
			t.Fatalf("record %d is %d bytes: not one padded packet (%d to %d)", i, n, lo, lo+policy.MaxPad)
		}
		seen[n] = true
	}
	if len(seen) < 3 {
		t.Fatalf("the %d shaped records have only %d different sizes", policy.Packets, len(seen))
	}
	// The rest was joined: fewer records than packets, none longer
	// than a TLS record may be.
	rest := sizes[policy.Packets:]
	if len(rest) == 0 || len(rest) >= total-policy.Packets {
		t.Fatalf("%d records for the %d packets after the shaped start", len(rest), total-policy.Packets)
	}
	for _, n := range rest {
		if n > recordOverhead+16384 {
			t.Fatalf("a record of %d bytes", n)
		}
	}
}

// rawWriterAndSession returns the writing end of an inner TLS stream and
// a session that reads the other end, so a test can put any bytes in
// front of the session's reader.
func rawWriterAndSession(t *testing.T) (*tls.Conn, *session) {
	t.Helper()
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *tls.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		tc := tls.Server(c, auth.ServerTLS(serverID, allow, ALPN))
		if tc.Handshake() != nil {
			c.Close()
			close(accepted)
			return
		}
		accepted <- tc
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conf, err := auth.ClientTLS(clientID, serverPin, "snakey", ALPN)
	if err != nil {
		t.Fatal(err)
	}
	// Each write is one TLS record from the start, so a test decides
	// what one read of the session gets.
	conf.DynamicRecordSizingDisabled = true
	w := tls.Client(c, conf)
	if err := w.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	tc := <-accepted
	if tc == nil {
		t.Fatal("the reading end did not come up")
	}
	s := newSession(tc, tunnel.Params{MTU: tunnel.DefaultMTU}, "test", shape.Off, nil)
	t.Cleanup(func() { s.Close() })
	return w, s
}

// A batch read takes frames straight from the read buffer. Frames that
// carry no packet for the tunnel (empty, larger than the MTU, unknown
// type) are skipped there exactly as on the slow path, the packets
// around them arrive whole and in order, and a malformed frame ends the
// session after the good packets before it were handed over.
func TestWSBatchReadSkipsAndFails(t *testing.T) {
	w, s := rawWriterAndSession(t)
	frame := func(typ byte, body []byte, pad int) []byte {
		b, err := appendFrame(nil, typ, body, pad)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	p1 := testkit.UDP4(clientAddr, lanHost, 200, 1)
	p2 := testkit.UDP4(clientAddr, lanHost, 700, 2)
	p3 := testkit.UDP4(clientAddr, lanHost, 90, 3)
	var stream []byte
	stream = append(stream, frame(framePacket, p1, 0)...)
	stream = append(stream, frame(framePacket, make([]byte, tunnel.DefaultMTU+1), 0)...) // larger than the MTU
	stream = append(stream, frame(framePacket, nil, 0)...)                               // empty
	stream = append(stream, frame(framePadded, p2, 40)...)
	stream = append(stream, frame(framePadded, nil, 7)...) // padding alone
	stream = append(stream, frame(0x7f, []byte("from a newer peer"), 0)...)
	stream = append(stream, frame(frameKeepalive, nil, 0)...)
	stream = append(stream, frame(framePacket, p3, 0)...)
	stream = append(stream, framePadded, 0, 3, 0, 9, 1) // inner length beyond the body
	stream = append(stream, frame(framePacket, p1, 0)...)
	if len(stream) > readBuffer/2 {
		t.Fatalf("the test stream of %d bytes may not arrive in one read", len(stream))
	}
	// One write is one TLS record here, so the first read puts all of
	// it in the read buffer.
	if _, err := w.Write(stream); err != nil {
		t.Fatal(err)
	}
	bufs, sizes := make([][]byte, 8), make([]int, 8)
	for i := range bufs {
		bufs[i] = make([]byte, tunnel.MaxMTU)
	}
	// The first call hands over every good packet, all but the first
	// straight from the read buffer; the error comes with the next.
	n, err := s.ReadPackets(bufs, sizes)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for i := range n {
		got = append(got, bytes.Clone(bufs[i][:sizes[i]]))
	}
	want := [][]byte{p1, p2, p3}
	if len(got) != len(want) {
		t.Fatalf("got %d packets in the first read, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("packet %d differs: %d bytes, want %d", i, len(got[i]), len(want[i]))
		}
	}
	// The error stays: nothing after the malformed frame is read.
	for range 2 {
		if n, err := s.ReadPackets(bufs, sizes); n != 0 || !errors.Is(err, errFrame) {
			t.Fatalf("after the malformed frame: n=%d err=%v", n, err)
		}
	}
}

// A frame too large for the read buffer is read the slow way and does
// not disturb the frames around it.
func TestWSBatchReadLargeFrame(t *testing.T) {
	w, s := rawWriterAndSession(t)
	p1 := testkit.UDP4(clientAddr, lanHost, 300, 1)
	p2 := testkit.UDP4(clientAddr, lanHost, 400, 2)
	var stream []byte
	stream, _ = appendFrame(stream, framePacket, p1, 0)
	stream, _ = appendFrame(stream, 0x7f, make([]byte, readBuffer+5000), 0)
	stream, _ = appendFrame(stream, framePacket, p2, 0)
	go w.Write(stream)
	bufs, sizes := [][]byte{make([]byte, tunnel.MaxMTU), make([]byte, tunnel.MaxMTU)}, make([]int, 2)
	var got [][]byte
	for len(got) < 2 {
		n, err := s.ReadPackets(bufs, sizes)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			got = append(got, bytes.Clone(bufs[i][:sizes[i]]))
		}
	}
	if !bytes.Equal(got[0], p1) || !bytes.Equal(got[1], p2) {
		t.Fatalf("packets around the large frame differ: %d and %d bytes", len(got[0]), len(got[1]))
	}
}

// A session that ends itself because the server's parameters changed
// gives that reason on writes too, not only reads: tunnel.Pump reports
// whichever side fails first, and a caller that sees only a closed
// connection would not fetch the new parameters. A plain Close does not
// turn into a params change.
func TestEndedSessionGivesReasonOnWrites(t *testing.T) {
	w, s := rawWriterAndSession(t)
	s.params.Store(tunnel.Params{
		MTU:       tunnel.DefaultMTU,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
	})
	body, err := json.Marshal(toWire(tunnel.Params{
		MTU:       tunnel.DefaultMTU,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
	}))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := appendFrame(nil, frameUpdate, body, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(frame); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadPacket(make([]byte, tunnel.MaxMTU)); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Fatalf("read: %v, want ErrParamsChanged", err)
	}
	pkt := testkit.UDP4(clientAddr, lanHost, 100, 1)
	if _, err := s.WritePacket(pkt); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePacket: %v, want ErrParamsChanged", err)
	}
	if err := s.WritePackets([][]byte{pkt}); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("WritePackets: %v, want ErrParamsChanged", err)
	}
	// A later reason of another type neither panics nor replaces the first.
	s.fail(fmt.Errorf("later: %w", io.EOF))
	if _, err := s.WritePacket(pkt); !errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("after a second fail: %v, want ErrParamsChanged", err)
	}

	_, plain := rawWriterAndSession(t)
	plain.Close()
	if _, err := plain.WritePacket(pkt); err == nil || errors.Is(err, tunnel.ErrParamsChanged) {
		t.Errorf("closed WritePacket: %v, want the connection's error", err)
	}
}

// TestDialRefusesRedirects checks that the client never follows a redirect
// from the WebSocket URL, like a browser's WebSocket (WHATWG WebSockets:
// the handshake request's redirect mode is "error"). A redirect from wss://
// to ws:// would drop the outer TLS, and one to another host would send the
// handshake where the user did not point it.
func TestDialRefusesRedirects(t *testing.T) {
	w := newWorld(t, shape.Policy{})
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(rw, "no", http.StatusNotFound)
	}))
	defer plain.Close()
	redirect := func(to string) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, to, http.StatusFound)
		})
	}
	dial := func(url string, outer *tls.Config) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := Dial(ctx, Target{URL: url, OuterTLS: outer}, &tunnel.Dialer{Identity: w.clientID, ServerPin: w.serverPin})
		if err == nil {
			s.Close()
		}
		return err
	}

	// wss:// to a plaintext address: refused before anything is sent there.
	down := httptest.NewTLSServer(redirect(plain.URL + secretPath))
	defer down.Close()
	outer := down.Client().Transport.(*http.Transport).TLSClientConfig
	if err := dial("wss"+strings.TrimPrefix(down.URL, "https")+secretPath, outer); err == nil {
		t.Fatal("dial followed a redirect from wss:// to ws://")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the plaintext address got %d requests", n)
	}

	// A redirect to a working server of the same scheme is refused too.
	same := httptest.NewServer(redirect("http" + strings.TrimPrefix(w.url, "ws")))
	defer same.Close()
	err := dial("ws"+strings.TrimPrefix(same.URL, "http")+secretPath, nil)
	if err == nil {
		t.Fatal("dial followed a redirect")
	}
	if !strings.Contains(err.Error(), "302") {
		t.Fatalf("error does not name the redirect: %v", err)
	}
}

// failingConn refuses every write once broken is set. Its Close waits
// for release when that is set: a link whose close takes its time, as
// the close of a WebSocket can.
type failingConn struct {
	net.Conn
	broken  atomic.Bool
	release chan struct{}
}

func (c *failingConn) Close() error {
	if c.release != nil {
		<-c.release
	}
	return c.Conn.Close()
}

func (c *failingConn) Write(b []byte) (int, error) {
	if c.broken.Load() {
		return 0, errors.New("the link is gone")
	}
	return c.Conn.Write(b)
}

// A session whose write fails ends at once, for its reader too. TLS
// refuses every write after a failed one, and a reader that the peer
// keeps feeding would otherwise hold the session up while every packet
// given to it is lost.
func TestWSWriteErrorEndsSession(t *testing.T) {
	// Both ways a packet is written: several in one write (flush), and
	// one frame of its own (writeLocked: also keepalives and notices).
	t.Run("batch", func(t *testing.T) {
		writeErrorEndsSession(t, func(s *session, pkt func() []byte) error {
			return s.WritePackets([][]byte{pkt(), pkt()})
		})
	})
	t.Run("single", func(t *testing.T) {
		writeErrorEndsSession(t, func(s *session, pkt func() []byte) error {
			s.wmu.Lock()
			defer s.wmu.Unlock()
			return s.writeLocked(framePacket, pkt(), 0)
		})
	})
}

func writeErrorEndsSession(t *testing.T, write func(*session, func() []byte) error) {
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// The peer: a server that reads what comes and sends a keepalive
	// every few milliseconds, so the session's reader never idles.
	go func() {
		tc := tls.Server(b, auth.ServerTLS(serverID, allow, ALPN))
		if tc.Handshake() != nil {
			return
		}
		go io.Copy(io.Discard, tc)
		frame, _ := appendFrame(nil, frameKeepalive, nil, 0)
		for {
			if _, err := tc.Write(frame); err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	conf, err := auth.ClientTLS(clientID, serverPin, "snakey", ALPN)
	if err != nil {
		t.Fatal(err)
	}
	link := &failingConn{Conn: a, release: make(chan struct{})}
	releaseLink := sync.OnceFunc(func() { close(link.release) })
	tc := tls.Client(link, conf)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	s := newSession(tc, tunnel.Params{MTU: tunnel.DefaultMTU}, "test", shape.Off, nil)
	defer s.Close()
	defer releaseLink()
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, tunnel.MaxMTU)
		for {
			if _, err := s.ReadPacket(buf); err != nil {
				readErr <- err
				return
			}
		}
	}()
	pkt := func() []byte { return testkit.UDP4(clientAddr, lanHost, 200, 1) }
	if _, err := s.WritePacket(pkt()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readErr:
		t.Fatalf("the reader ended while the link was fine: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	link.broken.Store(true)
	// The link's close is held until releaseLink: neither the write
	// that fails nor a writer after it may wait for it.
	wrote := make(chan error, 2)
	go func() { wrote <- write(s, pkt) }()
	go func() {
		_, err := s.WritePacket(pkt())
		wrote <- err
	}()
	for range 2 {
		select {
		case err := <-wrote:
			if err == nil {
				t.Fatal("a write on a broken link reported no error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a write on a broken link waited for the link to close")
		}
	}
	// The router writes on until the reader has ended: those writes
	// fail too and must not each leave a goroutine waiting for the close.
	before := runtime.NumGoroutine()
	for range 2000 {
		if _, err := s.WritePacket(pkt()); err == nil {
			t.Fatal("a write on a broken link reported no error")
		}
	}
	if grew := runtime.NumGoroutine() - before; grew > 100 {
		t.Fatalf("2000 failed writes left %d goroutines behind", grew)
	}
	releaseLink()
	select {
	case <-readErr:
	case <-time.After(2 * time.Second):
		t.Fatal("the reader went on after a write had failed")
	}
	if _, err := s.WritePacket(pkt()); err == nil {
		t.Fatal("a write on an ended session reported no error")
	}
}
