package cdn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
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
		// client reads them as batches.
		want = want[:0]
		for i := range total {
			if i > 0 && i%200 == 0 {
				// The router's queue for one session holds 512.
				time.Sleep(50 * time.Millisecond)
			}
			p := mk(lanHost, clientAddr, i)
			want = append(want, p)
			w.srvDev.In <- p
		}
		bufs, sizes := make([][]byte, 64), make([]int, 64)
		for i := range bufs {
			bufs[i] = make([]byte, tunnel.MaxMTU)
		}
		got, largest := 0, 0
		for got < total {
			n, err := bs.ReadPackets(bufs, sizes)
			if err != nil {
				t.Fatal(err)
			}
			largest = max(largest, n)
			for k := range n {
				if !bytes.Equal(bufs[k][:sizes[k]], want[got]) {
					t.Fatalf("down packet %d changed in transit or came out of order", got)
				}
				got++
			}
		}
		if largest < 2 {
			t.Fatalf("the client read at most %d packet per call", largest)
		}

		w.tap.mu.Lock()
		seen := w.tap.seen.Bytes()
		w.tap.mu.Unlock()
		if bytes.Contains(seen, marker) {
			t.Fatal("the middle of the path could read tunnelled data")
		}
	}
}

// A peer that sends one packet per record (every version before batches)
// and one that sends batches understand each other: both read frames from
// the same stream.
func TestWSBatchReaderTakesSinglePackets(t *testing.T) {
	w := newWorld(t, shape.Off)
	s := w.dial(t, shape.Off)
	bs := s.(tunnel.BatchSession)
	for i := range 50 {
		// One by one, as an older client sends them.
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
