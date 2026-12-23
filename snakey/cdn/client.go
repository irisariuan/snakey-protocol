package cdn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Target says where the WebSocket transport of a server is.
type Target struct {
	// URL is the WebSocket URL: wss://host/path, or ws:// for tests and
	// for an outer layer provided by something else.
	URL string
	// OuterTLS is the TLS configuration of the outer connection. Nil
	// means the system's normal certificate checks, which is right for a
	// CDN with a public certificate. With no CDN in front, use
	// auth.PinOnlyTLS to pin the server's own key here too.
	OuterTLS *tls.Config
	// InnerName is the server name of the inner TLS session. It never
	// leaves the outer TLS. Empty means "snakey".
	InnerName string
}

// Dial opens a session on the WebSocket transport.
func Dial(ctx context.Context, t Target, d *tunnel.Dialer) (tunnel.Session, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return nil, fmt.Errorf("ws: bad URL: %w", err)
	}
	if u.Scheme != "wss" && u.Scheme != "ws" {
		return nil, errors.New("ws: URL must start with wss:// or ws://")
	}
	name := t.InnerName
	if name == "" {
		name = "snakey"
	}
	inner, err := clientInner(d, name)
	if err != nil {
		return nil, err
	}

	// A transport of our own for this one connection: it must speak
	// HTTP/1.1 (a WebSocket upgrade), and we want the address it
	// actually connected to.
	var (
		mu       sync.Mutex
		underlay netip.Addr
	)
	dialer := &net.Dialer{Timeout: handshakeTimeout, KeepAlive: 30 * time.Second, Control: d.Control}
	httpTr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := d.Resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			var errs []error
			for _, ip := range ips {
				if err := d.Guard(ip); err != nil {
					errs = append(errs, err)
					continue
				}
				c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err != nil {
					errs = append(errs, err)
					continue
				}
				mu.Lock()
				underlay = ip
				mu.Unlock()
				return c, nil
			}
			return nil, errors.Join(errs...)
		},
		TLSClientConfig:     t.OuterTLS,
		TLSHandshakeTimeout: handshakeTimeout,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	client := &http.Client{
		Transport: httpTr,
		// Never follow a redirect, as a browser's WebSocket does not
		// (WHATWG WebSockets: the handshake's redirect mode is
		// "error"). The server never sends one, and following it could
		// move the handshake from wss:// to plaintext or to another
		// host. The 3xx answer then fails the dial as any non-101 does.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ws, rsp, err := websocket.Dial(ctx, t.URL, &websocket.DialOptions{
		HTTPClient:      client,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		httpTr.CloseIdleConnections()
		if rsp != nil {
			return nil, fmt.Errorf("ws: the server answered %d to the WebSocket request", rsp.StatusCode)
		}
		return nil, fmt.Errorf("ws: %w", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	closeFn := func() {
		cancel()
		httpTr.CloseIdleConnections()
	}
	stop := context.AfterFunc(ctx, func() {
		cancel()      // reads and writes end with sctx
		ws.CloseNow() // or a close between them waits for the peer
	})
	nc := &dialConn{Conn: websocket.NetConn(sctx, ws, websocket.MessageBinary), ws: ws}
	nc.dial.Store(&ctx)
	tc := tls.Client(nc, inner)
	fail := func(err error) (tunnel.Session, error) {
		stop()
		tc.Close()
		closeFn()
		return nil, err
	}
	if err := handshake(ctx, tc); err != nil {
		return fail(fmt.Errorf("ws: inner handshake: %w", err))
	}
	tc.SetReadDeadline(time.Now().Add(handshakeTimeout))
	params, err := recvParams(tc)
	if err != nil {
		return fail(err)
	}
	tc.SetReadDeadline(time.Time{})
	if !stop() {
		return fail(fmt.Errorf("ws: %w", ctx.Err()))
	}
	nc.dial.Store(nil)
	s := newSession(tc, params, u.Host, d.Shape, closeFn)
	mu.Lock()
	s.underlay = underlay
	mu.Unlock()
	if err := s.noticeUpdates(); err != nil {
		s.Close()
		return nil, fmt.Errorf("ws: %w", err)
	}
	return s, nil
}

// dialConn closes without waiting for the peer when the dial it belongs to was
// cancelled: crypto/tls closes the connection itself then.
type dialConn struct {
	net.Conn
	ws   *websocket.Conn
	dial atomic.Pointer[context.Context] // nil once the session is up
}

func (c *dialConn) Close() error {
	if ctx := c.dial.Load(); ctx != nil && (*ctx).Err() != nil {
		c.ws.CloseNow()
	}
	return c.Conn.Close()
}

// clientInner and serverInner return the configuration of the inner TLS
// session. One write to it must be one TLS record, because the record
// sizes are what an observer between the two ends sees (each record is
// one WebSocket message), and the shaped start of a session pads each
// packet into a record of its own. Go's crypto/tls by default cuts the
// first writes of a connection into records that fit TCP segments (the
// first at most about 1.2 KiB, each later one a segment larger, until
// 128 KiB were sent), which would cut a large padded packet in two: a
// first record of a fixed size that is the mark of this library, and a
// second with the rest.
func clientInner(d *tunnel.Dialer, name string) (*tls.Config, error) {
	c, err := auth.ClientTLS(d.Identity, d.ServerPin, name, ALPN)
	if err != nil {
		return nil, err
	}
	c.DynamicRecordSizingDisabled = true
	return c, nil
}
