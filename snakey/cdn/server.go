package cdn

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"net/http"

	"github.com/coder/websocket"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Handler returns the HTTP handler of the WebSocket transport. Mount it on
// any HTTP server: plain HTTP on localhost behind a Cloudflare Tunnel, or
// an HTTPS listener of your own.
//
// Only a WebSocket upgrade for exactly path is taken. Every other request
// gets the same plain 404 an empty web server would give, so the handler
// tells a stranger nothing. A peer that does find the path still has to
// complete the inner mutual TLS handshake before it is sent anything.
func Handler(path string, ep *tunnel.Endpoint) http.Handler {
	inner := serverInner(ep)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(path)) != 1 ||
			r.Method != http.MethodGet || r.Header.Get("Upgrade") == "" {
			http.NotFound(w, r)
			return
		}
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			// The peer is not a browser and is authenticated by the
			// inner TLS, so the Origin header carries no meaning.
			InsecureSkipVerify: true,
			// The payload is ciphertext; compressing it only costs.
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			return
		}
		serve(r, ws, inner, ep)
	})
}

func serve(r *http.Request, ws *websocket.Conn, inner *tls.Config, ep *tunnel.Endpoint) {
	log := ep.Logger()
	// The request context ends when the handler returns; the session
	// lives exactly as long as the handler.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	nc := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer nc.Close()

	tc := tls.Server(nc, inner)
	if err := handshake(ctx, tc); err != nil {
		// Wrong key, no key, or not TLS at all: close without a word.
		return
	}
	dev, params, err := ep.Identify(tc.ConnectionState())
	if err != nil {
		return
	}
	if err := sendParams(tc, params); err != nil {
		return
	}
	s := newSession(tc, params, dev.Name, ep.Shape, cancel)
	s.server = true
	// Behind a CDN the TCP peer is the CDN, not the device.
	s.underlay = addrOf(nc.RemoteAddr())
	log.Info("session up", "device", dev.Name, "transport", "ws", "from", r.RemoteAddr)
	err = ep.Run(dev, s)
	log.Info("session down", "device", dev.Name, "transport", "ws", "reason", err)
}

// serverInner is clientInner for the server.
func serverInner(ep *tunnel.Endpoint) *tls.Config {
	c := auth.ServerTLS(ep.Identity, ep.Allow, ALPN)
	c.DynamicRecordSizingDisabled = true
	return c
}
