package pass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// DefaultPort is the TCP port of the pass service on the server's tunnel
// address. The service is reachable only through the tunnel.
const DefaultPort = 7444

// Paths of the pass service.
const (
	PathIssue  = "/snakey/v1/passes"
	PathRenew  = "/snakey/v1/passes/renew"
	PathCancel = "/snakey/v1/passes/cancel"
	PathPath   = "/snakey/v1/path"
)

// Issued is the server's answer to an issue request.
type Issued struct {
	ID        string         `json:"id"`
	Addresses []netip.Prefix `json:"addresses"`
	UseBy     time.Time      `json:"use_by"`
	// LeaseSeconds is how long the pass lives without renewal.
	LeaseSeconds int `json:"lease_seconds"`
	// GraceSeconds is how long the pass stays good after the guest's
	// session ended, for it to connect again (0 from a server that ends
	// the pass with the session).
	GraceSeconds int `json:"grace_seconds,omitempty"`
	// Token is the whole token if the pass is for a server further on
	// than the one asked (Request.Hops). Empty: it is for that one, and
	// the issuing device makes the token.
	Token string `json:"token,omitempty"`
	// End is why the pass is for no server after the one it is for, with
	// Hops.
	End Why `json:"end,omitempty"`
}

type renewBody struct {
	IDs []string `json:"ids"`
}

type renewAnswer struct {
	Renewed      []string `json:"renewed"`
	LeaseSeconds int      `json:"lease_seconds"`
}

type cancelBody struct {
	ID string `json:"id"`
}

type errorAnswer struct {
	Error string `json:"error"`
	End   Why    `json:"end,omitempty"`
}

// Refusal is the error of a Client whose server answered no.
type Refusal struct {
	Status  int
	Message string
	// End is set when there was a server further on to ask, or none.
	End Why
}

func (r *Refusal) Error() string { return "pass: server refused: " + r.Message }

// Caller identifies who sent a request to the pass service by the
// request's source address, which inside the tunnel is the sending
// device's tunnel address (tunnel.Router drops packets whose source does
// not belong to the session).
type Caller func(src netip.Addr) (dev auth.Device, params tunnel.Params, mayIssue bool, ok bool)

// Handler serves the pass service. ended is called with each pass that a
// request cancels or replaces, so the server can close its session; it may
// be nil.
//
// Serve it only on the server's tunnel addresses (see Listen): the caller
// check trusts the source address, which is only true for packets that came
// through the tunnel.
func Handler(b *Book, who Caller, ended func(Grant)) http.Handler {
	return (&Service{Book: b, Who: who, Ended: ended}).Handler()
}

// Handler serves the pass service; see the function Handler.
func (s *Service) Handler() http.Handler {
	b, who, ended := s.Book, s.Who, s.Ended
	mux := http.NewServeMux()
	issuer := func(w http.ResponseWriter, r *http.Request) (auth.Device, tunnel.Params, bool) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			writeErr(w, http.StatusForbidden, "unknown caller")
			return auth.Device{}, tunnel.Params{}, false
		}
		dev, params, may, ok := who(ap.Addr().Unmap())
		if !ok {
			writeErr(w, http.StatusForbidden, "unknown caller")
			return auth.Device{}, tunnel.Params{}, false
		}
		if !may {
			writeErr(w, http.StatusForbidden, ErrNotIssuer.Error())
			return auth.Device{}, tunnel.Params{}, false
		}
		return dev, params, true
	}
	mux.HandleFunc("POST "+PathIssue, func(w http.ResponseWriter, r *http.Request) {
		dev, params, ok := issuer(w, r)
		if !ok {
			return
		}
		var req Request
		if !readJSON(w, r, &req) {
			return
		}
		var end Why
		if req.Hops > 0 || req.NotHere {
			var is Issued
			if is, end = s.issueOnward(r.Context(), dev, req); end == "" {
				writeJSON(w, is)
				return
			}
			if req.NotHere {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				json.NewEncoder(w).Encode(errorAnswer{Error: "pass: no server further on gives one: " + end.String(), End: end})
				return
			}
		}
		g, err := b.Issue(dev, params, req)
		// A pass this one replaced, or one that expired meanwhile, must
		// lose its session too.
		endSwept(b, ended)
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, ErrFull) || errors.Is(err, ErrTooMany) {
				code = http.StatusServiceUnavailable
			}
			if errors.Is(err, ErrKeyInUse) {
				code = http.StatusConflict
			}
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, Issued{ID: g.ID, Addresses: g.Addresses, UseBy: g.UseBy, LeaseSeconds: int(b.Lease() / time.Second), GraceSeconds: int(b.Grace() / time.Second), End: end})
	})
	mux.HandleFunc("POST "+PathRenew, func(w http.ResponseWriter, r *http.Request) {
		dev, _, ok := issuer(w, r)
		if !ok {
			return
		}
		var body renewBody
		if !readJSON(w, r, &body) {
			return
		}
		ren := append(b.Renew(dev.Name, body.IDs), s.renewOnward(r.Context(), dev, body.IDs)...)
		endSwept(b, ended)
		if ren == nil {
			ren = []string{}
		}
		writeJSON(w, renewAnswer{Renewed: ren, LeaseSeconds: int(b.Lease() / time.Second)})
	})
	mux.HandleFunc("POST "+PathCancel, func(w http.ResponseWriter, r *http.Request) {
		dev, _, ok := issuer(w, r)
		if !ok {
			return
		}
		var body cancelBody
		if !readJSON(w, r, &body) {
			return
		}
		if g, ok := b.Cancel(dev.Name, body.ID); ok && ended != nil {
			ended(g)
		}
		s.cancelOnward(dev, body.ID)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST "+PathPath, func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			writeErr(w, http.StatusForbidden, "unknown caller")
			return
		}
		dev, _, may, ok := who(ap.Addr().Unmap())
		if !ok {
			writeErr(w, http.StatusForbidden, "unknown caller")
			return
		}
		var body pathBody
		if !readJSON(w, r, &body) {
			return
		}
		writeJSON(w, pathAnswer{Path: s.path(r.Context(), dev, may, body.Hops)})
	})
	return mux
}

// endSwept closes the sessions of passes that ended.
func endSwept(b *Book, ended func(Grant)) {
	for _, g := range b.Sweep() {
		if ended != nil {
			ended(g)
		}
	}
}

// Server is a running pass service.
type Server struct {
	hs  *http.Server
	lns []net.Listener
}

// Listen serves h on port at each of the server's tunnel addresses. The
// tunnel interface must already carry those addresses.
func Listen(gateways []netip.Addr, port int, h http.Handler) (*Server, error) {
	if port == 0 {
		port = DefaultPort
	}
	s := &Server{hs: &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}}
	for _, g := range gateways {
		ln, err := net.Listen("tcp", netip.AddrPortFrom(g, uint16(port)).String())
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("pass: %w", err)
		}
		s.lns = append(s.lns, ln)
		go s.hs.Serve(ln)
	}
	return s, nil
}

// Close stops the service.
func (s *Server) Close() error {
	for _, ln := range s.lns {
		ln.Close()
	}
	return s.hs.Close()
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(errorAnswer{Error: msg})
}

// Gateways returns where a client's server likely runs its pass service,
// best first: the server's own tunnel addresses when the transport told
// them (Mamba, Boa), then guesses for Viper and older servers: announced
// DNS servers inside a routed network (servers set up by snakey announce
// themselves), then the first address of each routed network that holds
// the client's own address.
func Gateways(p tunnel.Params) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, g := range p.Gateways {
		add(g)
	}
	for _, d := range p.DNS {
		for _, r := range p.Routes {
			if r.Bits() > 0 && r.Contains(d) {
				add(d)
				break
			}
		}
	}
	for _, own := range p.Addresses {
		for _, r := range p.Routes {
			if r.Bits() > 0 && r.Bits() < own.Addr().BitLen() && r.Contains(own.Addr()) {
				add(r.Masked().Addr().Next())
			}
		}
	}
	return out
}

// Client talks to a server's pass service through an established tunnel.
type Client struct {
	// Gateway is the server's tunnel address (a session's gateway).
	Gateway netip.Addr
	// Port is the service port; 0 means DefaultPort.
	Port int
	// HTTP is the client to use. Its transport must reach Gateway
	// through the tunnel. nil uses a client with a 10 s timeout that
	// never goes through a proxy. Redirects are never followed, whatever
	// its CheckRedirect says.
	HTTP *http.Client
}

// defaultHTTP is the client used when Client.HTTP is nil. Its transport
// never uses a proxy: Go's default one sends requests to any non-loopback
// address through HTTP_PROXY, which would take them out of the tunnel, in
// plaintext, to be answered by the proxy instead of the server.
var defaultHTTP = func() *http.Client {
	tr := &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:    4,
		IdleConnTimeout: 90 * time.Second,
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}()

func (c *Client) url(path string) string {
	port := c.Port
	if port == 0 {
		port = DefaultPort
	}
	return "http://" + net.JoinHostPort(c.Gateway.String(), strconv.Itoa(port)) + path
}

func (c *Client) do(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(path), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	var hc http.Client
	if c.HTTP != nil {
		hc = *c.HTTP
	} else {
		hc = *defaultHTTP
	}
	// Never follow a redirect: the service is only ever at Gateway,
	// through the tunnel. A 307 or 308 would send the body on to any
	// address, outside the tunnel and in plaintext. A redirect answer
	// fails below as any non-2xx does.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("pass: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e errorAnswer
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &Refusal{Status: resp.StatusCode, Message: e.Error, End: e.End}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}

// Issue asks the server for a pass for a guest.
func (c *Client) Issue(ctx context.Context, req Request) (Issued, error) {
	var out Issued
	err := c.do(ctx, PathIssue, req, &out)
	return out, err
}

// Renew extends the given passes and returns the ids still alive.
func (c *Client) Renew(ctx context.Context, ids []string) ([]string, error) {
	var out renewAnswer
	err := c.do(ctx, PathRenew, renewBody{IDs: ids}, &out)
	return out.Renewed, err
}

// Path asks which servers this device's traffic passes, the one asked
// first, and at most hops further ones. A Refusal with status 404 is an
// older server.
func (c *Client) Path(ctx context.Context, hops int) ([]PathHop, error) {
	var out pathAnswer
	err := c.do(ctx, PathPath, pathBody{Hops: hops}, &out)
	for i, h := range out.Path {
		out.Path[i] = h.clean()
	}
	return out.Path, err
}

// Cancel ends a pass now.
func (c *Client) Cancel(ctx context.Context, id string) error {
	return c.do(ctx, PathCancel, cancelBody{ID: id}, nil)
}
