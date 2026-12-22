// Package krait is a protocol for a server that nothing can connect to: it
// sits behind a router that nobody can change, and forwards no port.
//
// It takes from WebRTC what makes a call between two such machines work.
// Both sides call out to a meeting point (package meet) and swap their
// addresses there, sealed; then both send to each other's addresses until
// a direct path opens (ICE, RFC 8445, with STUN, RFC 8489). From then on
// the traffic goes straight between the two, as Mamba: the same handshake,
// encryption and 20 bytes per packet, over the same UDP socket.
//
// docs/KRAIT.md says why the rest of WebRTC (DTLS, SCTP) is not here.
package krait

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
)

// DefaultSTUN is asked for a side's public address when no STUN server is
// configured.
var DefaultSTUN = []string{"stun.cloudflare.com:3478"}

// CheckMeet checks a meeting point's URL. It must be https, because the
// room's secret and name go there; plain http is taken only for an address
// on this machine or a private network.
func CheckMeet(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("bad meeting point URL: %w", err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the meeting point is a URL like https://meet.example.com")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		a, err := netip.ParseAddr(u.Hostname())
		if err == nil && (a.IsLoopback() || a.IsPrivate()) || u.Hostname() == "localhost" {
			return nil
		}
	}
	return errors.New("the meeting point's URL must start with https://")
}

// roomURL is the address of a room at a meeting point.
func roomURL(base, room string) (string, error) {
	if err := CheckMeet(base); err != nil {
		return "", err
	}
	if !meet.ValidRoom(room) {
		return "", errors.New("bad room name")
	}
	return strings.TrimRight(base, "/") + "/v1/" + room, nil
}

// outside is how a side reaches the meeting point and the STUN servers:
// outside any tunnel of its own.
type outside struct {
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	guard   func(netip.Addr) error
	control func(network, address string, c syscall.RawConn) error
}

// once makes resolve look each host up at most once.
func once(resolve func(context.Context, string) ([]netip.Addr, error)) func(context.Context, string) ([]netip.Addr, error) {
	type answer struct {
		done chan struct{}
		ips  []netip.Addr
		err  error
	}
	var mu sync.Mutex
	known := map[string]*answer{}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		a := known[host]
		first := a == nil
		if first {
			a = &answer{done: make(chan struct{})}
			known[host] = a
		}
		mu.Unlock()
		if first {
			a.ips, a.err = resolve(ctx, host)
			close(a.done)
		}
		select {
		case <-a.done:
			return a.ips, a.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// client returns an HTTP client for one meeting point. Close its idle
// connections when done.
func (o outside) client() *http.Client {
	nd := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: o.control}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: func(r *http.Request) (*url.URL, error) {
				if r.URL.Scheme != "https" {
					return nil, nil // near, and in clear text: straight there
				}
				return http.ProxyFromEnvironment(r)
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := o.resolve(ctx, host)
				if err != nil {
					return nil, err
				}
				var errs []error
				for _, ip := range ips {
					if err := o.guard(ip); err != nil {
						errs = append(errs, err)
						continue
					}
					c, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return c, nil
					}
					errs = append(errs, err)
				}
				return nil, errors.Join(errs...)
			},
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 5 * time.Second,
			// The WebSocket needs HTTP/1.1.
			ForceAttemptHTTP2: false,
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
		// The room's name and secret go to the configured place only.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// stunAddrs looks the STUN servers up, at most one address per server and
// IP version. Servers that cannot be found are left out: without an
// answer there are still the local addresses to try. All at once, as each
// may wait for a resolver that is not there. all is false if one was not
// found.
func (o outside) stunAddrs(ctx context.Context, servers []string, v4, v6 bool) (addrs []netip.AddrPort, all bool) {
	found := make([][]netip.AddrPort, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		pn, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			continue
		}
		wg.Go(func() {
			ips, err := o.resolve(ctx, host)
			if err != nil {
				return
			}
			had4, had6 := !v4, !v6
			for _, ip := range ips {
				had := &had6
				if ip.Is4() {
					had = &had4
				}
				if *had || o.guard(ip) != nil {
					continue
				}
				*had = true
				found[i] = append(found[i], netip.AddrPortFrom(ip, uint16(pn)))
			}
		})
	}
	wg.Wait()
	all = !slices.ContainsFunc(found, func(f []netip.AddrPort) bool { return len(f) == 0 })
	return slices.Concat(found...), all
}

// CheckSTUN checks a STUN server's address.
func CheckSTUN(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err == nil && host != "" {
		if _, err = strconv.ParseUint(port, 10, 16); err == nil {
			return nil
		}
	}
	return fmt.Errorf("a STUN server is host:port, not %q", s)
}

func stunOrDefault(s []string) ([]string, error) {
	if len(s) == 0 {
		return DefaultSTUN, nil
	}
	for _, x := range s {
		if err := CheckSTUN(x); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// withoutURL takes the URL, which names the room, out of an HTTP error.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// exchange sends a client's message to the room and returns the answer.
func exchange(ctx context.Context, hc *http.Client, room string, msg []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, room, strings.NewReader(string(msg)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	rsp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("meeting point: %w", withoutURL(err))
	}
	defer rsp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(rsp.Body, meet.MaxMessage+1))
	switch {
	case rsp.StatusCode == http.StatusNotFound:
		return nil, errors.New("the server is not at the meeting point: it is off, offline, or uses another one")
	case rsp.StatusCode == http.StatusForbidden:
		return nil, errors.New("the server said no: it does not know this device, one of the two clocks is wrong, or it is busy")
	case rsp.StatusCode == http.StatusGatewayTimeout:
		return nil, errors.New("the server did not answer at the meeting point: it may have lost its connection")
	case rsp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the meeting point answered %d", rsp.StatusCode)
	case err != nil:
		return nil, fmt.Errorf("meeting point: %w", err)
	case len(b) > meet.MaxMessage:
		return nil, errOffer
	}
	return b, nil
}
