// Package meet is Krait's meeting point: where a device and its server,
// neither of which can be reached from outside, swap one sealed message
// each. It passes on bytes it cannot read, and no tunnel traffic.
//
// The protocol, below the URL the meeting point is served at:
//
//	GET  <base>/v1/<room>  the server waits here. A WebSocket, with
//	                       "Authorization: Bearer <secret>"; the room's
//	                       name is the SHA-256 of the secret, so only the
//	                       server that made the name can wait in it.
//	POST <base>/v1/<room>  a device's message is the body; the server's
//	                       is the response body.
//
// On the WebSocket every message is binary: 8 bytes naming the exchange,
// then the message. The server answers with the same 8 bytes in front; with
// nothing behind them, it says no.
//
//	403  the server says no
//	404  nobody waits in the room     413  the message is too long
//	429  too many devices at once     504  the server did not answer
//
// worker/ holds the same thing for Cloudflare Workers.
package meet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// MaxMessage is the longest message passed on.
	MaxMessage = 8 << 10
	// IDSize is the length of the exchange's name on the WebSocket.
	IDSize = 8
	// AnswerWithin is how long a server has to answer a device.
	AnswerWithin = 10 * time.Second
	// maxWaiting is how many devices may wait for one server at once.
	maxWaiting = 32
	// hostSilent is how long a server's connection may be silent. It
	// pings more often than this (see package krait).
	hostSilent = 90 * time.Second
)

// Secret lets a server wait in its room.
type Secret [sha256.Size]byte

func (s Secret) String() string { return base64.RawURLEncoding.EncodeToString(s[:]) }

// Room is the name of the secret's room.
func (s Secret) Room() string {
	h := sha256.Sum256(s[:])
	return hex.EncodeToString(h[:])
}

var roomName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidRoom reports whether s looks like a room's name.
func ValidRoom(s string) bool { return roomName.MatchString(s) }

// Handler serves a meeting point. If rooms are given, it serves only
// those; otherwise anyone who can reach it can use it (for their own
// rooms).
func Handler(rooms ...string) http.Handler {
	s := &server{only: rooms, rooms: map[string]*host{}}
	return http.HandlerFunc(s.serve)
}

type server struct {
	only []string

	mu    sync.Mutex
	rooms map[string]*host
}

// host is a server waiting in its room.
type host struct {
	ws      *websocket.Conn // set once ready is closed
	ready   chan struct{}
	mu      sync.Mutex
	waiting map[[IDSize]byte]chan []byte
	gone    chan struct{} // closed when its connection ended
	// replaced is closed when a newer connection took the room. The old
	// one may take seconds to end.
	replaced chan struct{}
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	i := strings.LastIndex(r.URL.Path, "/v1/")
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	room := r.URL.Path[i+len("/v1/"):]
	if !ValidRoom(room) || len(s.only) > 0 && !slices.Contains(s.only, room) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.host(w, r, room)
	case http.MethodPost:
		s.guest(w, r, room)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *server) host(w http.ResponseWriter, r *http.Request, room string) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != sha256.Size ||
		subtle.ConstantTimeCompare([]byte(Secret(raw).Room()), []byte(room)) != 1 {
		http.Error(w, "not your room", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "a WebSocket only", http.StatusUpgradeRequired)
		return
	}
	// In the room before the WebSocket is up: the server may tell devices
	// that it is there as soon as it sees the answer, and of two
	// connections the one that came last must win.
	h := &host{ready: make(chan struct{}), waiting: map[[IDSize]byte]chan []byte{}, gone: make(chan struct{}), replaced: make(chan struct{})}
	s.mu.Lock()
	old := s.rooms[room]
	s.rooms[room] = h
	s.mu.Unlock()
	if old != nil {
		close(old.replaced) // once: it has just left the room
	}
	defer func() {
		close(h.gone)
		s.mu.Lock()
		if s.rooms[room] == h {
			delete(s.rooms, room)
		}
		s.mu.Unlock()
	}()
	if old != nil {
		// The same server again (it lost its connection before this
		// side noticed): the newest one is the live one.
		go func() {
			select {
			case <-old.ready:
				old.ws.Close(websocket.StatusPolicyViolation, "replaced")
			case <-old.gone:
			}
		}()
	}
	seen := make(chan struct{}, 1)
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
		OnPingReceived: func(context.Context, []byte) bool {
			select {
			case seen <- struct{}{}:
			default:
			}
			return true
		},
	})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(IDSize + MaxMessage)
	h.ws = ws
	close(h.ready)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		t := time.NewTimer(hostSilent)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-seen:
				t.Reset(hostSilent)
			case <-t.C:
				cancel()
				return
			}
		}
	}()
	for {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary || len(b) < IDSize {
			ws.Close(websocket.StatusUnsupportedData, "")
			return
		}
		h.mu.Lock()
		got := h.waiting[[IDSize]byte(b)]
		delete(h.waiting, [IDSize]byte(b))
		h.mu.Unlock()
		if got != nil {
			got <- b[IDSize:]
		}
	}
}

func (s *server) guest(w http.ResponseWriter, r *http.Request, room string) {
	s.mu.Lock()
	h := s.rooms[room]
	s.mu.Unlock()
	if h == nil {
		http.Error(w, "nobody here", http.StatusNotFound)
		return
	}
	msg, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxMessage))
	if err != nil {
		var long *http.MaxBytesError
		if errors.As(err, &long) {
			http.Error(w, "too long", http.StatusRequestEntityTooLarge)
		}
		return
	}
	select {
	case <-h.ready:
	case <-h.gone:
		http.Error(w, "nobody here", http.StatusNotFound)
		return
	case <-h.replaced:
		http.Error(w, "nobody here", http.StatusNotFound)
		return
	case <-r.Context().Done():
		return
	}
	var id [IDSize]byte
	rand.Read(id[:])
	got := make(chan []byte, 1)
	h.mu.Lock()
	full := len(h.waiting) >= maxWaiting
	if !full {
		h.waiting[id] = got
	}
	h.mu.Unlock()
	if full {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	defer func() {
		h.mu.Lock()
		delete(h.waiting, id)
		h.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(r.Context(), AnswerWithin)
	defer cancel()
	// Not the device's own context: a write cut short would break the
	// server's connection.
	wctx, wcancel := context.WithTimeout(context.Background(), AnswerWithin)
	err = h.ws.Write(wctx, websocket.MessageBinary, append(id[:], msg...))
	wcancel()
	if err != nil {
		http.Error(w, "nobody here", http.StatusNotFound)
		return
	}
	select {
	case b := <-got:
		if len(b) == 0 {
			http.Error(w, "the server says no", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	case <-h.gone:
		http.Error(w, "nobody here", http.StatusNotFound)
	case <-h.replaced:
		http.Error(w, "nobody here", http.StatusNotFound)
	case <-ctx.Done():
		http.Error(w, "no answer", http.StatusGatewayTimeout)
	}
}
