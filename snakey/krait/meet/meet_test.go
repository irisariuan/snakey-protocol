package meet

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// base is the meeting point under test: this package's own, or the one
// SNAKEY_MEET_URL names (the Cloudflare one, run by worker/test.sh), which
// must behave the same.
func base(t *testing.T, rooms ...string) string {
	if u := os.Getenv("SNAKEY_MEET_URL"); u != "" {
		if len(rooms) > 0 {
			t.Skip("rooms are fixed on a running meeting point")
		}
		return u
	}
	s := httptest.NewServer(Handler(rooms...))
	t.Cleanup(s.Close)
	return s.URL
}

func secret(b byte) Secret { return Secret(bytes.Repeat([]byte{b}, 32)) }

func attend(t *testing.T, base string, s Secret, room string) (*websocket.Conn, int) {
	t.Helper()
	ws, rsp, err := websocket.Dial(t.Context(), base+"/v1/"+room, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + s.String()}}})
	if err != nil {
		if rsp == nil {
			t.Fatal(err)
		}
		return nil, rsp.StatusCode
	}
	t.Cleanup(func() { ws.CloseNow() })
	return ws, rsp.StatusCode
}

// echo answers every message with "re: " in front.
func echo(ws *websocket.Conn) {
	for {
		_, b, err := ws.Read(context.Background())
		if err != nil {
			return
		}
		ws.Write(context.Background(), websocket.MessageBinary, append(b[:IDSize:IDSize], append([]byte("re: "), b[IDSize:]...)...))
	}
}

func post(t *testing.T, url string, body []byte) (int, string) {
	t.Helper()
	rsp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer rsp.Body.Close()
	b, _ := io.ReadAll(rsp.Body)
	return rsp.StatusCode, string(b)
}

func TestExchange(t *testing.T) {
	u := base(t)
	s := secret(1)
	room := u + "/v1/" + s.Room()
	if code, _ := post(t, room, []byte("x")); code != 404 {
		t.Errorf("empty room: %d", code)
	}
	ws, _ := attend(t, u, s, s.Room())
	go echo(ws)
	// Many at once: each gets its own answer.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			msg := strings.Repeat("m", i+1)
			if code, got := post(t, room, []byte(msg)); code != 200 || got != "re: "+msg {
				t.Errorf("message %d: %d %q", i, code, got)
			}
		})
	}
	wg.Wait()
	if code, _ := post(t, room, make([]byte, MaxMessage-len("re: "))); code != 200 {
		t.Errorf("longest message: %d", code)
	}
	if code, _ := post(t, room, make([]byte, MaxMessage+1)); code != 413 {
		t.Errorf("too long: %d", code)
	}
	if code, _ := post(t, u+"/v1/"+secret(2).Room(), []byte("x")); code != 404 {
		t.Errorf("another room: %d", code)
	}
	ws.Close(websocket.StatusNormalClosure, "")
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if code, _ := post(t, room, []byte("x")); code == 404 {
			break
		} else if time.Now().After(end) {
			t.Fatalf("after the server left: %d", code)
		}
	}
}

func TestOnlyTheOwnerWaits(t *testing.T) {
	u := base(t)
	if _, code := attend(t, u, secret(3), secret(4).Room()); code != 401 {
		t.Errorf("another server's room: %d", code)
	}
	rsp, err := http.Get(u + "/v1/" + secret(4).Room())
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if rsp.StatusCode != 401 {
		t.Errorf("no secret: %d", rsp.StatusCode)
	}
	for _, p := range []string{"/", "/v1/", "/v1/xyz", "/v1/" + strings.ToUpper(secret(4).Room())} {
		if code, _ := post(t, u+p, nil); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
}

func TestNewestServerCounts(t *testing.T) {
	u := base(t)
	s := secret(5)
	old, _ := attend(t, u, s, s.Room())
	ws, _ := attend(t, u, s, s.Room())
	go echo(ws)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, _, err := old.Read(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("the older connection stays: %v", err)
	}
	if code, got := post(t, u+"/v1/"+s.Room(), []byte("a")); code != 200 || got != "re: a" {
		t.Errorf("%d %q", code, got)
	}
}

// A device that asked the older connection learns at once that no answer
// comes, and can ask again.
func TestReplacedWhileWaiting(t *testing.T) {
	u := base(t)
	s := secret(10)
	old, _ := attend(t, u, s, s.Room())
	code := make(chan int, 1)
	go func() {
		c, _ := post(t, u+"/v1/"+s.Room(), []byte("a"))
		code <- c
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, _, err := old.Read(ctx); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	attend(t, u, s, s.Room())
	if c := <-code; c != 404 {
		t.Errorf("status %d", c)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestOnlyListedRooms(t *testing.T) {
	u := base(t, secret(6).Room())
	if _, code := attend(t, u, secret(7), secret(7).Room()); code != 404 {
		t.Errorf("a room that is not listed: %d", code)
	}
	if ws, code := attend(t, u, secret(6), secret(6).Room()); ws == nil {
		t.Errorf("the listed room: %d", code)
	}
}

func TestSilentServer(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for AnswerWithin")
	}
	t.Parallel()
	u := base(t)
	s := secret(8)
	ws, _ := attend(t, u, s, s.Room())
	go func() {
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	if code, _ := post(t, u+"/v1/"+s.Room(), []byte("a")); code != 504 {
		t.Errorf("no answer: %d", code)
	}
}

// A server that says no frees the device's place at once.
func TestRefusal(t *testing.T) {
	u := base(t)
	s := secret(9)
	ws, _ := attend(t, u, s, s.Room())
	go func() {
		for {
			_, b, err := ws.Read(context.Background())
			if err != nil {
				return
			}
			ws.Write(context.Background(), websocket.MessageBinary, b[:IDSize])
		}
	}()
	start := time.Now()
	for range maxWaiting + 5 {
		if code, _ := post(t, u+"/v1/"+s.Room(), []byte("x")); code != 403 {
			t.Fatalf("refused, but %d", code)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
