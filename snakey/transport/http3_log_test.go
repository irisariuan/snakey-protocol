package transport

import (
	"context"
	"crypto/tls"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// logRecorder keeps the error of every "receiving datagrams failed" record.
type logRecorder struct {
	mu   sync.Mutex
	errs []string
	got  chan struct{}
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *logRecorder) WithGroup(string) slog.Handler            { return r }
func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	if rec.Message != "receiving datagrams failed" {
		return nil
	}
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			r.mu.Lock()
			r.errs = append(r.errs, a.Value.String())
			r.mu.Unlock()
			select {
			case r.got <- struct{}{}:
			default:
			}
		}
		return true
	})
	return nil
}

// A datagram whose quarter stream ID is above the limit ends the HTTP/3
// datagram reader. Its logged error must name the ID; upstream quic-go
// wraps a nil error there and logs "%!w(<nil>)".
func TestHTTP3LogsInvalidQuarterStreamID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conf := &quic.Config{EnableDatagrams: true}
	stls := serverTLS(t)
	stls.NextProtos = []string{http3.NextProtoH3}
	ln, err := quic.ListenAddr("127.0.0.1:0", stls, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	rec := &logRecorder{got: make(chan struct{}, 1)}
	srv := &http3.Server{EnableDatagrams: true, Logger: slog.New(rec)}
	go func() {
		s, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		_ = srv.ServeQUICConn(s)
	}()

	c, err := quic.DialAddr(ctx, ln.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	// The client conn sends SETTINGS with HTTP datagrams on; the server
	// starts its datagram reader once it has read them.
	(&http3.Transport{EnableDatagrams: true}).NewClientConn(c)

	const bad = 1 << 60 // one above the largest quarter stream ID
	if err := c.SendDatagram(quicvarint.Append(nil, bad)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rec.got:
	case <-ctx.Done():
		t.Fatal("no datagram error logged")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	want := "invalid quarter stream id: 1152921504606846976"
	if len(rec.errs) != 1 || rec.errs[0] != want {
		t.Fatalf("logged %q, want [%q]", rec.errs, want)
	}
	if strings.Contains(rec.errs[0], "%!") {
		t.Fatalf("garbled error %q", rec.errs[0])
	}
}
