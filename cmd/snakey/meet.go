package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
)

// meetCmd runs a meeting point for Krait: servers and devices swap their
// addresses there, sealed. No tunnel traffic goes through it.
func meetCmd(args []string) error {
	fs := flag.NewFlagSet("meet", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8080", "TCP address to listen on")
	cert := fs.String("cert", "", "TLS certificate file, for the name devices use")
	key := fs.String("key", "", "TLS key file")
	stun := fs.String("stun", "", "also run a STUN server on this UDP address, e.g. :3478 (default: none; Krait then asks Cloudflare's)")
	var rooms []string
	fs.Func("room", "serve only this room (a server prints its room when it starts); may be given more than once", func(s string) error {
		if !meet.ValidRoom(s) {
			return errors.New("a room is 64 characters, 0-9 and a-f")
		}
		rooms = append(rooms, s)
		return nil
	})
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if (*cert == "") != (*key == "") {
		return errors.New("-cert and -key go together")
	}
	if len(rooms) == 0 {
		slog.Warn("serving any room: anyone who finds this address can use it for their own; -room limits it to yours")
	}
	if *stun != "" {
		s, err := krait.ListenSTUN(*stun)
		if err != nil {
			return err
		}
		defer s.Close()
		slog.Info("STUN server listening", "udp", *stun)
	}
	hs := &http.Server{
		Addr:              *listen,
		Handler:           meet.Handler(rooms...),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	if *cert != "" {
		f := &certFile{cert: *cert, key: *key}
		if _, err := f.get(nil); err != nil {
			return err
		}
		hs.TLSConfig = &tls.Config{GetCertificate: f.get}
	}
	ctx, stop := signalContext()
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	slog.Info("meeting point listening", "tcp", *listen, "tls", *cert != "", "rooms", len(rooms))
	var err error
	if *cert != "" {
		err = hs.ListenAndServeTLS("", "")
	} else {
		err = hs.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// certFile is a certificate that is read again when its file changes: one
// from Let's Encrypt is renewed every few weeks, and servers wait at the
// meeting point for longer.
type certFile struct {
	cert, key string

	mu   sync.Mutex
	when time.Time // the certificate file's time when it was read
	now  *tls.Certificate
}

func (f *certFile) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, err := os.Stat(f.cert)
	if err == nil && (f.now == nil || !st.ModTime().Equal(f.when)) {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(f.cert, f.key); err == nil {
			f.now, f.when = &c, st.ModTime()
		}
	}
	if f.now == nil {
		return nil, err
	}
	// Half renewed, or gone for a moment: the old one until it can be read.
	return f.now, nil
}
