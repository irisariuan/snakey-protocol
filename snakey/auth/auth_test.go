package auth

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func identity(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	c, k, pin, err := GenerateIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := IdentityPin(id); got != pin {
		t.Fatalf("IdentityPin = %s, want %s", got, pin)
	}
	return id, pin
}

// handshake runs a TLS handshake over an in-memory pipe and returns both
// sides' errors.
func handshake(server, client *tls.Config) (serr, cerr error) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	b.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		s := tls.Server(a, server)
		err := s.Handshake()
		if err == nil {
			// TLS 1.3: the server learns the client's verdict only
			// when it reads.
			_, err = s.Read(make([]byte, 1))
		}
		done <- err
	}()
	c := tls.Client(b, client)
	cerr = c.Handshake()
	if cerr == nil {
		// TLS 1.3: the client learns the server's verdict on its
		// certificate only when it reads.
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				cerr = err
			}
		}
	}
	b.Close()
	serr = <-done
	return serr, cerr
}

func TestMutualTLS(t *testing.T) {
	serverID, serverPin := identity(t, "server")
	phoneID, phonePin := identity(t, "phone")
	laptopID, laptopPin := identity(t, "laptop")
	strangerID, _ := identity(t, "stranger")
	_, otherPin := identity(t, "other")

	allow, err := NewAllowList([]Device{{"phone", phonePin}, {"laptop", laptopPin}})
	if err != nil {
		t.Fatal(err)
	}
	srv := ServerTLS(serverID, allow, "x")
	cfg := func(id tls.Certificate, pin string) *tls.Config {
		c, err := ClientTLS(id, pin, "snakey", "x")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	if serr, cerr := handshake(srv, cfg(phoneID, serverPin)); cerr != nil {
		t.Fatalf("allowed device refused: server %v, client %v", serr, cerr)
	}
	if _, cerr := handshake(srv, cfg(strangerID, serverPin)); cerr == nil {
		t.Fatal("a device that is not on the list was accepted")
	}
	if _, cerr := handshake(srv, cfg(phoneID, otherPin)); cerr == nil {
		t.Fatal("the client accepted a server with the wrong key")
	}
	// No client certificate at all.
	noCert := cfg(phoneID, serverPin)
	noCert.Certificates = nil
	if _, cerr := handshake(srv, noCert); cerr == nil {
		t.Fatal("a client without a certificate was accepted")
	}
	// TLS 1.2 must not be possible.
	old := cfg(phoneID, serverPin)
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if _, cerr := handshake(srv, old); cerr == nil {
		t.Fatal("a TLS 1.2 handshake succeeded")
	}

	// Removing one device leaves the other working.
	if err := allow.Replace([]Device{{"laptop", laptopPin}}); err != nil {
		t.Fatal(err)
	}
	if _, cerr := handshake(srv, cfg(phoneID, serverPin)); cerr == nil {
		t.Fatal("a removed device was still accepted")
	}
	if serr, cerr := handshake(srv, cfg(laptopID, serverPin)); cerr != nil {
		t.Fatalf("the remaining device was refused: server %v, client %v", serr, cerr)
	}
}

func TestAllowListRejectsBadInput(t *testing.T) {
	_, pin := identity(t, "a")
	if _, err := NewAllowList([]Device{{"a", "sha256:short"}}); err == nil {
		t.Fatal("malformed pin accepted")
	}
	if _, err := NewAllowList([]Device{{"a", pin}, {"b", pin}}); err == nil {
		t.Fatal("duplicate pin accepted")
	}
	if _, err := ClientTLS(tls.Certificate{}, "nonsense", "x"); err == nil {
		t.Fatal("malformed server pin accepted")
	}
}

func TestKnock(t *testing.T) {
	key, _ := NewKnockKey()
	other, _ := NewKnockKey()
	now := time.Unix(1_800_000_000, 0)

	tok, err := key.Token(now)
	if err != nil || len(tok) != KnockSize {
		t.Fatalf("token: %v, %d bytes", err, len(tok))
	}
	if !key.Verify(tok, now) {
		t.Fatal("a fresh token was refused")
	}
	if other.Verify(tok, now) {
		t.Fatal("a token verified under another key")
	}
	// Clock skew of one window either way is tolerated, more is not.
	if !key.Verify(tok, now.Add(KnockWindow)) || !key.Verify(tok, now.Add(-KnockWindow)) {
		t.Fatal("one window of clock skew was refused")
	}
	if key.Verify(tok, now.Add(3*KnockWindow)) || key.Verify(tok, now.Add(-3*KnockWindow)) {
		t.Fatal("an old token was accepted")
	}
	// Any changed bit breaks it.
	for i := range tok {
		bad := append([]byte(nil), tok...)
		bad[i] ^= 1
		if key.Verify(bad, now) {
			t.Fatalf("a token with byte %d changed was accepted", i)
		}
	}
	if key.Verify(tok[:KnockSize-1], now) || key.Verify(nil, now) {
		t.Fatal("a short token was accepted")
	}
	// Tokens differ from each other.
	tok2, _ := key.Token(now)
	if string(tok) == string(tok2) {
		t.Fatal("two tokens are identical")
	}
	// Round trip through the text form.
	parsed, err := ParseKnockKey(key.String())
	if err != nil || parsed != key {
		t.Fatalf("knock key did not round-trip: %v", err)
	}
	if _, err := ParseKnockKey("AAAA"); err == nil {
		t.Fatal("a short knock key was accepted")
	}
}
