// Package auth holds snakey's identity model: one self-signed key pair per
// device, identified by a pin (a hash of its public key), mutual TLS 1.3
// configurations built on those pins, and the knock token that lets a server
// stay silent toward strangers on the fast path.
//
// No cryptography is implemented here. Everything is crypto/tls, crypto/x509,
// crypto/ed25519, crypto/hmac and crypto/sha256 from the Go standard library.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// PinPrefix starts every pin string.
const PinPrefix = "sha256:"

// Pin returns the pin of a certificate: the SHA-256 hash of its
// SubjectPublicKeyInfo. Pinning the key (not the whole certificate) means a
// certificate can be re-issued for the same key without changing the pin.
func Pin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return PinPrefix + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ValidPin reports whether s has the form of a pin.
func ValidPin(s string) bool {
	rest, ok := strings.CutPrefix(s, PinPrefix)
	if !ok {
		return false
	}
	b, err := base64.RawStdEncoding.DecodeString(rest)
	return err == nil && len(b) == sha256.Size
}

// PinsEqual compares two pins in constant time.
func PinsEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// GenerateIdentity creates a new Ed25519 key pair and a self-signed
// certificate for it. It returns both PEM encoded, and the pin.
//
// The certificate's name and validity dates are not what peers check: a peer
// accepts or refuses the pin. The name is only a label.
func GenerateIdentity(name string) (certPEM, keyPEM []byte, pin string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, Pin(cert), nil
}

// IdentityPin returns the pin of a loaded identity.
func IdentityPin(id tls.Certificate) (string, error) {
	if len(id.Certificate) == 0 {
		return "", errors.New("auth: identity has no certificate")
	}
	cert, err := x509.ParseCertificate(id.Certificate[0])
	if err != nil {
		return "", err
	}
	return Pin(cert), nil
}

// Device is one allowed client.
type Device struct {
	Name string
	Pin  string
}

// AllowList is the server's list of allowed devices. It is safe for
// concurrent use and can be replaced while the server runs, so removing one
// device does not disturb the others.
type AllowList struct {
	mu    sync.RWMutex
	byPin map[string]Device
	extra func(pin string) (Device, bool)
}

// NewAllowList builds a list from devices. It refuses malformed and
// duplicate pins.
func NewAllowList(devices []Device) (*AllowList, error) {
	l := &AllowList{}
	if err := l.Replace(devices); err != nil {
		return nil, err
	}
	return l, nil
}

// Replace swaps the whole list.
func (l *AllowList) Replace(devices []Device) error {
	m := make(map[string]Device, len(devices))
	for _, d := range devices {
		if !ValidPin(d.Pin) {
			return fmt.Errorf("auth: device %q has a malformed pin", d.Name)
		}
		if _, dup := m[d.Pin]; dup {
			return fmt.Errorf("auth: device %q repeats a pin", d.Name)
		}
		m[d.Pin] = d
	}
	l.mu.Lock()
	l.byPin = m
	l.mu.Unlock()
	return nil
}

// SetExtra adds a second source of allowed devices, asked when a pin is
// not on the list itself. Temporary devices (package pass) come from
// there. nil removes it.
func (l *AllowList) SetExtra(f func(pin string) (Device, bool)) {
	l.mu.Lock()
	l.extra = f
	l.mu.Unlock()
}

// Lookup returns the device with this pin.
func (l *AllowList) Lookup(pin string) (Device, bool) {
	l.mu.RLock()
	d, ok := l.byPin[pin]
	extra := l.extra
	l.mu.RUnlock()
	if !ok && extra != nil {
		return extra(pin)
	}
	return d, ok
}

// PeerPin returns the pin of the certificate the peer presented.
func PeerPin(cs tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("auth: peer presented no certificate")
	}
	return Pin(cs.PeerCertificates[0]), nil
}

// ServerTLS returns the TLS configuration of a snakey server: TLS 1.3 only,
// a client certificate is required, and only pins on the allow-list pass.
// The handshake itself proves that the peer holds the private key of the
// certificate it presents; this configuration decides which keys are welcome.
func ServerTLS(id tls.Certificate, allow *AllowList, alpn ...string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{id},
		NextProtos:   alpn,
		// The certificates are self-signed, so the chain is not verified
		// against a CA. VerifyConnection checks the pin instead.
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			pin, err := PeerPin(cs)
			if err != nil {
				return err
			}
			if _, ok := allow.Lookup(pin); !ok {
				return errors.New("auth: unknown device")
			}
			return nil
		},
		// No session tickets: every connection runs the full mutual
		// handshake, and 0-RTT is off (SPEC §6.6).
		SessionTicketsDisabled: true,
	}
}

// ClientTLS returns the TLS configuration of a snakey client: TLS 1.3 only,
// it presents the device identity, and it accepts exactly one server key.
// serverName is sent as SNI when it is a host name; it plays no part in the
// check, the pin does.
func ClientTLS(id tls.Certificate, serverPin, serverName string, alpn ...string) (*tls.Config, error) {
	if !ValidPin(serverPin) {
		return nil, errors.New("auth: malformed server pin")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{id},
		NextProtos:   alpn,
		ServerName:   serverName,
		// Chain verification is replaced by the pin check below. This is
		// the documented way to do custom verification in crypto/tls.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkPin(cs, serverPin)
		},
	}, nil
}

// PinOnlyTLS returns a client configuration that checks the server's pin and
// presents no client certificate. It is for an outer TLS layer whose only
// job is to wrap the WebSocket when no CDN is in front.
func PinOnlyTLS(serverPin, serverName string) (*tls.Config, error) {
	if !ValidPin(serverPin) {
		return nil, errors.New("auth: malformed server pin")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkPin(cs, serverPin)
		},
	}, nil
}

func checkPin(cs tls.ConnectionState, want string) error {
	got, err := PeerPin(cs)
	if err != nil {
		return err
	}
	if !PinsEqual(got, want) {
		return errors.New("auth: server key does not match the pin")
	}
	return nil
}
