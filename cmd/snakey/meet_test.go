package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A renewed certificate is used without a restart, and a file that cannot
// be read keeps the old one.
func TestCertFile(t *testing.T) {
	dir := t.TempDir()
	f := &certFile{cert: filepath.Join(dir, "c.pem"), key: filepath.Join(dir, "k.pem")}
	if _, err := f.get(nil); err == nil {
		t.Fatal("no files, but no error")
	}
	write := func(serial int64, at time.Time) {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
		c, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(
			os.WriteFile(f.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c}), 0o600),
			os.WriteFile(f.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600),
			os.Chtimes(f.cert, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	serial := func() int64 {
		t.Helper()
		c, err := f.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.SerialNumber.Int64()
	}
	now := time.Now()
	write(1, now)
	if n := serial(); n != 1 {
		t.Errorf("certificate %d", n)
	}
	write(2, now.Add(time.Minute))
	if n := serial(); n != 2 {
		t.Errorf("after the renewal: certificate %d", n)
	}
	later := now.Add(2 * time.Minute)
	if err := errors.Join(os.WriteFile(f.cert, []byte("half"), 0o600), os.Chtimes(f.cert, later, later)); err != nil {
		t.Fatal(err)
	}
	if n := serial(); n != 2 {
		t.Errorf("after a broken file: certificate %d", n)
	}
	write(3, now.Add(3*time.Minute))
	if n := serial(); n != 3 {
		t.Errorf("after the repair: certificate %d", n)
	}
}
