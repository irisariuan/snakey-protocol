// Command tlsperf measures TLS 1.3 throughput, like iperf3 but with the
// bytes inside real TLS connections. The bench uses it to measure
// passthrough on Mamba and Cobra, which only acts on traffic that is
// already TLS (see snakey/passthru); iperf3's plain TCP never takes it.
//
//	tlsperf -s -l 10.99.0.1:5301
//	tlsperf -c 10.99.0.1:5301 -dir down -t 10 -P 4   # prints Mbit/s
//
// Timing starts after every connection finished its handshake. Download:
// the client counts what it received. Upload: the server counts what it
// received and reports it when the client stops sending.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	server := flag.Bool("s", false, "run as server")
	listen := flag.String("l", ":5301", "server: address to listen on")
	addr := flag.String("c", "", "client: server address")
	dir := flag.String("dir", "down", "client: down (server sends) or up")
	secs := flag.Float64("t", 10, "client: seconds")
	streams := flag.Int("P", 1, "client: parallel connections")
	flag.Parse()
	if *server {
		serve(*listen)
		return
	}
	if *addr == "" {
		flag.Usage()
		os.Exit(2)
	}
	mbps, err := run(*addr, *dir, time.Duration(*secs*float64(time.Second)), *streams)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%.1f\n", mbps)
}

var payload = func() []byte {
	b := make([]byte, 64<<10)
	rand.Read(b)
	return b
}()

func serve(addr string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tlsperf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handle(c)
	}
}

func handle(c net.Conn) {
	defer c.Close()
	var cmd [1]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil {
		return
	}
	switch cmd[0] {
	case 'd': // send until the client closes
		for {
			if _, err := c.Write(payload); err != nil {
				return
			}
		}
	case 'u': // count until the client's close_notify/EOF, then report
		n, _ := io.Copy(io.Discard, c)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		c.Write(b[:])
	}
}

func run(addr, dir string, d time.Duration, streams int) (float64, error) {
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	conns := make([]*tls.Conn, streams)
	for i := range conns {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			return 0, err
		}
		conns[i] = c
	}
	cmd := []byte{'d'}
	if dir == "up" {
		cmd[0] = 'u'
	}
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	deadline := start.Add(d)
	for _, c := range conns {
		wg.Add(1)
		go func(c *tls.Conn) {
			defer wg.Done()
			defer c.Close()
			if _, err := c.Write(cmd); err != nil {
				return
			}
			if dir != "up" {
				c.SetReadDeadline(deadline)
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Read(buf)
					total.Add(int64(n))
					if err != nil {
						return
					}
				}
			}
			// No write deadline: a timed-out write breaks a TLS
			// connection for good, and the report would be lost.
			for time.Now().Before(deadline) {
				if _, err := c.Write(payload[:16<<10]); err != nil {
					break
				}
			}
			c.CloseWrite()
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			var b [8]byte
			if _, err := io.ReadFull(c, b[:]); err == nil {
				total.Add(int64(binary.BigEndian.Uint64(b[:])))
			}
		}(c)
	}
	wg.Wait()
	el := d
	if dir == "up" {
		// Bytes still queued when the deadline passed arrive later;
		// count the time until the last report.
		el = time.Since(start)
	}
	return float64(total.Load()) * 8 / el.Seconds() / 1e6, nil
}
