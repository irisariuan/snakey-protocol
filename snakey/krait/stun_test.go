package krait

import (
	"bytes"
	"net/netip"
	"testing"
)

// The sample messages of RFC 5769 (§2.1 to 2.3).
const (
	vectorPassword = "VOkJxbRl1RmTxUk/WvJxBt"
	vectorRequest  = "\x00\x01\x00\x58\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae" +
		"\x80\x22\x00\x10STUN test client\x00\x24\x00\x04\x6e\x00\x01\xff" +
		"\x80\x29\x00\x08\x93\x2f\xf9\xb1\x51\x26\x3b\x36" +
		"\x00\x06\x00\x09\x65\x76\x74\x6a\x3a\x68\x36\x76\x59\x20\x20\x20" +
		"\x00\x08\x00\x14\x9a\xea\xa7\x0c\xbf\xd8\xcb\x56\x78\x1e\xf2\xb5\xb2\xd3\xf2\x49\xc1\xb5\x71\xa2" +
		"\x80\x28\x00\x04\xe5\x7a\x3b\xcf"
	vectorResponse4 = "\x01\x01\x00\x3c\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae" +
		"\x80\x22\x00\x0b\x74\x65\x73\x74\x20\x76\x65\x63\x74\x6f\x72\x20" +
		"\x00\x20\x00\x08\x00\x01\xa1\x47\xe1\x12\xa6\x43" +
		"\x00\x08\x00\x14\x2b\x91\xf5\x99\xfd\x9e\x90\xc3\x8c\x74\x89\xf9\x2a\xf9\xba\x53\xf0\x6b\xe7\xd7" +
		"\x80\x28\x00\x04\xc0\x7d\x4c\x96"
	vectorResponse6 = "\x01\x01\x00\x48\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae" +
		"\x80\x22\x00\x0b\x74\x65\x73\x74\x20\x76\x65\x63\x74\x6f\x72\x20" +
		"\x00\x20\x00\x14\x00\x02\xa1\x47\x01\x13\xa9\xfa\xa5\xd3\xf1\x79\xbc\x25\xf4\xb5\xbe\xd2\xb9\xd9" +
		"\x00\x08\x00\x14\xa3\x82\x95\x4e\x4b\xe6\x7b\xf1\x17\x84\xc9\x7c\x82\x92\xc2\x75\xbf\xe3\xed\x41" +
		"\x80\x28\x00\x04\xc8\xfb\x0b\x4c"
)

func TestSTUNVectors(t *testing.T) {
	for _, v := range []struct{ name, raw, user, mapped string }{
		{"request", vectorRequest, "evtj:h6vY", ""},
		{"response IPv4", vectorResponse4, "", "192.0.2.1:32853"},
		{"response IPv6", vectorResponse6, "", "[2001:db8:1234:5678:11:2233:4455:6677]:32853"},
	} {
		m, ok := parseSTUN([]byte(v.raw))
		if !ok || !m.fingerprint || !m.signedWith(vectorPassword) || m.signedWith("another password") {
			t.Fatalf("%s: ok %v, fingerprint %v, signed %v", v.name, ok, m.fingerprint, m.signedWith(vectorPassword))
		}
		if m.username != v.user {
			t.Errorf("%s: user %q", v.name, m.username)
		}
		if v.mapped != "" && m.mapped != netip.MustParseAddrPort(v.mapped) {
			t.Errorf("%s: address %s, want %s", v.name, m.mapped, v.mapped)
		}
	}
}

// What the builder makes must equal the sample byte for byte, where the
// sample pads with the same bytes (its padding is spaces).
func TestSTUNBuild(t *testing.T) {
	m, _ := parseSTUN([]byte(vectorResponse6))
	b := newSTUN(bindingSuccess, m.id)
	b.addAddr(m.mapped)
	out := b.finish(vectorPassword)
	if at := bytes.Index([]byte(vectorResponse6), []byte("\x00\x20\x00\x14")); !bytes.Contains(out, []byte(vectorResponse6)[at:at+24]) {
		t.Error("XOR-MAPPED-ADDRESS differs from the sample")
	}
	got, ok := parseSTUN(out)
	if !ok || got.mapped != m.mapped || !got.signedWith(vectorPassword) || !got.fingerprint {
		t.Fatalf("own message does not read back: %+v", got)
	}
	for i := range out {
		bad := bytes.Clone(out)
		bad[i] ^= 1
		if m, ok := parseSTUN(bad); ok && m.fingerprint {
			t.Fatalf("a message with byte %d changed was taken", i)
		}
	}
}

func FuzzParseSTUN(f *testing.F) {
	f.Add([]byte(vectorRequest))
	f.Add([]byte(vectorResponse4))
	f.Add([]byte(vectorResponse6))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, ok := parseSTUN(b); ok {
			m.signedWith("x")
		}
	})
}
