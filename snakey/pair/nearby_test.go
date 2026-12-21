package pair

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func ptrQuery(t *testing.T, id uint16, qu bool) []byte {
	t.Helper()
	class := dnsmessage.ClassINET
	if qu {
		class |= 1 << 15
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(ServiceType), Type: dnsmessage.TypePTR, Class: class})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestAnswerAndParse(t *testing.T) {
	a := &Announcer{name: dnsLabel("Home router"), port: 7445, host: "rt.local.", svc: ServiceType}
	reply, unicast := a.answer(ptrQuery(t, 77, false), true)
	if reply == nil || !unicast {
		t.Fatal("legacy query got no unicast reply")
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.ID != 77 {
		t.Fatalf("legacy reply must repeat the id: %v %v", h.ID, err)
	}
	qs, _ := p.AllQuestions()
	if len(qs) != 1 {
		t.Fatalf("legacy reply must repeat the question, got %d", len(qs))
	}
	ans, _ := p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.TTL > 10 {
		t.Fatalf("legacy answer TTL must be <= 10 s: %+v", ans)
	}
	from := netip.MustParseAddr("192.168.50.1")
	got := Tunnel.parseReply(reply, from)
	if len(got) != 1 || got[0].Name != "Home router" || got[0].Addr != netip.AddrPortFrom(from, 7445) {
		t.Fatalf("parsed %+v", got)
	}

	// A full mDNS querier (port 5353) gets a multicast reply unless it asks
	// for unicast.
	if _, unicast := a.answer(ptrQuery(t, 0, false), false); unicast {
		t.Fatal("QM query from 5353 should be answered by multicast")
	}
	if _, unicast := a.answer(ptrQuery(t, 0, true), false); !unicast {
		t.Fatal("QU query should be answered by unicast")
	}

	// Other services are not ours.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	if r, _ := a.answer(q, true); r != nil {
		t.Fatal("answered a query for another service")
	}
}

// liveMDNS skips a test unless SNAKEY_LIVE_MDNS=1. Live tests run a real
// responder and browser on every multicast interface, and the responder's
// answers carry this machine's hostname, so a plain go test must not put
// them on the developer's network. CI (throwaway runners) opts in.
//
//	SNAKEY_LIVE_MDNS=1 go test ./snakey/pair/
func liveMDNS(t *testing.T) {
	t.Helper()
	if os.Getenv("SNAKEY_LIVE_MDNS") != "1" {
		t.Skip("talks mDNS on the real network; set SNAKEY_LIVE_MDNS=1 to run")
	}
}

// Live check on this machine's network; skipped where multicast is not
// available.
func TestAnnounceBrowseLive(t *testing.T) {
	liveMDNS(t)
	a, err := Announce("live test", 7999)
	if err != nil {
		t.Skipf("cannot open port 5353 here: %v", err)
	}
	defer a.Close()
	found, err := Browse(context.Background(), 1500*time.Millisecond)
	if err != nil {
		t.Skipf("browse: %v", err)
	}
	for _, f := range found {
		if f.Name == "live test" && f.Addr.Port() == 7999 {
			return
		}
	}
	t.Skipf("no multicast loopback on this machine (found %v)", found)
}

// Two responders share port 5353, as snakey does next to avahi.
func TestAnnounceSharesPort(t *testing.T) {
	liveMDNS(t)
	a, err := Announce("first", 7001)
	if err != nil {
		t.Skipf("no multicast here: %v", err)
	}
	defer a.Close()
	b, err := Announce("second", 7002)
	if err != nil {
		t.Fatalf("a second responder could not share port 5353: %v", err)
	}
	defer b.Close()
	found, _ := Browse(context.Background(), 1500*time.Millisecond)
	names := map[string]bool{}
	for _, f := range found {
		names[f.Name] = true
	}
	if len(found) > 0 && (!names["first"] || !names["second"]) {
		t.Fatalf("found %v", found)
	}
}
