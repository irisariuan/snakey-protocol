package main

import (
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

// TestTokenCarriesCobra checks that a pass hands over the issuing
// device's Cobra address, and that the guest's config uses it.
func TestTokenCarriesCobra(t *testing.T) {
	is := pass.Issued{ID: "p1", UseBy: time.Unix(100, 0)}
	issuer := &clientConfig{
		ServerPin:  "pin",
		Mamba:      &mambaClientConfig{Addr: "h:7443", ServerKey: "SK", Key: "issuer-private"},
		Cobra:      &cobraClientConfig{Addr: "h:7443"},
		WS:         &wsClientConfig{URL: "wss://h/x"},
		Transports: []string{"mamba", "cobra", "boa"},
	}
	tok := tokenFor(issuer, is, true)
	if tok.CobraAddr != "h:7443" || tok.MambaKey != "SK" || !slices.Equal(tok.Order, []string{"mamba", "cobra", "ws"}) {
		t.Fatalf("token: %+v", tok)
	}
	c := clientFromToken(tok, "g.crt", "g.key", "guest-private")
	if c.Cobra == nil || c.Cobra.Addr != "h:7443" || c.Cobra.Key != "" || c.Mamba == nil || c.Mamba.Key != "guest-private" {
		t.Fatalf("guest: %+v %+v", c.Mamba, c.Cobra)
	}
	if !slices.Equal(c.Transports, []string{"mamba", "cobra", "ws"}) {
		t.Fatalf("guest order: %v", c.Transports)
	}

	// Booked without a Mamba key: neither Mamba nor Cobra can work.
	tok = tokenFor(issuer, is, false)
	if tok.CobraAddr != "" || tok.MambaAddr != "" || !slices.Equal(tok.Order, []string{"ws"}) {
		t.Fatalf("no mamba key: %+v", tok)
	}

	// Cobra without Mamba: the key comes from the cobra block, and the
	// guest keeps its own copy.
	issuer = &clientConfig{ServerPin: "pin", Cobra: &cobraClientConfig{Addr: "h:7443", ServerKey: "SK", Key: "issuer-private"}}
	tok = tokenFor(issuer, is, true)
	if tok.CobraAddr != "h:7443" || tok.MambaKey != "SK" || tok.MambaAddr != "" {
		t.Fatalf("cobra only: %+v", tok)
	}
	c = clientFromToken(tok, "g.crt", "g.key", "guest-private")
	if c.Mamba != nil || c.Cobra == nil || c.Cobra.ServerKey != "SK" || c.Cobra.Key != "guest-private" {
		t.Fatalf("cobra only guest: %+v", c.Cobra)
	}
	// Without the guest's Mamba key there is no Cobra, and the order
	// drops it.
	tok.Order = []string{"cobra", "quic"}
	if c = clientFromToken(tok, "g.crt", "g.key", ""); c.Cobra != nil || !slices.Equal(c.Transports, []string{"quic"}) {
		t.Fatalf("no guest key: %+v %v", c.Cobra, c.Transports)
	}
}
