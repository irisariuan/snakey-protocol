package pass

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// TokenPrefix starts a token string.
const TokenPrefix = "snakey-pass:"

// Token is what an issuing device hands to the guest: the pass id and how
// to reach the server. It holds no private key. It works only for the
// guest whose pin (and Mamba key) the pass was booked for.
type Token struct {
	Version int    `json:"v"`
	ID      string `json:"id"`
	// Issuer names the issuing device, for display.
	Issuer    string `json:"issuer,omitempty"`
	ServerPin string `json:"server_pin"`
	// UseBy is when the pass ends if the guest has not connected (Unix
	// seconds).
	UseBy int64 `json:"use_by"`
	// Viper (QUIC fast path).
	QUICAddr       string `json:"quic_addr,omitempty"`
	QUICServerName string `json:"quic_server_name,omitempty"`
	KnockKey       string `json:"knock_key,omitempty"`
	// Mamba.
	MambaAddr string `json:"mamba_addr,omitempty"`
	MambaKey  string `json:"mamba_key,omitempty"` // server's public key (Mamba and Cobra)
	// Cobra (TCP). It uses the server's Mamba key, MambaKey.
	CobraAddr string `json:"cobra_addr,omitempty"`
	// Boa (WebSocket).
	WSURL    string `json:"ws_url,omitempty"`
	PinOuter bool   `json:"pin_outer,omitempty"`
	// Grace is how many seconds the pass stays good after the guest's
	// session ended: within it the guest may connect again with this
	// token (0: the pass ends with the session).
	Grace int `json:"grace,omitempty"`
	// Order is the transport order to try ("mamba", "cobra", "quic", "ws").
	Order []string `json:"order,omitempty"`
	// Through are the rules of the servers this pass skips, first one
	// first (Service): the guest reaches them only the ordinary way. A
	// destination belongs into the direct session only if Carries says
	// so; the rest is served by a server on the way, or means a network
	// at one of them. A token with rules is version 2, so that a program
	// that does not know them refuses it.
	Through []hop.Rule `json:"through,omitempty"`
}

// Carries reports whether packets to dst pass every server this token
// skips, so that the direct session is a way for them (if the server's
// routes cover dst too).
func (t Token) Carries(dst netip.Addr) bool {
	for _, r := range t.Through {
		if !r.Onward(dst) {
			return false
		}
	}
	return true
}

// String encodes the token.
func (t Token) String() string {
	if t.Version == 0 {
		t.Version = 1
	}
	if len(t.Through) > 0 {
		t.Version = 2
	}
	b, _ := json.Marshal(t)
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Expired reports whether an unused token's time to connect has passed.
func (t Token) Expired(now time.Time) bool {
	return t.UseBy != 0 && now.Unix() >= t.UseBy
}

// ParseToken decodes and checks a token string.
func ParseToken(s string) (Token, error) {
	var t Token
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), TokenPrefix)
	if !ok {
		return t, errors.New("pass: a token starts with " + TokenPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(b, &t) != nil {
		return t, errors.New("pass: the token is damaged")
	}
	if t.Version != 1 && t.Version != 2 {
		return t, fmt.Errorf("pass: token version %d is not understood", t.Version)
	}
	if t.ID == "" {
		return t, errors.New("pass: the token has no id")
	}
	if !auth.ValidPin(t.ServerPin) {
		return t, errors.New("pass: the token has no valid server pin")
	}
	if t.QUICAddr == "" && t.MambaAddr == "" && t.CobraAddr == "" && t.WSURL == "" {
		return t, errors.New("pass: the token names no way to reach the server")
	}
	if t.QUICAddr != "" {
		if _, err := auth.ParseKnockKey(t.KnockKey); err != nil {
			return t, errors.New("pass: the token has a Viper address but no valid knock key")
		}
	}
	if t.MambaAddr != "" {
		if _, err := mamba.ParseKey(t.MambaKey); err != nil {
			return t, errors.New("pass: the token has a Mamba address but no valid server key")
		}
	}
	if t.CobraAddr != "" {
		if _, err := mamba.ParseKey(t.MambaKey); err != nil {
			return t, errors.New("pass: the token has a Cobra address but no valid server key")
		}
	}
	return t, nil
}
