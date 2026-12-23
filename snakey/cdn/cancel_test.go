package cdn

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// A dial that is cancelled ends at once, also when the server is silent
// after the handshake.
func TestCancelledDialEnds(t *testing.T) {
	serverID, serverPin := testkit.Identity(t, "server")
	clientID, clientPin := testkit.Identity(t, "phone")
	allow, err := auth.NewAllowList([]auth.Device{{Name: "phone", Pin: clientPin}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cancelled, over := make(chan time.Time, 1), make(chan struct{})
	hs := httptest.NewServer(Handler(secretPath, &tunnel.Endpoint{Identity: serverID, Allow: allow,
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			time.Sleep(50 * time.Millisecond) // the client waits for the parameters by then
			cancelled <- time.Now()
			cancel()
			<-over
			return tunnel.Params{}, false
		}}))
	defer hs.Close()
	defer close(over)
	_, err = Dial(ctx, Target{URL: "ws" + strings.TrimPrefix(hs.URL, "http") + secretPath}, &tunnel.Dialer{Identity: clientID, ServerPin: serverPin})
	if err == nil {
		t.Fatal("connected")
	}
	if d := time.Since(<-cancelled); d > 500*time.Millisecond {
		t.Errorf("ended %v after the cancel: %v", d, err)
	}
}
