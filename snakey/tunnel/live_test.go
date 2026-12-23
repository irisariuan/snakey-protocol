package tunnel

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// TestRunAfterRefresh: a session that got its parameters before a refresh
// and starts after it does not keep the old ones.
func TestRunAfterRefresh(t *testing.T) {
	s := newFakeSession("10.99.0.2/32", false)
	e := &Endpoint{
		Lookup: func(auth.Device) (Params, bool) {
			p := s.Params()
			p.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			return p, true
		},
		Serve: func(Session) error {
			select {
			case <-s.closed: // it cannot take changes, so it connects again
			case <-time.After(5 * time.Second):
				t.Error("the session went on with its old routes")
			}
			return nil
		},
	}
	e.Refresh()
	if err := e.Run(auth.Device{Name: "phone"}, s); err != nil {
		t.Fatal(err)
	}
}
