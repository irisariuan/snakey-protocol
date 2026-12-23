package main

import (
	"strings"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

func TestPrintPath(t *testing.T) {
	path := func(passes ...bool) (out []pass.PathHop) {
		for i, p := range passes {
			out = append(out, pass.PathHop{Name: string(rune('a' + i)), Kind: "server", Asker: string(rune('a' + i - 1)), Passes: p})
		}
		out[0].Asker = "me"
		out[len(out)-1].End = pass.WhyLast
		return out
	}
	for _, c := range []struct {
		path []pass.PathHop
		want string
	}{
		{path(true, true, true), `
└▶ server a   can be skipped
   └▶ server b   can be skipped
      └▶ server c   fast hop can go straight here; last server`},
		{path(true, true, false), `
└▶ server a   can be skipped
   └▶ server b   fast hop can go straight here
      └▶ server c   cannot be reached straight: passes are off here for "b"; last server`},
		{path(true, false, true), `
└▶ server a   cannot be skipped
   └▶ server b   cannot be reached straight: passes are off here for "a"
      └▶ server c   last server`},
		{path(false, false), `
└▶ server a   cannot be skipped: passes are off here for "me"
   └▶ server b   cannot be reached straight: passes are off here for "a"; last server`},
		{path(false), `
└▶ server a   last server`},
	} {
		var b strings.Builder
		printPath(&b, c.path)
		if got := strings.TrimSuffix(b.String(), "\n"); got != "this machine"+c.want {
			t.Errorf("got\n%s\nwant\nthis machine%s", got, c.want)
		}
	}
}
