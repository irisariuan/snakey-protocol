package pairterm

import (
	"bytes"
	"strings"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The dots of each icon are there, and drawn as wide as the caption row.
func TestIconArt(t *testing.T) {
	seen := map[[iconRows]string]int{}
	for n := range pair.IconNames {
		art := iconArt(n)
		if other, ok := seen[art]; ok {
			t.Errorf("icons %d and %d look the same", n, other)
		}
		seen[art] = n
		for _, line := range art {
			if len([]rune(line)) != iconCols {
				t.Errorf("icon %d: %q", n, line)
			}
		}
	}
	var out bytes.Buffer
	draw(&out, []int{6, 0}, func(i int) int { return i - 1 }, func(int) string { return "x" })
	if lines := strings.Split(out.String(), "\n"); len(lines) != iconRows+2 || !strings.Contains(lines[0], "\x1b[38;5;203m") {
		t.Errorf("%q", out.String())
	}
}
