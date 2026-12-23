package main

import (
	_ "embed"
	"os"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The pairing icons in a terminal. The apps and the router page show only
// pictures, so a terminal on either side draws them too, next to the names
// that are typed.

// iconDots are the icons as 24 x 24 dots (scripts/icon-dots.js).
//
//go:embed icons.dots
var iconDots []byte

const (
	dotSize  = 24
	iconCols = dotSize / 2 // a Braille character is 2 x 4 dots
	iconRows = dotSize / 4
)

// iconArt is icon n in Braille characters.
func iconArt(n int) [iconRows]string {
	on := func(x, y int) bool {
		i := (n*dotSize+y)*dotSize + x
		return iconDots[i>>3]&(0x80>>(i&7)) != 0
	}
	// The bit of each dot in U+2800..U+28FF, by row and column.
	bits := [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	var out [iconRows]string
	for row := range out {
		var b strings.Builder
		for col := range iconCols {
			r := rune(0x2800)
			for y, line := range bits {
				for x, bit := range line {
					if on(col*2+x, row*4+y) {
						r |= bit
					}
				}
			}
			b.WriteRune(r)
		}
		out[row] = b.String()
	}
	return out
}

// colorCodes are the terminal colours of pair.ColorNames (256 colours).
var colorCodes = [len(pair.ColorNames)]string{"203", "220", "78", "75", "177"}

// draws says whether pictures make sense on the wizard's output: not in a
// file, nor on a Linux text console, whose font has no Braille.
func (w *wizard) draws() bool {
	f, ok := w.out.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	term := os.Getenv("TERM")
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && term != "" && term != "dumb" && term != "linux"
}

// drawIcons draws icons next to each other, each in the colour that
// color gives for its place (-1: none), with a caption under it.
func (w *wizard) drawIcons(icons []int, color func(i int) int, caption func(i int) string) {
	paint := func(i int, s string) string {
		if c := color(i); c >= 0 && os.Getenv("NO_COLOR") == "" {
			return "\x1b[38;5;" + colorCodes[c] + "m" + s + "\x1b[0m"
		}
		return s
	}
	art := make([][iconRows]string, len(icons))
	for i, n := range icons {
		art[i] = iconArt(n)
	}
	for row := range iconRows {
		var b strings.Builder
		for i := range art {
			b.WriteString("  " + paint(i, art[i][row]))
		}
		w.say("%s", b.String())
	}
	var b strings.Builder
	for i := range art {
		name := []rune(caption(i))
		pad := max(0, iconCols-len(name))
		b.WriteString("  " + strings.Repeat(" ", pad/2) + string(name) + strings.Repeat(" ", pad-pad/2))
	}
	w.say("%s", strings.TrimRight(b.String(), " "))
}

// sayEntered shows the icons to enter on the device.
func sayEntered(w *wizard, icons pair.Entered) {
	names := make([]string, len(icons))
	groups := make([]string, len(icons))
	numbers := make([]int, len(icons))
	for i, c := range icons {
		names[i], groups[i], numbers[i] = c.String(), pair.GroupOf(c.Icon), c.Icon
	}
	w.say("")
	if w.draws() {
		w.drawIcons(numbers, func(i int) int { return icons[i].Color }, func(i int) string { return pair.ColorName(icons[i].Color) })
		w.say("")
	}
	w.say("    %s", strings.Join(names, " · "))
	w.say("")
	w.say("The groups they are in on the device: %s.", strings.Join(groups, ", "))
}

// sayAllIcons lists every icon with its name, in the groups that all
// screens use.
func sayAllIcons(w *wizard) {
	for _, g := range pair.IconGroups {
		w.say("")
		w.say("%s", g.Name)
		if !w.draws() {
			names := make([]string, len(g.Icons))
			for i, n := range g.Icons {
				names[i] = pair.IconName(n)
			}
			w.say("  %s", strings.Join(names, ", "))
			continue
		}
		for half := g.Icons[:]; len(half) > 0; half = half[4:] {
			w.drawIcons(half[:4], func(int) int { return -1 }, func(i int) string { return pair.IconName(half[i]) })
		}
	}
	w.say("")
	w.say("Colors: %s.", strings.Join(pair.ColorNames[:], ", "))
}
