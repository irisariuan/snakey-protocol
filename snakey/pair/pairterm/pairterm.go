// Package pairterm shows the pairing icons in a terminal. The apps and the
// router page show only pictures, so a terminal on either side draws them
// too, next to the names that are typed.
package pairterm

import (
	_ "embed"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// iconDots are the icons as 24 x 24 dots (scripts/icon-dots.js).
//
//go:embed icons.dots
var iconDots []byte

const (
	dotSize  = 24
	iconCols = dotSize / 2 // a Braille character is 2 x 4 dots
	cellCols = iconCols + 1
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

// draws says whether pictures make sense on w: not in a
// file, nor on a Linux text console, whose font has no Braille.
func draws(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	term := os.Getenv("TERM")
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && term != "" && term != "dumb" && term != "linux"
}

// draw draws icons next to each other, each in the colour that
// color gives for its place (-1: none), with a caption under it.
func draw(w io.Writer, icons []int, color func(i int) int, caption func(i int) string) {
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
			b.WriteString("  " + paint(i, art[i][row]) + " ")
		}
		fmt.Fprintln(w, b.String())
	}
	var b strings.Builder
	for i := range art {
		name := []rune(caption(i))
		pad := max(0, cellCols-len(name))
		b.WriteString("  " + strings.Repeat(" ", pad/2) + string(name) + strings.Repeat(" ", pad-pad/2))
	}
	fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
}

// Entered shows the icons to enter on the device.
func Entered(w io.Writer, icons pair.Entered) {
	names := make([]string, len(icons))
	groups := make([]string, len(icons))
	numbers := make([]int, len(icons))
	for i, c := range icons {
		names[i], groups[i], numbers[i] = c.String(), pair.GroupOf(c.Icon), c.Icon
	}
	fmt.Fprintln(w)
	if draws(w) {
		draw(w, numbers, func(i int) int { return icons[i].Color }, func(i int) string { return pair.ColorName(icons[i].Color) })
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "    %s\n", strings.Join(names, " · "))
	fmt.Fprintln(w)
	fmt.Fprintf(w, "The groups they are in on the device: %s.\n", strings.Join(groups, ", "))
}

// All lists every icon with its name, in the groups that all
// screens use.
func All(w io.Writer) {
	for _, g := range pair.IconGroups {
		fmt.Fprintln(w)
		fmt.Fprintln(w, g.Name)
		if !draws(w) {
			names := make([]string, len(g.Icons))
			for i, n := range g.Icons {
				names[i] = pair.IconName(n)
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(names, ", "))
			continue
		}
		for half := g.Icons[:]; len(half) > 0; half = half[4:] {
			draw(w, half[:4], func(int) int { return -1 }, func(i int) string { return pair.IconName(half[i]) })
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Colors: %s.\n", strings.Join(pair.ColorNames[:], ", "))
}
