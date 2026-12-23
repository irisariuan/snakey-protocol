package pair

import (
	"embed"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"unicode"
)

// IconNames is the icon set, indexed by icon number (0-63). The pictures
// are in icons/, named NN-name.svg (drawn by the project owner; source:
// snake-app/assets/generic, order from its icons.json). Screens show the
// picture; the name is for screen readers and terminals. Never change the order, or old and
// new programs show different icons for the same pairing.
var IconNames = [64]string{
	"Fork",
	"Gaze",
	"Ouroboros",
	"Sidewinder",
	"Slither",
	"Gateway",
	"Key",
	"Masked",
	"Private Route",
	"Relay",
	"Bore",
	"Depth",
	"Passage",
	"Portal",
	"Through",
	"Exchange",
	"Link",
	"Pair",
	"Plug",
	"Power",
	"Branches",
	"Globe",
	"Hub",
	"Mesh",
	"Signal",
	"Fingerprint",
	"Guardian",
	"Lock",
	"Vault",
	"Verified",
	"Chip",
	"Desktop",
	"Dish",
	"Headphones",
	"Phone",
	"Router",
	"Server",
	"Tower",
	"Anchor",
	"Bridge",
	"Compass",
	"Flag",
	"Home",
	"Pin",
	"Send",
	"Signpost",
	"Bars",
	"Bell",
	"Bolt",
	"Clock",
	"Gauge",
	"Hourglass",
	"Pulse",
	"Rocket",
	"Cloud",
	"Database",
	"File",
	"Folder",
	"Packet",
	"Terminal",
	"Eye",
	"Firewall",
	"Umbrella",
	"User",
}

// ColorNames are the colours of icons to enter, by number. Each has a mark
// of its own that screens draw in the icon's corner, for people who cannot
// tell the colours apart: circle, triangle, square, diamond, plus. Never
// change the order.
var ColorNames = [5]string{"Red", "Yellow", "Green", "Blue", "Purple"}

// IconGroup is icons that belong together.
type IconGroup struct {
	Name  string
	Icons [8]int
}

// IconGroups are all icons in the groups, and the order, in which every
// screen offers them. Unlike the numbers they may change: nothing on the
// wire depends on them.
var IconGroups = [8]IconGroup{
	{"Snakes and Faces", [8]int{0, 1, 2, 3, 4, 7, 60, 63}},
	{"Tunnels", [8]int{10, 11, 12, 13, 5, 14, 15, 39}},
	{"Network", [8]int{16, 17, 9, 20, 22, 23, 21, 24}},
	{"Security", [8]int{6, 27, 28, 25, 26, 8, 29, 61}},
	{"Devices", [8]int{30, 31, 34, 33, 35, 36, 32, 37}},
	{"Travel", [8]int{38, 40, 41, 42, 43, 44, 45, 53}},
	{"Status", [8]int{46, 50, 52, 47, 19, 48, 49, 51}},
	{"Things", [8]int{56, 57, 55, 58, 59, 18, 54, 62}},
}

// GroupOf is the name of the group that icon i is in.
func GroupOf(i int) string {
	for _, g := range IconGroups {
		if slices.Contains(g.Icons[:], i) {
			return g.Name
		}
	}
	return ""
}

// ColorName is the name of colour c.
func ColorName(c int) string {
	if c < 0 || c >= len(ColorNames) {
		return fmt.Sprintf("?%d", c)
	}
	return ColorNames[c]
}

func (c ColorIcon) String() string { return ColorName(c.Color) + " " + IconName(c.Icon) }

//go:embed icons/*.svg
var iconFiles embed.FS

// IconName is the name of icon i.
func IconName(i int) string {
	if i < 0 || i >= len(IconNames) {
		return fmt.Sprintf("?%d", i)
	}
	return IconNames[i]
}

// IconSVG is the SVG picture of icon i (32x32 view box).
func IconSVG(i int) ([]byte, error) {
	m, err := fs.Glob(iconFiles, fmt.Sprintf("icons/%02d-*.svg", i))
	if err != nil || len(m) != 1 {
		return nil, fmt.Errorf("pair: no icon %d", i)
	}
	return iconFiles.ReadFile(m[0])
}

// ParseIcons reads the icons a person typed, in order, each as its colour
// and its name: separated by spaces, commas or dots, in any case, each
// word cut short as long as only one fits.
func ParseIcons(s string) (Entered, error) {
	var out Entered
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == '.' || r == '·'
	})
	n := 0
	for i := 0; i < len(words); i++ {
		color, err := named(words[i], "color", ColorNames[:])
		if err != nil {
			return out, fmt.Errorf("each icon starts with its color, as in \"red key\": %w", err)
		}
		if i++; i == len(words) {
			return out, fmt.Errorf("the icon after %q is missing", words[i-1])
		}
		icon, err := named(words[i], "icon", IconNames[:])
		if err != nil {
			return out, err
		}
		// "Private Route" is one icon.
		if _, second, two := strings.Cut(strings.ToLower(IconNames[icon]), " "); two && i+1 < len(words) && words[i+1] == second {
			i++
		}
		if n < EntryCount {
			out[n] = ColorIcon{Icon: icon, Color: color}
		}
		n++
	}
	if n != EntryCount {
		return out, fmt.Errorf("type the %d icons with their colors, in order (that was %d)", EntryCount, n)
	}
	return out, nil
}

// named finds the one of names that word is, or is the start of.
func named(word, what string, names []string) (int, error) {
	var found []int
	var could []string
	for i, name := range names {
		low := strings.ToLower(name)
		if low == word {
			return i, nil
		}
		if strings.HasPrefix(low, word) {
			found = append(found, i)
			could = append(could, name)
		}
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("no %s is called %q", what, word)
	case 1:
		return found[0], nil
	}
	return 0, fmt.Errorf("%q can be %s", word, strings.Join(could, " or "))
}
