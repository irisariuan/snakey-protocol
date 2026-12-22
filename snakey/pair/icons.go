package pair

import (
	"embed"
	"fmt"
	"io/fs"
	"strings"
	"unicode"
)

// IconNames is the icon set, indexed by icon number (0-63). The pictures
// are in icons/, named NN-name.svg (drawn by the project owner; source:
// snake-app/assets/generic, order from its icons.json). Each screen shows
// the picture with this name under it. Never change the order, or old and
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

// ParseIcons reads the icons a person typed by name, in order: separated
// by spaces, commas or dots, in any case, each cut short as long as only
// one icon starts that way.
func ParseIcons(s string) (Icons, error) {
	var out Icons
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == '.' || r == '·'
	})
	n := 0
	for i := 0; i < len(words); i++ {
		icon, err := iconNamed(words[i])
		if err != nil {
			return out, err
		}
		// "Private Route" is one icon.
		if _, second, two := strings.Cut(strings.ToLower(IconNames[icon]), " "); two && i+1 < len(words) && words[i+1] == second {
			i++
		}
		if n < IconCount {
			out[n] = icon
		}
		n++
	}
	if n != IconCount {
		return out, fmt.Errorf("type the %d icons, in order (that was %d)", IconCount, n)
	}
	return out, nil
}

func iconNamed(word string) (int, error) {
	var found []int
	var names []string
	for i, name := range IconNames {
		name = strings.ToLower(name)
		if name == word {
			return i, nil
		}
		if strings.HasPrefix(name, word) {
			found = append(found, i)
			names = append(names, IconNames[i])
		}
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("no icon is called %q", word)
	case 1:
		return found[0], nil
	}
	return 0, fmt.Errorf("%q can be %s", word, strings.Join(names, " or "))
}
