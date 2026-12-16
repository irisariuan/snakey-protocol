package pair

import (
	"embed"
	"fmt"
	"io/fs"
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
