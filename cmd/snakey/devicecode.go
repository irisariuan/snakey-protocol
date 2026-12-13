package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// deviceCodePrefix starts a device code: what a device that made its own
// key hands to the server's owner, as one line to copy. It is the reverse
// of an invite: the invite goes from the server to the device, the code
// comes back. It holds only public keys (the pin and the Mamba public
// key), so one paste brings both and the Mamba key cannot be left out.
const deviceCodePrefix = "snakey-device:"

type deviceCode struct {
	Version int    `json:"v"`
	Name    string `json:"name,omitempty"`
	Pin     string `json:"pin"`
	// MambaKey is the device's Mamba public key, if it has one.
	MambaKey string `json:"mamba_key,omitempty"`
}

func (d deviceCode) String() string {
	b, _ := json.Marshal(d)
	return deviceCodePrefix + base64.RawURLEncoding.EncodeToString(b)
}

func isDeviceCode(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), deviceCodePrefix)
}

func parseDeviceCode(s string) (deviceCode, error) {
	var d deviceCode
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), deviceCodePrefix)
	if !ok {
		return d, errors.New("a device code starts with " + deviceCodePrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(b, &d) != nil {
		return d, errors.New("the device code is damaged; copy the whole line")
	}
	if d.Version != 1 {
		return d, fmt.Errorf("this device code is version %d; this program understands version 1", d.Version)
	}
	if !auth.ValidPin(d.Pin) {
		return d, errors.New("the device code has no valid pin")
	}
	if d.MambaKey != "" {
		if _, err := mamba.ParseKey(d.MambaKey); err != nil {
			return d, errors.New("the device code has no valid Mamba key")
		}
	}
	return d, nil
}
