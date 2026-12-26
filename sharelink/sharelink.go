// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sharelink is for programs built on the core that handle share links and do not run a
// server themselves, as a panel: the same link packed closer, and what a link holds.
package sharelink

import (
	"encoding/json"
	"fmt"

	"github.com/iprodev/novracore/internal/config"
)

// Short is link, of either packing, packed closer, for what a person copies and for a QR code
// (config.EncodeShortLink): clients read it from core v0.89 on. What a client fetches by itself
// keeps to the packing they all read.
func Short(link string) (string, error) {
	p, err := config.DecodeLink(link)
	if err != nil {
		return "", fmt.Errorf("sharelink: %w", err)
	}
	return config.EncodeShortLink(p)
}

// Profile is the profile that link holds, of either packing, as JSON.
func Profile(link string) ([]byte, error) {
	p, err := config.DecodeLink(link)
	if err != nil {
		return nil, fmt.Errorf("sharelink: %w", err)
	}
	return json.Marshal(p)
}
