// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"testing"

	"github.com/iprodev/novracore/internal/bbr"
	quic "github.com/iprodev/novracore/internal/quicgo"
)

// Both ends of the ways over QUIC and over HTTP/3 send by the core's own congestion control,
// each connection by one of its own.
func TestWhatQUICSendsBy(t *testing.T) {
	for name, cfg := range map[string]*quic.Config{"quic": QUICConfig(false), "quic, scrambled": QUICConfig(true), "HTTP/3": H3Config()} {
		if cfg.NewCongestionController == nil {
			t.Errorf("%s sends by quic-go's own", name)
			continue
		}
		a, b := cfg.NewCongestionController(), cfg.NewCongestionController()
		if _, ok := a.(*bbr.Control); !ok || a == b {
			t.Errorf("%s: %T, and the same for two connections: %v", name, a, a == b)
		}
	}
}
