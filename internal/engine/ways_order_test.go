// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// The way kept ready beside the chosen one is another kind of way before
// it is the same way in another form, and a way over DNS only after every
// other: QUIC beside TLS, then TLS in pieces, then DNS.
func TestTheNextWayIsAnotherKind(t *testing.T) {
	chain := func(session string, more map[string]any) config.Chain {
		o := map[string]any{"type": session, "server_key": "s", "user_key": "u"}
		for k, v := range more {
			o[k] = v
		}
		raw, _ := json.Marshal(o)
		var st config.Stage
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		var exit, carrier config.Stage
		json.Unmarshal([]byte(`{"type":"relay"}`), &exit)
		json.Unmarshal([]byte(`{"type":"direct"}`), &carrier)
		return config.Chain{Exit: exit, Session: &st, Carrier: carrier}
	}
	p := config.Profile{Chains: []config.Chain{
		chain("tls", map[string]any{"fragment": false}),
		chain("tls", map[string]any{"fragment": true}),
		chain("quic", nil),
		chain("noise-kcp", nil),
	}}
	e := &Engine{}
	at := lookReply{index: 0, profile: p}
	now := time.Now()
	var extras []*extra
	for _, want := range []int{2, 1, 3, 0} {
		got := e.nextWay(at, config.WaysStandby, extras, nil, now)
		if got != want {
			t.Fatalf("with %d kept ready the next is %d, not %d", len(extras), got, want)
		}
		if got != at.index {
			extras = append(extras, &extra{index: got})
		}
	}
	if got := e.nextWay(at, config.WaysSplit, nil, nil, now); got != 0 {
		t.Errorf("split begins with the chosen chain, not %d", got)
	}
	// The chain chosen over DNS: the others first, in split too.
	at.index = 3
	if got := e.nextWay(at, config.WaysSplit, nil, nil, now); got != 0 {
		t.Errorf("split, the chosen chain over DNS, the first kept is %d, not 0", got)
	}
	if got := e.nextWay(at, config.WaysStandby, nil, nil, now); got != 0 {
		t.Errorf("standby, the chosen chain over DNS, the first kept is %d, not 0", got)
	}
}
