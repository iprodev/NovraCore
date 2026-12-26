// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// What a network lets the server's ports through is known by network, to all
// the ways there, and to the next run; not on one without a name, nor a day
// later.
func TestPortLimitsAreKeptByNetwork(t *testing.T) {
	now := time.Now()
	learned := func(after int, at time.Time) udpway.Learned {
		at = at.UTC().Truncate(time.Second)
		return udpway.Learned{After: after, Known: 2, Stops: []udpway.Stop{{At: at, Packets: 3 * after, Call: true}}, Calls: 2, Plain: 3 * after, Judged: at}
	}
	mem := &keptMemory{}
	raw, _ := json.Marshal(map[string]udpway.Learned{
		"mobile 432-11": learned(15, now.Add(-2*time.Hour)),
		"wifi 1a2b":     learned(20, now.Add(-time.Hour)),
		"wifi old":      learned(25, now.Add(-25*time.Hour)),
	})
	mem.Keep(portsName, raw)
	network := "mobile 432-11"
	e := New(Config{Memory: mem, Network: func() string { return network }})
	on := func(name string) *udpway.Limits {
		network = name
		e.onNetwork.at = time.Time{} // looked at anew
		return e.envAlone(config.Chain{}).PortLimits()
	}
	if l := on("mobile 432-11"); l.Learned().After != 15 || on("mobile 432-11") != l {
		t.Errorf("on the mobile network: %+v", l.Learned())
	}
	if l := on("wifi old"); l.Learned().After != 0 {
		t.Errorf("a day later: %+v", l.Learned())
	}
	if l := on("wifi new"); l.Learned().After != 0 {
		t.Errorf("on a network not known: %+v", l.Learned())
	}
	ports := e.limits.ports[""]
	ports.nets[""] = udpway.NewLimits(learned(30, now), nil, nil)
	if on("").Learned().After != 30 {
		t.Error("on one without a name it is not known for this run")
	}
	ports.keep(e)
	var kept map[string]udpway.Learned
	if err := json.Unmarshal(mem.Kept(portsName), &kept); err != nil {
		t.Fatal(err)
	}
	if want := map[string]udpway.Learned{"mobile 432-11": learned(15, now.Add(-2*time.Hour)), "wifi 1a2b": learned(20, now.Add(-time.Hour))}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %+v, want %+v", kept, want)
	}
}

// The server is told how often a QUIC way went on over another of its ports,
// how many the network had stopped, after how many packets each, and whether
// it helped that the next began as a call does.
func TestPortsAreTold(t *testing.T) {
	c := novraChain(t, "quic", map[string]any{"server": "s.example.org:443", "obfs": "x"})
	count := wire.Count{PacketsUp: 30, PacketsDown: 40, Ports: &wire.Ports{Moves: 12, Stops: 2, After: []int{45, 51}}}
	try, ok := tryOf(c, attempt{proof: proof{health: healthy, lived: time.Minute, count: count}})
	if !ok || try.Way != quicObfs || try.Moves != 12 || try.Stops != 2 || !reflect.DeepEqual(try.StopsAt, []int{45, 51}) {
		t.Errorf("told %+v", try)
	}
	raw, _ := json.Marshal(try)
	var back relay.Try
	if json.Unmarshal(raw, &back) != nil || !reflect.DeepEqual(back, try) {
		t.Errorf("as JSON: %s", raw)
	}
	for calls, want := range map[int]string{0: "", 1: "helped", -1: "no"} {
		count.Ports.Calls = calls
		if try, _ := tryOf(c, attempt{proof: proof{health: healthy, count: count}}); try.STUN != want {
			t.Errorf("whether ports that begin as calls help, %d, is told as %q", calls, try.STUN)
		}
	}
	count.Ports = nil
	if try, _ := tryOf(c, attempt{proof: proof{health: healthy, count: count}}); try.Moves != 0 || try.StopsAt != nil {
		t.Errorf("of a way that kept its port: %+v", try)
	}
}
