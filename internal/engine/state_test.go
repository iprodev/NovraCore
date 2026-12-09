// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"errors"
	"testing"
)

var allStates = []State{
	StateIdle, StateConnecting, StateConnected,
	StateReconnecting, StateDisconnecting, StateFailed,
}

var allEvents = []Event{
	EventConnect, EventValidated, EventFailed,
	EventPathLost, EventDisconnect, EventStopped,
}

// want mirrors the table in docs/ARCHITECTURE.md, section 10. It is written
// out independently of the implementation so that a change to either one
// alone fails this test.
var want = map[State]map[Event]State{
	StateIdle: {
		EventConnect: StateConnecting,
	},
	StateConnecting: {
		EventValidated:  StateConnected,
		EventFailed:     StateFailed,
		EventDisconnect: StateDisconnecting,
	},
	StateConnected: {
		EventPathLost:   StateReconnecting,
		EventDisconnect: StateDisconnecting,
	},
	StateReconnecting: {
		EventValidated:  StateConnected,
		EventFailed:     StateFailed,
		EventDisconnect: StateDisconnecting,
	},
	StateDisconnecting: {
		EventStopped: StateIdle,
	},
	StateFailed: {
		EventConnect:    StateConnecting,
		EventDisconnect: StateDisconnecting,
	},
}

func TestNextCoversEveryPair(t *testing.T) {
	for _, s := range allStates {
		for _, e := range allEvents {
			got, err := Next(s, e)
			to, allowed := want[s][e]
			switch {
			case allowed && err != nil:
				t.Errorf("Next(%s, %s): unexpected error %v", s, e, err)
			case allowed && got != to:
				t.Errorf("Next(%s, %s) = %s, want %s", s, e, got, to)
			case !allowed && !errors.Is(err, ErrInvalidTransition):
				t.Errorf("Next(%s, %s) = %s, %v; want ErrInvalidTransition", s, e, got, err)
			case !allowed && got != s:
				t.Errorf("Next(%s, %s) changed state to %s on error", s, e, got)
			}
		}
	}
}

func TestEveryActiveStateCanDisconnect(t *testing.T) {
	for _, s := range []State{StateConnecting, StateConnected, StateReconnecting, StateFailed} {
		if got, err := Next(s, EventDisconnect); err != nil || got != StateDisconnecting {
			t.Errorf("Next(%s, disconnect) = %s, %v", s, got, err)
		}
	}
}

func TestNames(t *testing.T) {
	stateSeen := map[string]bool{}
	for _, s := range allStates {
		name := s.String()
		if name == "" || stateSeen[name] {
			t.Errorf("state %d has empty or duplicate name %q", s, name)
		}
		stateSeen[name] = true
	}
	eventSeen := map[string]bool{}
	for _, e := range allEvents {
		name := e.String()
		if name == "" || eventSeen[name] {
			t.Errorf("event %d has empty or duplicate name %q", e, name)
		}
		eventSeen[name] = true
	}
	if got := State(200).String(); got != "state(200)" {
		t.Errorf("unknown state String() = %q", got)
	}
}
