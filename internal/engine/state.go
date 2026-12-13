// SPDX-License-Identifier: AGPL-3.0-or-later

// Package engine owns the lifecycle of a connection: which chain is active,
// how it got there and what happens when it breaks.
//
// The engine is an actor. One goroutine owns all state and every change goes
// through the transition table below, which is the table in
// docs/ARCHITECTURE.md, section 10.
package engine

import (
	"errors"
	"fmt"
)

// State is the engine's connection state.
type State uint8

// Engine states.
const (
	StateIdle State = iota
	StateConnecting
	StateConnected
	StateReconnecting
	StateDisconnecting
	StateFailed
)

var stateNames = [...]string{
	StateIdle:          "idle",
	StateConnecting:    "connecting",
	StateConnected:     "connected",
	StateReconnecting:  "reconnecting",
	StateDisconnecting: "disconnecting",
	StateFailed:        "failed",
}

// String returns the state's name as used in the control API.
func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return fmt.Sprintf("state(%d)", s)
}

// Event is something that moves the engine between states.
type Event uint8

// Engine events.
const (
	EventConnect Event = iota
	EventValidated
	EventFailed
	EventPathLost
	EventDisconnect
	EventStopped
	// EventSwitch is a connection to another profile asked for while
	// one is connected or connecting: the session gives way to another.
	EventSwitch
)

var eventNames = [...]string{
	EventConnect:    "connect",
	EventValidated:  "validated",
	EventFailed:     "failed",
	EventPathLost:   "path_lost",
	EventDisconnect: "disconnect",
	EventStopped:    "stopped",
	EventSwitch:     "switch",
}

// String returns the event's name as used in the control API.
func (e Event) String() string {
	if int(e) < len(eventNames) {
		return eventNames[e]
	}
	return fmt.Sprintf("event(%d)", e)
}

// ErrInvalidTransition is returned by Next for any transition that is not
// in the table.
var ErrInvalidTransition = errors.New("engine: invalid transition")

type edge struct {
	from  State
	event Event
}

// transitions is the complete state machine. Anything not listed here is
// rejected.
var transitions = map[edge]State{
	{StateIdle, EventConnect}:   StateConnecting,
	{StateFailed, EventConnect}: StateConnecting,

	{StateConnecting, EventValidated}:   StateConnected,
	{StateReconnecting, EventValidated}: StateConnected,

	{StateConnecting, EventFailed}:   StateFailed,
	{StateReconnecting, EventFailed}: StateFailed,

	{StateConnected, EventPathLost}: StateReconnecting,

	{StateConnecting, EventDisconnect}:   StateDisconnecting,
	{StateConnected, EventDisconnect}:    StateDisconnecting,
	{StateReconnecting, EventDisconnect}: StateDisconnecting,
	{StateFailed, EventDisconnect}:       StateDisconnecting,

	{StateDisconnecting, EventStopped}: StateIdle,

	{StateConnecting, EventSwitch}:   StateConnecting,
	{StateConnected, EventSwitch}:    StateConnecting,
	{StateReconnecting, EventSwitch}: StateConnecting,
}

// Next returns the state that follows from applying e in state s.
func Next(s State, e Event) (State, error) {
	next, ok := transitions[edge{s, e}]
	if !ok {
		return s, fmt.Errorf("%w: %s on %s", ErrInvalidTransition, e, s)
	}
	return next, nil
}
