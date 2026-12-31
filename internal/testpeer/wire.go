// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Wire is the network between clients and a peer over UDP, which keeps what it
// carries: what comes to Addr goes on to the peer, each flow, which is one port of
// a client's, from a port of its own; and what comes back there, to the client.
type Wire struct {
	Addr string

	front *net.UDPConn
	to    netip.AddrPort
	rule  func(f *Flow, up bool, b []byte) bool

	mu    sync.Mutex
	flows map[netip.AddrPort]*Flow
	seen  []Packet
}

// Flow is what goes between one port of a client's and the peer: a connection, to
// a network.
type Flow struct {
	// Number is the flow's, from 1 on, in the order they began.
	Number int
	// First is what it began with, and Began when.
	First []byte
	Began time.Time
	// Packets went on it before, both ways together, those that did not pass
	// with them.
	Packets int
	// Note is the rule's own.
	Note any

	back *net.UDPConn
}

// Packet is one that came to the wire.
type Packet struct {
	Flow   int
	Up     bool
	At     time.Time
	B      []byte
	Passed bool
}

// Between returns a wire to the peer at to. rule, if not nil, says of each packet
// whether it passes; it is asked of one at a time.
func Between(t testing.TB, to string, rule func(f *Flow, up bool, b []byte) bool) *Wire {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	front.SetReadBuffer(4 << 20)
	at, err := netip.ParseAddrPort(to)
	if err != nil {
		t.Fatal(err)
	}
	w := &Wire{Addr: front.LocalAddr().String(), front: front, to: at, rule: rule, flows: map[netip.AddrPort]*Flow{}}
	t.Cleanup(func() {
		front.Close()
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, f := range w.flows {
			f.back.Close()
		}
	})
	go w.up()
	return w
}

// Packets returns what came so far.
func (w *Wire) Packets() []Packet {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Packet(nil), w.seen...)
}

// Flows is how many there were.
func (w *Wire) Flows() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.flows)
}

// passes notes a packet, and asks the rule of it. Under w.mu.
func (w *Wire) passes(f *Flow, up bool, b []byte) bool {
	ok := w.rule == nil || w.rule(f, up, b)
	f.Packets++
	w.seen = append(w.seen, Packet{Flow: f.Number, Up: up, At: time.Now(), B: bytes.Clone(b), Passed: ok})
	return ok
}

func (w *Wire) up() {
	b := make([]byte, 1<<16)
	for {
		n, from, err := w.front.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		w.mu.Lock()
		f := w.flows[from]
		if f == nil {
			back, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(w.to))
			if err != nil {
				w.mu.Unlock()
				return
			}
			back.SetReadBuffer(4 << 20)
			f = &Flow{Number: len(w.flows) + 1, First: bytes.Clone(b[:n]), Began: time.Now(), back: back}
			w.flows[from] = f
			go w.down(f, from)
		}
		ok := w.passes(f, true, b[:n])
		w.mu.Unlock()
		if ok {
			f.back.Write(b[:n])
		}
	}
}

func (w *Wire) down(f *Flow, client netip.AddrPort) {
	b := make([]byte, 1<<16)
	for {
		n, err := f.back.Read(b)
		if err != nil {
			return
		}
		w.mu.Lock()
		ok := w.passes(f, false, b[:n])
		w.mu.Unlock()
		if ok {
			w.front.WriteToUDPAddrPort(b[:n], client)
		}
	}
}
