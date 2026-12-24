// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// sentOn is a path that keeps what was sent on it.
type sentOn struct {
	net.PacketConn
	sent [][]byte
}

func (s *sentOn) WriteTo(b []byte, _ net.Addr) (int, error) {
	s.sent = append(s.sent, bytes.Clone(b))
	return len(b), nil
}

func TestNoise(t *testing.T) {
	var sent [][]byte
	write := func(b []byte) error { sent = append(sent, bytes.Clone(b)); return nil }
	n := Noise{First: NoiseDNS, Count: 4, MinSize: 10, MaxSize: 20, MinDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := n.Send(context.Background(), write); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 5 {
		t.Fatalf("sent %d datagrams", len(sent))
	}
	// The first is a DNS question anyone could read as one.
	var p dnsmessage.Parser
	h, err := p.Start(sent[0])
	if err != nil || h.Response || !h.RecursionDesired {
		t.Fatalf("the imitated question: %+v, %v", h, err)
	}
	q, err := p.Question()
	if err != nil || q.Type != dnsmessage.TypeA || q.Class != dnsmessage.ClassINET {
		t.Fatalf("its question: %+v, %v", q, err)
	}
	for i, b := range sent {
		if !IsNoise(b) {
			t.Errorf("datagram %d begins with %d, a WireGuard message type", i, b[0])
		}
		if i > 0 && (len(b) < 10 || len(b) > 20) {
			t.Errorf("datagram %d has %d bytes", i, len(b))
		}
	}

	// As a call begins: two STUN requests, and nothing after them, whatever
	// the count.
	sent = nil
	if err := (Noise{First: NoiseSTUN, Count: 5, MinSize: 16, MaxSize: 64}).Send(context.Background(), write); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || !stunmsg.Is(sent[0]) || !stunmsg.Is(sent[1]) || len(sent[0]) != 96 || !IsNoise(sent[0]) || !IsNoise(sent[1]) {
		t.Errorf("a call's beginning: %x", sent)
	}

	// None, and none that a link may not ask for.
	sent = nil
	if err := (Noise{}).Send(context.Background(), write); err != nil || len(sent) != 0 {
		t.Errorf("no noise sent %d datagrams, %v", len(sent), err)
	}
	for _, bad := range []Noise{
		{Count: MaxNoiseCount + 1, MinSize: 1, MaxSize: 1},
		{Count: 1, MinSize: 0, MaxSize: 10},
		{Count: 1, MinSize: 20, MaxSize: 10},
		{Count: 1, MinSize: 1, MaxSize: MaxNoiseSize + 1},
		{Count: 1, MinSize: 1, MaxSize: 1, MaxDelay: time.Second},
		{First: "http"},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if err := DefaultNoise.Validate(); err != nil {
		t.Error(err)
	}

	// A path begins so once, ahead of whatever is first on it, and nothing is
	// left for the handshakes; with any other noise it is for them.
	link := &sentOn{}
	if on, left := (Noise{First: NoiseSTUN, Count: 5}).Over(link); !left.None() {
		t.Errorf("%+v is left", left)
	} else {
		on.WriteTo([]byte{1}, nil)
		on.WriteTo([]byte{2}, nil)
	}
	if len(link.sent) != 4 || !stunmsg.Is(link.sent[0]) || !stunmsg.Is(link.sent[1]) || link.sent[2][0] != 1 || link.sent[3][0] != 2 {
		t.Errorf("sent %x", link.sent)
	}
	if on, left := n.Over(link); on != net.PacketConn(link) || left != n || left.None() {
		t.Errorf("a DNS question before each handshake: %+v left", left)
	}

	// Called off, it stops.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := Noise{Count: 3, MinSize: 1, MaxSize: 1, MinDelay: 100 * time.Millisecond, MaxDelay: 100 * time.Millisecond}
	if err := slow.Send(ctx, func([]byte) error { return nil }); err == nil {
		t.Error("noise went on after it was called off")
	}
}
