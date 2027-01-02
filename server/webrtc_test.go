// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/transport"
)

// The WebRTC way: the link names the server's ICE name and password and
// its certificate's fingerprint; a client reaches it as Chrome would, or
// through the device's own WebRTC with the answer it is given; a check
// without the password gets no answer.
func TestWebRTC(t *testing.T) {
	port := freePort(t, true)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundWebRTC, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: "127.0.0.1",
			User: "abcd", Secret: "aLongEnoughIcePassword24"})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	last := p.Chains[len(p.Chains)-1]
	if last.Stages() != "relay > webrtc > direct" {
		t.Fatalf("the last way: %s", last.Stages())
	}
	withOptions(t, last, func(o map[string]any) {
		if o["server"] != fmt.Sprintf("127.0.0.1:%d", port) || o["ufrag"] != "abcd" || o["pwd"] != "aLongEnoughIcePassword24" || len(fmt.Sprint(o["dtls"])) != 64 {
			t.Errorf("the WebRTC chain: %v", o)
		}
	})

	dest, body := payloadServer(t, 1<<20)
	ch, err := build(t, last, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	for range 2 {
		got, err := fetch(t, ch, dest.URL)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("fetched %d bytes, %v", len(got), err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
		t.Errorf("alice's account: %+v, %v", a, err)
	}

	// Through the device's WebRTC: the host is given an answer, which here
	// is read and dialed as Chrome would.
	answers := 0
	env := transport.Env{RTC: func(ctx context.Context, answer, servers string) (net.Conn, error) {
		answers++
		peer, at, err := rtc.ParseAnswer(answer)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(answer, "a=ice-lite") || !strings.Contains(answer, "a=setup:passive") {
			t.Errorf("the answer: %s", answer)
		}
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return rtc.Dial(ctx, pc, net.UDPAddrFromAddrPort(at), peer)
	}}
	bctx, bcancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer bcancel()
	hc, err := chain.Build(bctx, builtin.Registry(), env, last)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	if got, err := fetch(t, hc, dest.URL); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("through the device's WebRTC: fetched %d bytes, %v", len(got), err)
	}
	if answers == 0 {
		t.Error("the device's WebRTC was not asked")
	}

	// A check signed without the password is not answered.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.WriteTo(rtc.CheckFor(rtc.Credentials{Ufrag: "abcd", Pwd: "notTheIcePasswordAtAll0"}), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	pc.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := pc.ReadFrom(make([]byte, 1500)); err == nil {
		t.Errorf("a check without the password got %d bytes", n)
	}
}

// A device's WebRTC that can open no channel, on whatever network, as that of an old WebView, is
// done without: the engine opens the channel itself, straight and through a relay. One that the
// network does not let through is not.
func TestWebRTCWhereTheDevicesCannot(t *testing.T) {
	webrtcPort, turnPort := freePort(t, true), freePort(t, true)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundWebRTC, Listen: fmt.Sprintf("127.0.0.1:%d", webrtcPort), Address: "127.0.0.1",
				User: "abcd", Secret: "aLongEnoughIcePassword24", Relays: []Relay{{Own: true}}},
			Inbound{Type: InboundTURN, Listen: fmt.Sprintf("127.0.0.1:%d", turnPort), Address: "127.0.0.1",
				Secret: "the-relays-shared-secret", Peers: []string{"127.0.0.1"}})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	dest, body := payloadServer(t, 256<<10)
	ways := 0
	for _, c := range p.Chains {
		if !strings.Contains(c.Stages(), "webrtc") {
			continue
		}
		ways++
		t.Run(c.Stages(), func(t *testing.T) {
			for _, tc := range []struct {
				err error
				up  bool
			}{
				{fmt.Errorf("hostrtc: %w", transport.RTCUnable("it finds no address of the device")), true},
				{errors.New("ICE failed"), false},
			} {
				asked := 0
				env := transport.Env{RTC: func(context.Context, string, string) (net.Conn, error) {
					asked++
					return nil, tc.err
				}}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				ch, err := chain.Build(ctx, builtin.Registry(), env, c)
				if asked == 0 {
					t.Errorf("%v: the device's WebRTC was not asked", tc.err)
				}
				if !tc.up {
					if err == nil {
						ch.Close()
						t.Errorf("%v: the way came up", tc.err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%v: %v", tc.err, err)
				}
				defer ch.Close()
				if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
					t.Errorf("%v: fetched %d bytes of %d, %v", tc.err, len(got), len(body), err)
				}
			}
		})
	}
	if ways != 2 {
		t.Errorf("%d WebRTC ways, not 2", ways)
	}
}
