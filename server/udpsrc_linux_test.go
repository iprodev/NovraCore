// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/config"
)

// A machine has a second address, and the server listens on all: who comes to that one is
// answered from it, on every way over UDP. The clients take an answer from the address they
// asked alone, as every NAT does. (Linux has all of 127.0.0.0/8 for its own, and sends
// from 127.0.0.1 by itself.)
func TestWaysOverUDPAtASecondAddress(t *testing.T) {
	const second, hops, secret = "127.0.0.2", 5, "the-relays-shared-secret"
	hop, plain, h3, webrtc, turned, zone := freeUDPRange(t, hops), freePort(t, true), freePort(t, true), freePort(t, true), freePort(t, true), freePort(t, true)
	all := func(port int) string { return fmt.Sprintf(":%d", port) }
	at := func(port int) string { return fmt.Sprintf("%s:%d", second, port) }
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundQUIC, Listen: all(plain), Address: at(plain), Name: "quic.novra.test"},
			Inbound{Type: InboundQUIC, Listen: all(hop), Address: at(hop), Name: "hop.novra.test", Obfs: "a-password-for-packets", Ports: fmt.Sprintf("%d-%d", hop+1, hop+hops-1)},
			Inbound{Type: InboundXHTTP, Listen: all(h3), Address: at(h3), Name: "h3.novra.test", Path: "/h3-secret", HTTP3: true},
			Inbound{Type: InboundWebRTC, Listen: all(webrtc), Address: second, User: "abcd", Secret: "aLongEnoughIcePassword24",
				Relays: []Relay{{URLs: []string{fmt.Sprintf("turn:%s?transport=udp", at(turned))}, Secret: secret}}},
			Inbound{Type: InboundTURN, Listen: all(turned), Address: second, Secret: secret, Peers: []string{second}},
			Inbound{Type: InboundDNS, Listen: all(zone), Zone: "second.novra.test", Resolvers: []string{at(zone)}})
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
	ways := map[string]int{"relay > quic > direct": 2, "relay > xhttp:h3": 2, "relay > webrtc > direct": 1, "relay > webrtc:relay > direct": 1}
	for _, c := range p.Chains {
		for way := range ways {
			if !strings.HasPrefix(c.Stages(), way) || c.BeginsWithOwn() {
				continue
			}
			ways[way]--
			t.Run(c.Stages(), func(t *testing.T) {
				ch, err := build(t, c, 10*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer ch.Close()
				if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
					t.Errorf("%d bytes of %d came, %v", len(got), len(body), err)
				}
			})
		}
	}
	for way, left := range ways {
		if left != 0 {
			t.Errorf("%s: %d more ways than were tried, of %d", way, left, len(p.Chains))
		}
	}
	t.Run("DNS", func(t *testing.T) {
		conn, err := net.Dial("udp", at(zone))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 4711}, Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName("second.novra.test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}}}
		ask, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		conn.Write(ask)
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 1500)
		n, err := conn.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		var a dnsmessage.Message
		if err := a.Unpack(b[:n]); err != nil || a.ID != q.ID {
			t.Errorf("%v came, %v", a, err)
		}
	})
}
