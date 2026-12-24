// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/warp/places"
)

// Body is what the HTTP server inside a far end answers every GET with.
var Body = strings.Repeat("through the tunnel ", 2000)

// FillInside is the server behind a far end that answers as a speed test's does:
// for places.Lists.Fill. It is FillNamed too, by a name that the resolvers behind it
// know: it is at FillAt.
const (
	FillInside = "http://10.9.0.1"
	FillNamed  = "http://fill.example.test"
)

// FillAt is where FillNamed is.
var FillAt = netip.MustParseAddr("1.1.1.1")

// insideAddresses are the addresses a far end has on its network stack:
// its own, and those of the resolvers a WARP exit asks when it is given no
// other, so that a link made for WARP finds them behind a stand-in too.
var insideAddresses = func() []netip.Addr {
	out := []netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("1.1.1.1")}
	for _, r := range places.Initial().Resolvers {
		out = append(out, netip.MustParseAddr(r))
	}
	return out
}()

// serveInside puts the services of a far end on its network stack, at
// 10.9.0.1: over HTTP on port 80, Body for a GET, or as many bytes as it asks for
// (FillInside), and the SHA-256 of what was sent for a POST; on UDP port 7 an echo
// in upper case; and on UDP port 53, at every address, something that answers
// every question, with the question, and one for where FillNamed is.
func serveInside(t testing.TB, stack *netstack.Stack) {
	t.Helper()
	web := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			sum := sha256.New()
			io.Copy(sum, r.Body)
			io.WriteString(w, hex.EncodeToString(sum.Sum(nil)))
			return
		}
		if r.URL.Path == "/__down" {
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
			return
		}
		io.WriteString(w, Body)
	})
	for _, at := range []netip.Addr{netip.MustParseAddr("10.9.0.1"), FillAt} {
		ln, err := stack.ListenTCP(netip.AddrPortFrom(at, 80))
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(ln, web)
	}
	serveUDP(t, stack, "10.9.0.1:7", bytes.ToUpper)
	for _, resolver := range insideAddresses {
		serveUDP(t, stack, netip.AddrPortFrom(resolver, 53).String(), func(question []byte) []byte {
			var m dnsmessage.Message
			if m.Unpack(question) == nil && len(m.Questions) == 1 && m.Questions[0].Type == dnsmessage.TypeA && "http://"+m.Questions[0].Name.String() == FillNamed+"." {
				m.Response = true
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: FillAt.As4()}}}
				if answer, err := m.Pack(); err == nil {
					return answer
				}
			}
			if len(question) > 2 {
				question[2] |= 0x80 // an answer
			}
			return question
		})
	}
}

// serveUDP answers every datagram to an address with what answer makes of
// it.
func serveUDP(t testing.TB, stack *netstack.Stack, local string, answer func([]byte) []byte) {
	t.Helper()
	conn, err := stack.ListenUDP(netip.MustParseAddrPort(local))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo(answer(buf[:n]), from)
		}
	}()
}
