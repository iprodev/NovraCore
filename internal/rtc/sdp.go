// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Answer is the SDP answer a browser is given for a server: what a media
// server answers an offer of one data channel with. The server is lite and
// passive: the browser checks it and starts DTLS.
func Answer(server Credentials, fingerprint [32]byte, at netip.AddrPort, mid string) string {
	if mid == "" {
		mid = "0"
	}
	id, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	ip := at.Addr().Unmap()
	lines := []string{
		"v=0",
		fmt.Sprintf("o=- %d 2 IN IP4 127.0.0.1", id),
		"s=-",
		"t=0 0",
		"a=ice-lite",
		"a=group:BUNDLE " + mid,
		"a=msid-semantic: WMS",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		fmt.Sprintf("a=candidate:1 1 udp 2130706431 %s %d typ host", ip, at.Port()),
		"a=end-of-candidates",
		"a=ice-ufrag:" + server.Ufrag,
		"a=ice-pwd:" + server.Pwd,
		"a=fingerprint:sha-256 " + sdpFingerprint(fingerprint),
		"a=setup:passive",
		"a=mid:" + mid,
		"a=sctp-port:5000",
		"a=max-message-size:65536",
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

var midLine = regexp.MustCompile(`(?m)^a=mid:(\S+)`)

// OfferMid is the mid of an offer's first section, which an answer must
// name.
func OfferMid(offer string) string {
	if m := midLine.FindStringSubmatch(offer); m != nil {
		return m[1]
	}
	return "0"
}

// ParseAnswer reads what Answer wrote: the server, and where it is.
func ParseAnswer(sdp string) (Peer, netip.AddrPort, error) {
	var p Peer
	var at netip.AddrPort
	for _, line := range strings.Split(sdp, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "a=ice-ufrag:"):
			p.Credentials.Ufrag = strings.TrimPrefix(line, "a=ice-ufrag:")
		case strings.HasPrefix(line, "a=ice-pwd:"):
			p.Credentials.Pwd = strings.TrimPrefix(line, "a=ice-pwd:")
		case strings.HasPrefix(line, "a=fingerprint:sha-256 "):
			fp, err := ParseFingerprint(strings.TrimPrefix(line, "a=fingerprint:sha-256 "))
			if err != nil {
				return p, at, err
			}
			p.Fingerprint = fp
		case strings.HasPrefix(line, "a=candidate:"):
			f := strings.Fields(line)
			if len(f) >= 6 {
				a, err := netip.ParseAddrPort(net.JoinHostPort(f[4], f[5]))
				if err != nil {
					return p, at, err
				}
				at = a
			}
		}
	}
	if err := p.Credentials.Check(); err != nil {
		return p, at, err
	}
	if !at.IsValid() {
		return p, at, fmt.Errorf("rtc: the answer has no candidate")
	}
	return p, at, nil
}
