// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"encoding/hex"
	"net"
	"strings"
	"testing"
)

// The sample request of RFC 5769 (2.1): its integrity and fingerprint
// check, and fail with another password or a changed byte.
func TestSTUNSampleRequest(t *testing.T) {
	raw, _ := hex.DecodeString(strings.Join(strings.Fields(`
		00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
		80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
		00 24 00 04 6e 00 01 ff
		80 29 00 08 93 2f f9 b1 51 26 3b 36
		00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
		00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
		80 28 00 04 e5 7a 3b cf`), ""))
	m, ok := parseSTUN(raw)
	if !ok || m.kind != stunBindingRequest {
		t.Fatal("not read")
	}
	if u, _ := m.get(attrUsername); string(u.val) != "evtj:h6vY" {
		t.Errorf("username %q", u.val)
	}
	if !m.integrityOK("VOkJxbRl1RmTxUk/WvJxBt") || !m.fingerprintOK() {
		t.Error("the sample does not check")
	}
	if m.integrityOK("VOkJxbRl1RmTxUk/WvJxBu") {
		t.Error("another password checks")
	}
	bad := append([]byte(nil), raw...)
	bad[30] ^= 1
	if m, _ := parseSTUN(bad); m.integrityOK("VOkJxbRl1RmTxUk/WvJxBt") || m.fingerprintOK() {
		t.Error("a changed byte checks")
	}
}

// A check as the client writes it is answered by the server's
// credentials alone, and the answer checks.
func TestChecksAndAnswers(t *testing.T) {
	server := NewCredentials()
	c := newChecks(NewCredentials(), server)
	from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 40000}
	for _, nominate := range []bool{false, true} {
		req, id := c.request(nominate)
		m, ok := parseSTUN(req)
		if !ok || !m.fingerprintOK() || !m.integrityOK(server.Pwd) {
			t.Fatal("the check does not read")
		}
		if _, ok := m.get(attrUseCandidate); ok != nominate {
			t.Errorf("USE-CANDIDATE %v, nominating %v", ok, nominate)
		}
		resp, ok := server.Answer(req, from)
		if !ok || !c.answered(resp, id) {
			t.Fatal("not answered")
		}
		r, _ := parseSTUN(resp)
		if a, _ := r.get(attrXORMappedAddress); hex.EncodeToString(a.val) != hex.EncodeToString(xorAddress(from.IP, from.Port, id)) {
			t.Errorf("mapped address %x", a.val)
		}
		if _, ok := NewCredentials().Answer(req, from); ok {
			t.Error("answered with other credentials")
		}
	}
}
