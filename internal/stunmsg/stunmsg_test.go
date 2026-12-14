// SPDX-License-Identifier: AGPL-3.0-or-later

package stunmsg

import (
	"encoding/hex"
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
	m, ok := Parse(raw)
	if !ok || m.Kind != BindingRequest {
		t.Fatal("not read")
	}
	if u, _ := m.Get(AttrUsername); string(u.Value) != "evtj:h6vY" {
		t.Errorf("username %q", u.Value)
	}
	if !m.IntegrityOK("VOkJxbRl1RmTxUk/WvJxBt") || !m.FingerprintOK() {
		t.Error("the sample does not check")
	}
	if m.IntegrityOK("VOkJxbRl1RmTxUk/WvJxBu") {
		t.Error("another password checks")
	}
	bad := append([]byte(nil), raw...)
	bad[30] ^= 1
	if m, _ := Parse(bad); m.IntegrityOK("VOkJxbRl1RmTxUk/WvJxBt") || m.FingerprintOK() {
		t.Error("a changed byte checks")
	}
}
