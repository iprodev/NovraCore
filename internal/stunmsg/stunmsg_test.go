// SPDX-License-Identifier: AGPL-3.0-or-later

package stunmsg

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"regexp"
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

// A call's start is two binding requests of 96 bytes of one call, byte for
// byte where Chrome's are the same each time, and new where they are not.
func TestCallStart(t *testing.T) {
	a := CallStart()
	var user, tie []byte
	for i, raw := range a {
		m, ok := Parse(raw)
		if !ok || len(raw) != 96 || m.Kind != BindingRequest || len(m.Raw) != len(raw) {
			t.Fatalf("request %d: %d bytes, %x", i, len(raw), raw)
		}
		var kinds []uint16
		for _, attr := range m.Attrs {
			kinds = append(kinds, attr.Kind)
		}
		if want := []uint16{0x0006, 0xc057, 0x802a, 0x0024, 0x0008, 0x8028}; !bytes.Equal(binaryOf(kinds), binaryOf(want)) {
			t.Errorf("request %d: attributes %x, want %x", i, kinds, want)
		}
		name, _ := m.Get(AttrUsername)
		breaker, _ := m.Get(AttrICEControlling)
		network, _ := m.Get(AttrGoogNetworkInfo)
		priority, _ := m.Get(AttrPriority)
		integrity, _ := m.Get(AttrMessageIntegrity)
		if !regexp.MustCompile(`^[A-Za-z0-9+/]{4}:[A-Za-z0-9+/]{4}$`).Match(name.Value) {
			t.Errorf("request %d: user name %q", i, name.Value)
		}
		if hex.EncodeToString(network.Value) != "0001000a" || hex.EncodeToString(priority.Value) != "6e7f1eff" || len(breaker.Value) != 8 || len(integrity.Value) != 20 || !m.FingerprintOK() {
			t.Errorf("request %d: %x", i, raw)
		}
		if i == 0 {
			user, tie = name.Value, breaker.Value
		} else if !bytes.Equal(user, name.Value) || !bytes.Equal(tie, breaker.Value) {
			t.Error("the two are not of one call")
		}
	}
	if bytes.Equal(a[0][8:20], a[1][8:20]) || bytes.Equal(a[0][68:88], a[1][68:88]) {
		t.Error("the two are one transaction")
	}
	b := CallStart()
	if bytes.Equal(a[0][8:20], b[0][8:20]) || bytes.Equal(a[0][24:33], b[0][24:33]) {
		t.Error("another call is the same")
	}
}

func binaryOf(kinds []uint16) (b []byte) {
	for _, k := range kinds {
		b = binary.BigEndian.AppendUint16(b, k)
	}
	return b
}
