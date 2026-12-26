// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func mustZone(t testing.TB, s string) Zone {
	t.Helper()
	z, err := ParseZone(s)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestParseZone(t *testing.T) {
	if z, err := ParseZone("T.Example.COM."); err != nil || z.String() != "t.example.com" {
		t.Fatalf("ParseZone = %v, %v", z, err)
	}
	for _, bad := range []string{"", ".", "a..b", "-a.com", "a_b.com", strings.Repeat("a.", 110) + "com"} {
		if _, err := ParseZone(bad); !errors.Is(err, ErrBadZone) {
			t.Errorf("ParseZone(%q) error = %v, want ErrBadZone", bad, err)
		}
	}
}

func TestNameCapacity(t *testing.T) {
	z := mustZone(t, "t.example.com")
	// 147 bytes -> 236 base32 chars in 4 labels; plus the zone, 253.
	if got := fullShape.capacity(z); got != 147 {
		t.Fatalf("capacity = %d, want 147", got)
	}
	if got := upstreamMTU(Native, fullShape, []Zone{z}); got != 138 {
		t.Errorf("native upstream MTU = %d, want 138", got)
	}
}

// In the stealth shape names are about half as long as they may be, their
// labels have no fixed length, and the server decodes them all the same.
func TestStealthShape(t *testing.T) {
	z := mustZone(t, "t.example.com")
	if got := stealthShape.capacity(z); got != stealthPayload {
		t.Fatalf("capacity = %d, want %d", got, stealthPayload)
	}
	for _, p := range []Profile{Native} {
		if got := upstreamMTU(p, stealthShape, []Zone{z}); got < minUpstreamPacket || got > 60 {
			t.Errorf("%s upstream MTU = %d, want %d to 60", p.Name(), got, minUpstreamPacket)
		}
	}

	longest := stealthShape.nameLen(stealthPayload, z)
	if longest > 130 {
		t.Errorf("the longest stealth name has %d characters", longest)
	}
	lengths := map[int]bool{}
	for i := 0; i < 200; i++ {
		payload := make([]byte, i%(stealthPayload+1))
		rand.Read(payload)
		name, err := stealthShape.encode(payload, z)
		if err != nil {
			t.Fatalf("encode(%d bytes): %v", len(payload), err)
		}
		if l := len(name.String()) - 1; l > longest {
			t.Errorf("name for %d bytes has %d characters, more than %d", len(payload), l, longest)
		}
		prefix, ok := splitName(name.String(), z)
		if !ok {
			t.Fatalf("splitName rejected %s", name)
		}
		if got, err := decodePrefix(prefix); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("round trip of %d bytes: %x, %v", len(payload), got, err)
		}
		if prefix == "" {
			continue
		}
		labels := strings.Split(prefix, ".")
		for j, label := range labels {
			if len(label) > stealthShape.maxLabel || (j < len(labels)-1 && len(label) < stealthShape.minLabel) {
				t.Fatalf("label %d of %s has %d characters", j, name, len(label))
			}
		}
		lengths[len(labels[0])] = true
	}
	if len(lengths) < 10 {
		t.Errorf("first labels came in only %d different lengths", len(lengths))
	}
	if _, err := stealthShape.encode(make([]byte, stealthPayload+1), z); err == nil {
		t.Error("encode accepted more than a stealth name carries")
	}

	// The names the scanner probes resolvers with are the longest of each
	// shape.
	for stealth, want := range map[bool]int{false: maxNameLen, true: longest} {
		name, err := LongestQueryName(z, stealth)
		if err != nil || len(name) != want+1 || !strings.HasSuffix(name, ".t.example.com.") {
			t.Errorf("LongestQueryName(stealth=%v) = %q (%d characters), %v; want %d", stealth, name, len(name)-1, err, want)
		}
	}
}

// A zone can pass ParseZone and still leave too little room for the
// packets the session layer needs; the client says so when it starts.
func TestClientRejectsAZoneWithoutRoomForPackets(t *testing.T) {
	long := strings.Repeat("a", 55) + "." + strings.Repeat("b", 55) + "." + strings.Repeat("c", 55)
	z := mustZone(t, long)
	if got := upstreamMTU(Native, fullShape, []Zone{z}); got >= minUpstreamPacket {
		t.Fatalf("upstream MTU %d; the test needs a zone that leaves less than %d", got, minUpstreamPacket)
	}
	link, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, err := NewClientConn(link, ClientConfig{Zone: z, Profile: Native}); err == nil {
		t.Error("client started over a zone without room for packets")
	}
}

// Payloads survive the trip through AAAA records in any order, and a set
// that lost a record, got one twice or holds a foreign one is refused.
// Payloads survive the trip through A records in any order; every address
// is public, and a set with an address a censor put in is refused.
func TestARecords(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 100, 3*aMaxRecords - 2} {
		payload := make([]byte, n)
		rand.Read(payload)
		addrs := aEncode(payload)
		if want := (n + 2 + aChunk - 1) / aChunk; len(addrs) != want {
			t.Errorf("%d bytes took %d records, want %d", n, len(addrs), want)
		}
		for i, a := range addrs {
			ip := netip.AddrFrom4(a)
			if int(a[0]) != aFirstOctet+i || !ip.IsGlobalUnicast() || ip.IsPrivate() || a[0] == 100 || a[0] == 127 {
				t.Fatalf("record %d of %d bytes is %v", i, n, ip)
			}
		}
		slices.Reverse(addrs)
		got, err := aDecode(addrs)
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("round trip of %d bytes: %d bytes, %v", n, len(got), err)
		}
	}
	addrs := aEncode(make([]byte, 10)) // four records
	for what, set := range map[string][][4]byte{
		"nothing":            nil,
		"a missing":          addrs[:3],
		"a doubled":          {addrs[0], addrs[1], addrs[1], addrs[3]},
		"the censor's":       {{10, 10, 34, 35}},
		"a foreign":          {addrs[0], addrs[1], addrs[2], {8, 8, 8, 8}},
		"one beyond the set": {addrs[0], addrs[1], addrs[2], {aFirstOctet + 7, 0, 0, 0}},
	} {
		if _, err := aDecode(set); err == nil {
			t.Errorf("decoded a set with %s record", what)
		}
	}
	if got := RecordA.capacity(16 * 5); got != 5*3-2 {
		t.Errorf("A capacity of room for five records = %d", got)
	}
}

func TestAAAARecords(t *testing.T) {
	for _, n := range []int{0, 1, 11, 12, 13, 26, 500} {
		payload := make([]byte, n)
		rand.Read(payload)
		addrs := aaaaEncode(payload)
		if want := (n + 2 + aaaaChunk - 1) / aaaaChunk; len(addrs) != want {
			t.Errorf("%d bytes took %d records, want %d", n, len(addrs), want)
		}
		for i, a := range addrs {
			if a[0] != aaaaLead || int(a[1]) != i {
				t.Fatalf("record %d of %d bytes starts %x", i, n, a[:2])
			}
		}
		slices.Reverse(addrs) // resolvers reorder record sets
		got, err := aaaaDecode(addrs)
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("round trip of %d bytes: %d bytes, %v", n, len(got), err)
		}
	}

	addrs := aaaaEncode(make([]byte, 40)) // three records
	bad := map[string][][16]byte{
		"nothing":   nil,
		"a missing": addrs[:2],
		"a doubled": {addrs[0], addrs[1], addrs[1]},
		"a foreign": {addrs[0], addrs[1], {0x20, 2}},
	}
	short := aaaaEncode(nil)
	short[0][3] = 200 // claims more than it holds
	bad["a lying"] = short
	for what, set := range bad {
		if _, err := aaaaDecode(set); err == nil {
			t.Errorf("decoded a set with %s record", what)
		}
	}

	// What fits in a response: the room after the question and EDNS(0)
	// of the longest query is about 950 bytes.
	if got := RecordAAAA.capacity(28 * 3); got != 3*14-2 {
		t.Errorf("AAAA capacity of room for three records = %d", got)
	}
	if got := RecordAAAA.capacity(27); got != 0 {
		t.Errorf("AAAA capacity without room for a record = %d", got)
	}
	for _, name := range []string{"", "txt", "TXT", "aaaa", "AAAA", "a", "A"} {
		if _, err := RecordByName(name); err != nil {
			t.Errorf("RecordByName(%q): %v", name, err)
		}
	}
	if _, err := RecordByName("null"); err == nil {
		t.Error("accepted an unknown record type")
	}
}

func TestNameRoundTrip(t *testing.T) {
	z := mustZone(t, "t.example.com")
	for _, n := range []int{0, 1, 39, 40, 147} {
		payload := bytes.Repeat([]byte{0xa5}, n)
		name, err := fullShape.encode(payload, z)
		if err != nil {
			t.Fatalf("fullShape.encode(%d bytes): %v", n, err)
		}
		if l := len(name.String()); l > maxNameLen+1 {
			t.Errorf("name for %d bytes is %d chars", n, l)
		}
		// Resolvers may flip case; decoding must not care.
		prefix, ok := splitName(strings.ToUpper(name.String()), z)
		if !ok {
			t.Fatalf("splitName rejected %s", name)
		}
		got, err := decodePrefix(prefix)
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("round trip of %d bytes: %x, %v", n, got, err)
		}
	}
	if _, err := fullShape.encode(make([]byte, 148), z); err == nil {
		t.Error("encode accepted a payload longer than the name allows")
	}
}

func TestSplitName(t *testing.T) {
	z := mustZone(t, "t.example.com")
	tests := []struct {
		name   string
		prefix string
		in     bool
	}{
		{"t.example.com.", "", true},
		{"abc.T.EXAMPLE.com.", "abc", true},
		{"a.b.t.example.com", "a.b", true},
		{"xt.example.com.", "", false},
		{"example.com.", "", false},
		{"t.example.org.", "", false},
	}
	for _, tt := range tests {
		prefix, in := splitName(tt.name, z)
		if prefix != tt.prefix || in != tt.in {
			t.Errorf("splitName(%q) = %q, %v; want %q, %v", tt.name, prefix, in, tt.prefix, tt.in)
		}
	}
}

func TestProfilesRoundTrip(t *testing.T) {
	id := ClientID{1, 2, 3, 4, 5, 6, 7, 8}
	sets := [][][]byte{
		nil, // a poll
		{[]byte("one")},
		{[]byte("one"), {}, bytes.Repeat([]byte("x"), 130)},
	}
	for _, p := range []Profile{Native} {
		for _, twin := range []bool{false, true} {
			for _, packets := range sets {
				up := p.AppendUpstream(nil, id, twin, packets)
				if len(up) != p.UpstreamSize(packets) {
					t.Errorf("%s: UpstreamSize %d, encoded %d", p.Name(), p.UpstreamSize(packets), len(up))
				}
				gotID, gotTwin, got, err := p.ParseUpstream(up)
				if err != nil {
					t.Fatalf("%s: ParseUpstream: %v", p.Name(), err)
				}
				wantID := id
				if p == Native {
					wantID = ClientID{1, 2, 3, 4}
				}
				if gotID != wantID || gotTwin != twin || !samePackets(got, packets) {
					t.Errorf("%s upstream: got %x %v %q, want %x %v %q", p.Name(), gotID, gotTwin, got, wantID, twin, packets)
				}

				var down []byte
				for _, pk := range packets {
					down = p.AppendFrame(down, pk)
				}
				got, err = p.ParseDownstream(down)
				if err != nil || !samePackets(got, packets) {
					t.Errorf("%s downstream: got %q, %v; want %q", p.Name(), got, err, packets)
				}
			}
		}
	}
}

func TestProfilesRejectMalformed(t *testing.T) {
	tests := []struct {
		p    Profile
		up   []byte
		down []byte
	}{
		{Native, []byte{0x40, 1, 2, 3, 4, 5}, []byte{0x05, 'a'}},
		{Native, []byte{0x20, 1}, []byte{0x80}},
		// A whole query of version 1, an older client's: two bytes of
		// client ID, two of nonce, a packet.
		{Native, []byte{0x20, 1, 2, 3, 4, 3, 'a', 'b', 'c'}, nil},
		{Native, []byte{0x21, 1, 2, 3, 4, 3, 'a', 'b', 'c'}, nil},
		// Version 2 with a bit it does not use, or a packet cut short.
		{Native, []byte{0x42, 1, 2, 3, 4, 5, 6}, nil},
		{Native, []byte{0x41, 1, 2, 3, 4, 5, 6, 4, 'a'}, nil},
	}
	for i, tt := range tests {
		if _, _, _, err := tt.p.ParseUpstream(tt.up); err == nil {
			t.Errorf("case %d: %s ParseUpstream accepted % x", i, tt.p.Name(), tt.up)
		}
		if tt.down != nil {
			if _, err := tt.p.ParseDownstream(tt.down); err == nil {
				t.Errorf("case %d: %s ParseDownstream accepted % x", i, tt.p.Name(), tt.down)
			}
		}
	}
}

func TestTXTCapacity(t *testing.T) {
	for room := 0; room < 2000; room++ {
		n := txtCapacity(room)
		strs := len(splitTXT(make([]byte, n)))
		if n+strs > room && room > 1 {
			t.Fatalf("txtCapacity(%d) = %d does not fit", room, n)
		}
		if m := n + 1; room > 1 && m+len(splitTXT(make([]byte, m))) <= room {
			t.Fatalf("txtCapacity(%d) = %d is not maximal", room, n)
		}
	}
}

func samePackets(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{0x20, 1, 2, 3, 4, 3, 'a', 'b', 'c'})
	f.Add([]byte{0x41, 1, 2, 3, 4, 5, 6, 3, 'a', 'b', 'c'})
	f.Add([]byte("CLIENTID\xe3abc\x03xyz"))
	f.Add([]byte{0, 3, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range []Profile{Native} {
			p.ParseUpstream(b)
			p.ParseDownstream(b)
		}
		parseQuery(b)
		parseResponse(b, Zone{name: "t.example.com"})
		// Whatever number of whole addresses b makes must decode or be
		// rejected, never panic.
		addrs := make([][16]byte, len(b)/16)
		for i := range addrs {
			copy(addrs[i][:], b[i*16:])
		}
		aaaaDecode(addrs)
	})
}
