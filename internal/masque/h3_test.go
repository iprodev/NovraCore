// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"net/netip"
	"reflect"
	"testing"

	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
)

// What goes out on the wire, byte for byte. A change here is a change in
// what WARP's endpoints are sent, and wants the same care as the first
// time.
func TestWhatIsSent(t *testing.T) {
	// The control stream: type 0; a settings frame of 10 bytes; 0x06 =
	// 65536, 0x33 = 1, 0x276 = 1.
	if got := hex.EncodeToString(appendPreface(nil)); got != "00040a06800100003301427601" {
		t.Errorf("control stream: %s", got)
	}
	// The request: a headers frame of 56 bytes; an empty prefix;
	// :authority cloudflareaccess.com by the name in the static table;
	// :method CONNECT, :path / and :scheme https from the static table;
	// :protocol cf-connect-ip and capsule-protocol ?1 spelled out.
	const request = "0138" + "0000" +
		"508e2507b649681d8519085421721e9f" +
		"cf" + "c1" + "d7" +
		"2f00b95d8749c87a3f8924ab10f55452256357" +
		"2f0420eb45b4156aec3a4e43d182ff03"
	if got := hex.EncodeToString(appendRequest(nil)); got != request {
		t.Errorf("request: %s", got)
	}
}

func reader(b ...[]byte) *bufio.Reader {
	return bufio.NewReader(bytes.NewReader(bytes.Join(b, nil)))
}

func TestReadStatus(t *testing.T) {
	ok := headers(":status", "200")
	for name, c := range map[string]struct {
		in     []byte
		status int
	}{
		"an answer":                {ok, 200},
		"a refusal":                {headers(":status", "403", "server", "x"), 403},
		"behind interim answers":   {bytes.Join([][]byte{headers(":status", "100"), headers(":status", "103"), ok}, nil), 200},
		"behind reserved frames":   {bytes.Join([][]byte{{0x21, 0x00}, {0x40, 0x40, 0x02, 1, 2}, ok}, nil), 200},
		"status after other field": {headers("server", "x", ":status", "204"), 204},
	} {
		if got, err := readStatus(reader(c.in)); err != nil || got != c.status {
			t.Errorf("%s: status %d, %v", name, got, err)
		}
	}
	for name, in := range map[string][]byte{
		"nothing":                   nil,
		"data first":                {frameData, 1, 'x'},
		"no status":                 headers("server", "x"),
		"a status that is a word":   headers(":status", "ok"),
		"a status out of range":     headers(":status", "99"),
		"headers cut short":         ok[:len(ok)-1],
		"a frame cut short":         {0x21, 0x05, 1},
		"a length cut short":        {frameHeaders},
		"headers that do not parse": {frameHeaders, 3, 0, 0, 0x1f},
		"more headers than read":    {frameHeaders, 0x80, 0x01, 0x00, 0x01},
	} {
		if got, err := readStatus(reader(in)); err == nil {
			t.Errorf("%s: status %d", name, got)
		} else if err == io.EOF {
			t.Errorf("%s: reported as the end of the stream", name)
		}
	}
}

func TestReadSettings(t *testing.T) {
	// The type of the stream is read by the caller.
	got, err := readSettings(reader(warpSettings[1:]))
	if err != nil || got != "0x276=1 0x33=1" {
		t.Errorf("settings %q, %v", got, err)
	}
	if got, err := readSettings(reader([]byte{frameSettings, 0})); err != nil || got != "" {
		t.Errorf("no settings: %q, %v", got, err)
	}
	for name, in := range map[string][]byte{
		"another frame first":   {frameData, 0},
		"cut short":             {frameSettings, 4, 0x33},
		"an identifier alone":   {frameSettings, 1, 0x33},
		"more than is read":     {frameSettings, 0x80, 0x00, 0x10, 0x01},
		"nothing on the stream": nil,
	} {
		if got, err := readSettings(reader(in)); err == nil {
			t.Errorf("%s: settings %q", name, got)
		}
	}
}

func TestReadCapsules(t *testing.T) {
	v4 := []byte{0x00, 4, 10, 0, 0, 1, 24}
	v6 := append(append([]byte{0x41, 0x00, 6}, netip.MustParseAddr("fd00::1").AsSlice()...), 64)
	both := append(append([]byte{}, v4...), v6...)
	capsule := func(typ byte, value []byte) []byte {
		return append(quicvarint.Append([]byte{typ}, uint64(len(value))), value...)
	}
	data := func(payload []byte) []byte {
		return append(quicvarint.Append([]byte{frameData}, uint64(len(payload))), payload...)
	}
	stream := bytes.Join([][]byte{
		capsule(0x17, []byte("unknown")),
		capsule(capsuleAddressAssign, v4),
		capsule(capsuleAddressAssign, []byte{0x00, 5, 1, 2, 3, 4, 8}),  // no such IP version
		capsule(capsuleAddressAssign, []byte{0x00, 4, 1, 2, 3, 4, 33}), // no such prefix
		capsule(capsuleAddressAssign, v4[:5]),                          // cut short
		capsule(capsuleAddressAssign, nil),
		capsule(capsuleAddressAssign, both),
	}, nil)

	want := [][]netip.Prefix{
		{netip.MustParsePrefix("10.0.0.1/24")},
		nil,
		{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("fd00::1/64")},
	}
	// Whole, and cut into frames of every size, with frames of other
	// types between them: the capsules are the same.
	for size := 1; size <= len(stream); size++ {
		var framed []byte
		for rest := stream; len(rest) > 0; {
			n := min(size, len(rest))
			framed = append(framed, data(rest[:n])...)
			framed = append(framed, 0x21, 0x02, 0xff, 0xff, frameData, 0x00)
			rest = rest[n:]
		}
		var got [][]netip.Prefix
		err := readCapsules(&body{r: reader(framed)}, func(p []netip.Prefix) { got = append(got, p) }, nil)
		if err != io.EOF {
			t.Fatalf("frames of %d bytes: ended with %v", size, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("frames of %d bytes: assigned %v", size, got)
		}
	}

	// A stream that ends inside a capsule or a frame did not end well.
	for name, in := range map[string][]byte{
		"inside a capsule":        data([]byte{capsuleAddressAssign, 7, 0x00, 4}),
		"inside a skipped one":    data([]byte{0x17, 7, 1}),
		"after a capsule's type":  data([]byte{0x17}),
		"inside a frame":          {frameData, 9, 0x17, 0x00},
		"inside a frame's header": append(data([]byte{0x17, 0x00}), frameData),
	} {
		if err := readCapsules(&body{r: reader(in)}, nil, nil); err == nil || err == io.EOF {
			t.Errorf("a stream that ends %s: %v", name, err)
		}
	}
	// One larger than is looked into is passed over, whatever its type.
	big := append([]byte{capsuleAddressAssign, 0x80, 0x00, 0x10, 0x01}, make([]byte, maxCapsule+1)...)
	big = append(big, capsule(capsuleAddressAssign, v4)...)
	var got [][]netip.Prefix
	if err := readCapsules(bytes.NewReader(big), func(p []netip.Prefix) { got = append(got, p) }, nil); err != io.EOF || len(got) != 1 {
		t.Errorf("after a large capsule: %v, %v", got, err)
	}
}

func FuzzReadStatus(f *testing.F) {
	f.Add(headers(":status", "200"))
	f.Add([]byte{0x21, 0x00, frameHeaders, 3, 0, 0, 0xd9})
	f.Fuzz(func(t *testing.T, in []byte) {
		status, err := readStatus(reader(in))
		if err == nil && (status < 200 || status > 599) {
			t.Fatalf("status %d without an error", status)
		}
		readSettings(reader(in))
	})
}

func FuzzReadCapsules(f *testing.F) {
	f.Add([]byte{frameData, 9, capsuleAddressAssign, 7, 0x00, 4, 10, 0, 0, 1, 24})
	f.Add([]byte{frameData, 2, 0x17, 0x00})
	f.Add([]byte{capsuleDatagram, 3, 0x45, 0, 0, capsuleAddressAssign, 7, 0x00, 4, 10, 0, 0, 1, 24})
	f.Fuzz(func(t *testing.T, in []byte) {
		check := func(prefixes []netip.Prefix) {
			for _, p := range prefixes {
				if !p.IsValid() {
					t.Fatalf("assigned %v", p)
				}
			}
		}
		if err := readCapsules(&body{r: reader(in)}, check, nil); err == nil {
			t.Fatal("ended without an error")
		}
		// The same bytes as the body of an answer over HTTP/2, where
		// packets are capsules too: none is larger than is looked at.
		packet := func(b []byte) {
			if len(b) > maxCapsule {
				t.Fatalf("a packet of %d bytes", len(b))
			}
		}
		if err := readCapsules(bytes.NewReader(in), check, packet); err == nil {
			t.Fatal("ended without an error")
		}
		if prefixes, ok := parseAssigned(in); ok {
			check(prefixes)
		}
	})
}
