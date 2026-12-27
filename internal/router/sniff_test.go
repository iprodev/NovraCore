// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// clientHello returns what a TLS client sends first when it asks for name.
func clientHello(t testing.TB, name string, protos ...string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: name, NextProtos: protos, InsecureSkipVerify: name == ""})
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Handshake() // fails when the other end is closed, which is fine
	}()
	server.SetDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

// inRecords splits the handshake message of one record over records of at
// most size bytes.
func inRecords(hello []byte, size int) []byte {
	var out []byte
	for body := hello[5:]; len(body) > 0; {
		n := min(size, len(body))
		out = append(out, 22, 3, 1, byte(n>>8), byte(n))
		out = append(out, body[:n]...)
		body = body[n:]
	}
	return out
}

func TestNameOfTLS(t *testing.T) {
	hello := clientHello(t, "www.example.ir", "h2", "http/1.1")
	if name, more := Name(hello); name != "www.example.ir" || more {
		t.Fatalf("Name = %q, %v", name, more)
	}
	// What follows the ClientHello does not matter.
	if name, more := Name(append(bytes.Clone(hello), 20, 3, 3, 0, 1, 1)); name != "www.example.ir" || more {
		t.Errorf("with more after it: %q, %v", name, more)
	}
	// As the bytes arrive: no name before it is there, never a wrong
	// one, and more is asked for until then.
	found := false
	for n := 0; n <= len(hello); n++ {
		name, more := Name(hello[:n])
		switch {
		case name == "www.example.ir" && !more:
			found = true
		case name == "" && more && !found:
		default:
			t.Fatalf("after %d of %d bytes: %q, %v (found before: %v)", n, len(hello), name, more, found)
		}
	}
	// A ClientHello spread over several records, whole and as it arrives.
	for _, size := range []int{1, 3, 4, 5, 50, 300, len(hello)} {
		spread := inRecords(hello, size)
		if name, more := Name(spread); name != "www.example.ir" || more {
			t.Errorf("in records of %d bytes: %q, %v", size, name, more)
		}
		found = false
		for n := 0; n <= len(spread); n += 7 {
			name, more := Name(spread[:n])
			if name == "www.example.ir" && !more {
				found = true
			} else if name != "" || !more || found {
				t.Fatalf("in records of %d bytes, after %d: %q, %v", size, n, name, more)
			}
		}
	}

	// A client that names no server.
	if name, more := Name(clientHello(t, "")); name != "" || more {
		t.Errorf("no server name: %q, %v", name, more)
	}
	// The name is brought into the form names are compared in.
	if name, _ := Name(clientHello(t, "Example.COM")); name != "example.com" {
		t.Errorf("a name in capitals: %q", name)
	}
}

func TestNameOfHTTP(t *testing.T) {
	for request, want := range map[string]string{
		"GET / HTTP/1.1\r\nHost: example.ir\r\n\r\n":                                       "example.ir",
		"GET / HTTP/1.1\r\nUser-Agent: x\r\nhost:Example.IR:8080\r\nAccept: */*\r\n\r\n":   "example.ir",
		"POST /form HTTP/1.1\r\nHOST:   www.example.com  \r\nContent-Length: 3\r\n\r\nabc": "www.example.com",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n":                "example.com",
		"HEAD / HTTP/1.0\r\n\r\n":                                                "",
		"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n":                              "",
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n":                     "",
		"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n":                               "",
		"GET / HTTP/1.1\r\nX-Host: wrong.example\r\nHost: right.example\r\n\r\n": "right.example",
	} {
		name, more := Name([]byte(request))
		if name != want || more {
			t.Errorf("%q: %q, %v", request, name, more)
		}
		// As it arrives: never another name, and until the name is
		// there, more is asked for.
		found := false
		for n := 0; n < len(request); n++ {
			name, more := Name([]byte(request[:n]))
			switch {
			case want != "" && name == want && !more:
				found = true
			case name != "":
				t.Fatalf("%q after %d bytes: %q", request, n, name)
			case want != "" && !found && !more:
				t.Fatalf("%q after %d bytes: no more is asked for", request, n)
			}
		}
		if want != "" && !found {
			t.Errorf("%q: the name is not found before the request ends", request)
		}
	}
}

func TestNameOfNeither(t *testing.T) {
	for what, first := range map[string][]byte{
		"ssh":             []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"smtp client":     []byte("EHLO mail.example.com\r\n"),
		"random":          {0x00, 0x01, 0x02, 0x03, 0xff},
		"tls alert":       {21, 3, 3, 0, 2, 2, 40},
		"tls application": {23, 3, 3, 0, 5, 1, 2, 3, 4, 5},
		"server hello":    {22, 3, 3, 0, 5, 2, 0, 0, 1, 0},
		"sslv2":           {0x80, 0x2e, 1, 0, 2},
		"empty record":    {22, 3, 1, 0, 0},
		"huge record":     {22, 3, 1, 0xff, 0xff, 1},
		"almost http":     []byte("GETX / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"lower case":      []byte("get / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
	} {
		if name, more := Name(first); name != "" || more {
			t.Errorf("%s: %q, %v", what, name, more)
		}
	}
	if name, more := Name(nil); name != "" || !more {
		t.Errorf("nothing yet: %q, %v", name, more)
	}
	// Headers without end stop being waited for.
	long := []byte("GET / HTTP/1.1\r\n" + strings.Repeat("X-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 400))
	if name, more := Name(long); name != "" || more {
		t.Errorf("headers without end: %q, %v", name, more)
	}
	// So does a ClientHello that claims to be longer than any is.
	endless := inRecords(append([]byte{22, 3, 1, 0, 0, 1, 0xff, 0xff, 0xff}, make([]byte, 20000)...), 4000)
	if name, more := Name(endless); name != "" || more {
		t.Errorf("a ClientHello without end: %q, %v", name, more)
	}
}

func FuzzName(f *testing.F) {
	hello := clientHello(f, "www.example.ir", "h2")
	f.Add(hello)
	f.Add(hello[:len(hello)/2])
	f.Add(inRecords(hello, 100))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.ir\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost"))
	f.Add([]byte{22, 3, 1, 0, 5, 1, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		name, more := Name(b)
		if name != "" && more {
			t.Fatalf("a name %q, and more asked for", name)
		}
		if name != "" {
			if clean, err := cleanName(name); err != nil || clean != name {
				t.Fatalf("%q is not a name in the form names are compared in: %v", name, err)
			}
		}
		if more && len(b) > SniffLimit+16384+512 {
			t.Fatalf("more asked for after %d bytes", len(b))
		}
	})
}

// What an application speaks is told from its first bytes.
func TestProtocol(t *testing.T) {
	hello := clientHello(t, "example.com")
	for name, c := range map[string]struct {
		first []byte
		want  string
	}{
		"tls":        {hello, "tls"},
		"http":       {[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), "http"},
		"bittorrent": {append(append([]byte{}, btHandshake...), make([]byte, 48)...), "bittorrent"},
		"tracker":    {[]byte("GET /announce?info_hash=%ca%67&port=6881 HTTP/1.1\r\nHost: tracker.test\r\n\r\n"), "bittorrent"},
		"ssh":        {[]byte("SSH-2.0-OpenSSH_9.6\r\n"), ""},
		"nothing":    {nil, ""},
	} {
		if got := Protocol(c.first); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	quic := make([]byte, 1252)
	quic[0] = 0xc3
	binary.BigEndian.PutUint32(quic[1:], 1)
	quic[5] = 8
	quic2 := append([]byte(nil), quic...)
	quic2[0] = 0xd3
	binary.BigEndian.PutUint32(quic2[1:], 0x6b3343cf)
	short := append([]byte(nil), quic[:600]...)
	handshake := append([]byte(nil), quic...)
	handshake[0] = 0xe3 // a Handshake packet is not how a flow begins
	syn := make([]byte, 20)
	syn[0] = 0x41
	tracker := append(append([]byte{}, utpTracker...), make([]byte, 8)...)
	dns := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	for name, c := range map[string]struct {
		d    []byte
		want string
	}{
		"quic v1":         {quic, "quic"},
		"quic v2":         {quic2, "quic"},
		"quic too short":  {short, ""},
		"quic handshake":  {handshake, ""},
		"dht query":       {[]byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"), "bittorrent"},
		"dht answer":      {[]byte("d2:ip6:\xcb\x00\x71\x05\x1a\xe11:rd2:id20:abcdefghij0123456789e1:t2:aa1:y1:re"), "bittorrent"},
		"dht error":       {[]byte("d1:eli201e7:Genericre1:t2:aa1:y1:ee"), "bittorrent"},
		"a dictionary":    {[]byte("d1:ad2:id20:abcdefghij0123456789ee"), ""},
		"utp syn":         {syn, "bittorrent"},
		"utp syn, longer": {append(append([]byte{0x41, 2}, make([]byte, 18)...), 0, 8, 0, 0, 0, 0, 0, 0, 0, 0), "bittorrent"},
		"utp data":        {append([]byte{0x01}, make([]byte, 60)...), ""},
		"like a utp syn":  {append([]byte{0x41}, make([]byte, 60)...), ""},
		"tracker":         {tracker, "bittorrent"},
		"dns":             {dns, ""},
		"nothing":         {nil, ""},
	} {
		if got := DatagramProtocol(c.d); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Whether a stream is BitTorrent's is told from its first bytes, as many as there
// are, and asks for more only where they could still be.
func TestTorrent(t *testing.T) {
	hello := clientHello(t, "example.com")
	peer := append(append([]byte{}, btHandshake...), make([]byte, 48)...)
	long := []byte("GET /" + strings.Repeat("a", SniffLimit))
	for name, c := range map[string]struct {
		first    []byte
		is, more bool
	}{
		"nothing":                 {nil, false, true},
		"a peer":                  {peer, true, false},
		"a peer, no more than so": {btHandshake, true, false},
		"part of one":             {peer[:5], false, true},
		"almost one":              {append(append([]byte{}, peer[:10]...), "something else, longer"...), false, false},
		"announce":                {[]byte("GET /announce?info_hash=%ca%67 HTTP/1.1\r\n"), true, false},
		"announce, later":         {[]byte("GET /x/announce.php?passkey=1&info_hash=%ca%67&port=1 HTTP/1.0\r\n"), true, false},
		"scrape":                  {[]byte("GET /scrape?info_hash=%ca%67 HTTP/1.1\r\n"), true, false},
		"announce, cut":           {[]byte("GET /announce?info_ha"), false, true},
		"a page":                  {[]byte("GET /a?q=info_hash%3D1 HTTP/1.1\r\nHost: example.com\r\n\r\n"), false, false},
		"a page about it":         {[]byte("GET /info_hash=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"), false, false},
		"HTTP/0.9":                {[]byte("GET /\r\n"), false, false},
		"no end to it":            {long, false, false},
		"a form":                  {[]byte("POST /announce?info_hash=1 HTTP/1.1\r\n"), false, false},
		"G":                       {[]byte("G"), false, true},
		"tls":                     {hello, false, false},
		"ssh":                     {[]byte("SSH-2.0-OpenSSH_9.6\r\n"), false, false},
		"mail":                    {[]byte("EHLO example.com\r\n"), false, false},
	} {
		if is, more := Torrent(c.first); is != c.is || more != c.more {
			t.Errorf("%s: %v, more %v; want %v, %v", name, is, more, c.is, c.more)
		}
	}
}
