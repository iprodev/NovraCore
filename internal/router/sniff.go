// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"
)

// SniffLimit is how much of what an application sends first is worth
// looking at for a name. A TLS ClientHello with post-quantum key shares
// has under two thousand bytes; the headers of an HTTP request seldom have
// more than a few thousand.
const SniffLimit = 8192

// Name looks in the first bytes an application sent for the name of the
// host it wants: the server name of a TLS ClientHello, or the Host of an
// HTTP request. more reports that no name was found yet and that the bytes
// could still hold one once more of them are there; it is false once a
// name was found, or once the bytes are neither.
//
// The name found is the one the application says in the clear. With
// Encrypted ClientHello that is the name of the service that hides the
// real one, not the real one.
func Name(first []byte) (name string, more bool) {
	if len(first) == 0 {
		return "", true
	}
	if first[0] == 22 {
		return tlsName(first)
	}
	return httpName(first)
}

// tlsName reads the server name from a ClientHello, which may be spread
// over several records.
func tlsName(b []byte) (string, bool) {
	var hello []byte
	want := -1 // the length of the ClientHello with its header, once that was read
	// short is what is said when the bytes end before the ClientHello
	// does: the name may be in the part that is there already.
	short := func() (string, bool) {
		if len(hello) > 4 {
			if name := helloName(hello[4:]); name != "" {
				return name, false
			}
		}
		return "", len(hello)+len(b) < SniffLimit
	}
	for {
		if len(b) < 5 {
			return short()
		}
		if b[0] != 22 || b[1] != 3 {
			return "", false
		}
		size := int(binary.BigEndian.Uint16(b[3:5]))
		if size == 0 || size > 16384+256 {
			return "", false
		}
		record := b[5:]
		whole := len(record) >= size
		if whole {
			record = record[:size]
		}
		hello = append(hello, record...)
		if want < 0 && len(hello) >= 4 {
			if hello[0] != 1 {
				return "", false // a handshake message, but not a ClientHello
			}
			want = 4 + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
		}
		if want >= 0 && len(hello) >= want {
			return helloName(hello[4:want]), false
		}
		if !whole {
			b = nil
			return short()
		}
		b = b[5+size:]
	}
}

// helloName reads the server name from the body of a ClientHello, or from
// as much of one as is there.
func helloName(b []byte) string {
	// Version and random.
	if len(b) < 34 {
		return ""
	}
	b = b[34:]
	// Session ID, cipher suites, compression methods.
	for _, width := range []int{1, 2, 1} {
		if len(b) < width {
			return ""
		}
		size := int(b[0])
		if width == 2 {
			size = int(binary.BigEndian.Uint16(b))
		}
		if len(b) < width+size {
			return ""
		}
		b = b[width+size:]
	}
	if len(b) < 2 {
		return ""
	}
	// The extensions; their total length is not needed, and the last
	// may be cut short.
	b = b[2:]
	for len(b) >= 4 {
		kind := binary.BigEndian.Uint16(b)
		size := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if len(b) < size {
			return ""
		}
		if kind != 0 {
			b = b[size:]
			continue
		}
		// server_name: a list, of which only host names are defined.
		ext := b[:size]
		if len(ext) < 2 {
			return ""
		}
		ext = ext[2:]
		for len(ext) >= 3 {
			nameType := ext[0]
			n := int(binary.BigEndian.Uint16(ext[1:]))
			ext = ext[3:]
			if len(ext) < n {
				return ""
			}
			if nameType == 0 {
				return hostName(string(ext[:n]))
			}
			ext = ext[n:]
		}
		return ""
	}
	return ""
}

// methods are the requests an HTTP/1 client begins with.
var methods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
}

// httpName reads the Host header of an HTTP/1 request.
func httpName(b []byte) (string, bool) {
	isRequest, could := httpRequest(b)
	if !isRequest {
		return "", could
	}
	lines, complete := httpHead(b)
	for _, line := range lines[min(1, len(lines)):] {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if ok && strings.EqualFold(string(bytes.TrimSpace(key)), "host") {
			return hostName(string(bytes.TrimSpace(value))), false
		}
	}
	return "", !complete && len(b) < SniffLimit
}

// httpRequest reports whether b begins an HTTP/1 request; could reports that it may,
// as far as there is of it.
func httpRequest(b []byte) (is, could bool) {
	for _, method := range methods {
		if bytes.HasPrefix(b, method) {
			return true, true
		}
		if len(b) < len(method) && bytes.HasPrefix(method, b) {
			return false, true // the beginning of a method so far
		}
	}
	return false, false
}

// httpHead returns the lines of an HTTP/1 request's head, as far as they are there, and
// whether that is all of it.
func httpHead(b []byte) (lines [][]byte, complete bool) {
	head, _, complete := bytes.Cut(b, []byte("\r\n\r\n"))
	lines = bytes.Split(head, []byte("\r\n"))
	if !complete {
		// The last line may be cut short.
		lines = lines[:len(lines)-1]
	}
	return lines, complete
}

// Attrs returns what the HTTP/1 request that first begins with says, for the rules that
// ask (Rule.Attrs): its headers, by their names in lower case, and the ":method" and
// ":path" of its first line. It is nil for what is no request.
func Attrs(first []byte) map[string]string {
	if is, _ := httpRequest(first); !is {
		return nil
	}
	lines, _ := httpHead(first)
	if len(lines) == 0 {
		return nil
	}
	method, rest, _ := bytes.Cut(lines[0], []byte(" "))
	path, _, _ := bytes.Cut(rest, []byte(" "))
	said := map[string]string{":method": string(method), ":path": string(path)}
	for _, line := range lines[1:] {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		name, text := strings.ToLower(string(bytes.TrimSpace(key))), string(bytes.TrimSpace(value))
		if before, twice := said[name]; twice {
			text = before + ", " + text
		}
		said[name] = text
	}
	return said
}

// hostName brings what an application named into the form names are
// compared in, and returns nothing for what is not a name: an address, or
// bytes no name is made of.
func hostName(s string) string {
	if strings.HasPrefix(s, "[") {
		return "" // an IPv6 address
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i] // a port
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "*") {
		return ""
	}
	name, err := cleanName(s)
	if err != nil {
		return ""
	}
	return name
}

// btHandshake is how a BitTorrent peer begins a connection.
var btHandshake = append([]byte{19}, "BitTorrent protocol"...)

// Protocol tells what the first bytes of a stream are: "tls", "http" or
// "bittorrent" (a peer's handshake, or a request to a tracker); "" for none of
// them.
func Protocol(first []byte) string {
	switch {
	case len(first) >= 3 && first[0] == 22 && first[1] == 3:
		return "tls"
	case bytes.HasPrefix(first, btHandshake):
		return "bittorrent"
	}
	for _, method := range methods {
		if bytes.HasPrefix(first, method) {
			if is, _ := asksTracker(first); is {
				return "bittorrent"
			}
			return "http"
		}
	}
	return ""
}

// Torrent reports whether the first bytes of a stream are BitTorrent's: a
// peer's handshake, or a request to a tracker over HTTP. more reports that they
// are not so far, and still could be once more of them are there. A handshake
// that is encrypted (MSE) looks like nothing, and one over TLS is told by the
// tracker's name at most (Name).
func Torrent(first []byte) (is, more bool) {
	if len(first) < len(btHandshake) {
		if bytes.HasPrefix(btHandshake, first) {
			return false, true
		}
	} else if bytes.HasPrefix(first, btHandshake) {
		return true, false
	}
	return asksTracker(first)
}

// asksTracker reports whether an HTTP request is one to a BitTorrent tracker
// (BEP 3, BEP 48): a GET whose query names a torrent by its info_hash. more
// reports that its first line is not whole yet.
func asksTracker(b []byte) (is, more bool) {
	get := methods[0]
	if len(b) < len(get) {
		return false, bytes.HasPrefix(get, b)
	}
	if !bytes.HasPrefix(b, get) {
		return false, false
	}
	target, _, whole := bytes.Cut(b[len(get):], []byte(" "))
	if _, query, ok := bytes.Cut(target, []byte("?")); ok {
		for len(query) > 0 {
			var one []byte
			one, query, _ = bytes.Cut(query, []byte("&"))
			if bytes.HasPrefix(one, []byte("info_hash=")) {
				return true, false
			}
		}
	}
	return false, !whole && !bytes.ContainsAny(target, "\r\n") && len(b) < SniffLimit
}

// utpTracker is how a request to a BitTorrent tracker over UDP begins: the
// protocol's number (BEP 15).
var utpTracker = []byte{0, 0, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}

// DatagramProtocol tells what the first datagram of a flow is: "quic" or
// "bittorrent" (the DHT, a uTP connection, a tracker); "" for neither.
func DatagramProtocol(d []byte) string {
	// A QUIC client's first datagram holds an Initial packet, with a long
	// header, and is padded to 1200 bytes at least (RFC 9000, 14.1); the
	// type bits of Initial are 00 in version 1 and 01 in version 2
	// (RFC 9369).
	if len(d) >= 1200 && d[0]&0xc0 == 0xc0 && int(d[5]) <= 20 {
		switch v := binary.BigEndian.Uint32(d[1:5]); {
		case v == 1 && d[0]&0x30 == 0x00, v == 0x6b3343cf && d[0]&0x30 == 0x10:
			return "quic"
		}
	}
	if isDHT(d) || opensUTP(d) || len(d) >= 16 && bytes.HasPrefix(d, utpTracker) && binary.BigEndian.Uint32(d[8:12]) == 0 {
		return "bittorrent"
	}
	return ""
}

// isDHT reports whether d is a message of BitTorrent's DHT (BEP 5): a bencoded
// dictionary, whose keys are in order, so that "a" (a query's arguments), "r" (an
// answer), "e" (an error) or "ip" (BEP 42) comes first; and "y", which says which
// of them it is, is always there.
func isDHT(d []byte) bool {
	if len(d) < 12 || d[len(d)-1] != 'e' || !bytes.Contains(d, []byte("1:y1:")) {
		return false
	}
	for _, begins := range []string{"d1:ad", "d1:rd", "d1:el", "d2:ip"} {
		if bytes.HasPrefix(d, []byte(begins)) {
			return true
		}
	}
	return false
}

// opensUTP reports whether d opens a uTP connection (BEP 29), which BitTorrent
// alone speaks: ST_SYN of version 1, which has heard nothing of the other end yet
// (no time between them, nothing acknowledged) and carries nothing: a header of 20
// bytes, and one extension after it at the most.
func opensUTP(d []byte) bool {
	if len(d) < 20 || d[0] != 0x41 || binary.BigEndian.Uint32(d[8:]) != 0 || binary.BigEndian.Uint16(d[18:]) != 0 {
		return false
	}
	switch d[1] {
	case 0:
		return len(d) == 20
	case 1, 2:
		return len(d) >= 22 && d[20] == 0 && len(d) == 22+int(d[21])
	}
	return false
}

// ReadFirst reads what an application sends first, until the name it wants is
// found, no name can be in it, or the application has sent nothing more
// for wait. It returns what was read, which has to be sent on. With head it goes on
// to the end of an HTTP request's head, for Attrs.
func ReadFirst(conn net.Conn, wait time.Duration, head bool) (first []byte, name string) {
	buf := make([]byte, 0, 2048)
	deadline := time.Now().Add(wait)
	defer conn.SetReadDeadline(time.Time{})
	for {
		conn.SetReadDeadline(deadline)
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := conn.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			var more bool
			if name, more = Name(buf); !more && !(head && headGoesOn(buf)) {
				return buf, name
			}
		}
		if err != nil || len(buf) >= SniffLimit+16384 {
			return buf, name
		}
	}
}

// headGoesOn reports whether b is an HTTP request whose head is not whole yet.
func headGoesOn(b []byte) bool {
	is, _ := httpRequest(b)
	return is && len(b) < SniffLimit && !bytes.Contains(b, []byte("\r\n\r\n"))
}
