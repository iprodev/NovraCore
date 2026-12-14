// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import "testing"

// A handshake is seen beginning as a stream carries it, and in the
// relay's frame, as a connection through a Novra server goes; other
// writes are not taken for one.
func TestHelloSeen(t *testing.T) {
	clientHello := append([]byte{0x16, 3, 1, 0x05, 0xc6, 1}, make([]byte, 1474)...)
	serverHello := []byte{0x16, 3, 3, 0, 0x7a, 2, 0, 0, 0x76, 3, 3}
	framed := func(p []byte) []byte { return append([]byte{byte(len(p) >> 8), byte(len(p))}, p...) }
	for name, c := range map[string]struct {
		p    []byte
		want bool
	}{
		"a ClientHello":                         {clientHello, true},
		"a ServerHello":                         {serverHello, true},
		"a ClientHello in the relay's frame":    {framed(clientHello), true},
		"a ServerHello in the relay's frame":    {framed(serverHello), true},
		"the start of one in the relay's frame": {framed(clientHello)[:40], true},
		"application data":                      {[]byte{0x17, 3, 3, 0, 40, 1, 2, 3}, false},
		"a Finished":                            {[]byte{0x16, 3, 3, 0, 40, 20, 0, 0}, false},
		"the relay's request":                   {[]byte{1, 1, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e'}, false},
		"too short":                             {[]byte{0x16, 3}, false},
	} {
		if got := tlsHello(c.p); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
