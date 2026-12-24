// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// A hello to be seen is one a server reads the name from, no longer than it may
// be, and another each time.
func TestHelloFor(t *testing.T) {
	for _, tc := range []struct{ most, least int }{{1400, 500}, {520, 500}, {400, 250}} {
		b, err := HelloFor("www.example.test", tc.most)
		if err != nil || len(b) > tc.most || len(b) < tc.least {
			t.Errorf("of at most %d bytes: %d, %v", tc.most, len(b), err)
			continue
		}
		read := ""
		near, far := net.Pipe()
		go func() { near.Write(b); io.Copy(io.Discard, near) }()
		far.SetDeadline(time.Now().Add(5 * time.Second))
		seen := errors.New("seen")
		err = tls.Server(far, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			read = h.ServerName
			return nil, seen
		}}).Handshake()
		if !errors.Is(err, seen) || read != "www.example.test" {
			t.Errorf("of at most %d bytes: a server reads %q, %v", tc.most, read, err)
		}
		near.Close()
		if again, _ := HelloFor("www.example.test", tc.most); bytes.Equal(again, b) {
			t.Error("the same twice")
		}
	}
	if b, err := HelloFor("www.example.test", 100); err == nil {
		t.Errorf("%d bytes where 100 are allowed", len(b))
	}
}
