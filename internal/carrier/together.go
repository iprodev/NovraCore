// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"net"
	"sync"
	"time"
)

// together is a connection whose last message of the TLS handshake waits a moment for what
// is said next, to go with it in one packet: it is 64 bytes, and a packet of its own else.
// A browser's goes so as often as not, whose request is ready by then.
type together struct {
	net.Conn
	most time.Duration

	mu    sync.Mutex
	state int
	held  []byte
	err   error // of what was written since, said by the next write
}

const (
	// The first message goes as it is; so does every one before something came.
	beforeAnswer = iota
	// What is written then is of the handshake: it waits.
	shaking
	// The handshake is done: what waits goes with the next.
	lastWaits
	// And from then on everything as it is.
	asItIs
)

func newTogether(conn net.Conn, most time.Duration) *together {
	return &together{Conn: conn, most: most}
}

func (t *together) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 {
		t.mu.Lock()
		if t.state == beforeAnswer {
			t.state = shaking
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *together) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		return 0, t.err
	}
	switch t.state {
	case shaking:
		if t.held == nil {
			time.AfterFunc(t.most, t.lets)
		}
		t.held = append(t.held, b...)
		return len(b), nil
	case lastWaits:
		if t.state = asItIs; len(t.held) > 0 {
			all := append(t.held, b...)
			t.held = nil
			if _, t.err = t.Conn.Write(all); t.err != nil {
				return 0, t.err
			}
			return len(b), nil
		}
	}
	return t.Conn.Write(b)
}

// done is said once the handshake is: what comes next is what its last message goes with.
func (t *together) done() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state = lastWaits
}

// lets sends what waits.
func (t *together) lets() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.held) > 0 && t.err == nil {
		_, t.err = t.Conn.Write(t.held)
	}
	t.held = nil
}

// Close sends what waits, and closes the connection.
func (t *together) Close() error {
	t.lets()
	return t.Conn.Close()
}
