// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// together is a connection whose last message of the TLS handshake waits a moment for what
// is said next, to go with it in one packet: it is 64 bytes, and a packet of its own else.
// A browser's goes so as often as not, whose request is ready by then.
type together struct {
	net.Conn
	most time.Duration

	// answered: something came; through: the handshake is done, and what waited went, so
	// that everything goes as it is.
	answered, through atomic.Bool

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
)

func newTogether(conn net.Conn, most time.Duration) *together {
	return &together{Conn: conn, most: most}
}

func (t *together) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 && !t.answered.Load() {
		t.answered.Store(true)
	}
	return n, err
}

func (t *together) Write(b []byte) (int, error) {
	if t.through.Load() {
		return t.Conn.Write(b) // which may wait for long, with nothing held
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		return 0, t.err
	}
	if t.state == beforeAnswer && t.answered.Load() {
		t.state = shaking
	}
	switch t.state {
	case shaking:
		if t.held == nil {
			time.AfterFunc(t.most, t.lets)
		}
		t.held = append(t.held, b...)
		return len(b), nil
	case lastWaits:
		if len(t.held) > 0 {
			b = append(t.held, b...)
		}
		n := len(b) - len(t.held)
		t.held = nil
		if _, t.err = t.Conn.Write(b); t.err != nil {
			return 0, t.err
		}
		t.through.Store(true)
		return n, nil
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
	if !t.through.Load() {
		t.lets()
	}
	return t.Conn.Close()
}
