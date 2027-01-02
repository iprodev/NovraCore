// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pion/datachannel"
)

// Stream is a data channel as a stream: what is written goes in messages
// of at most 16 KB, each once little of what was written before waits to go.
type Stream struct {
	dc            *datachannel.DataChannel
	out           *sending
	local, remote net.Addr
	end           func()
	rest          []byte
	buf           []byte

	mu   sync.Mutex
	wd   time.Time
	wake chan struct{} // closed when the buffer drains or the deadline moves
	once sync.Once
	done chan struct{}
}

// newStream makes a stream of a data channel, whose packets out has leave; end is
// called once when it is closed.
func newStream(dc *datachannel.DataChannel, out *sending, local, remote net.Addr, end func()) *Stream {
	s := &Stream{dc: dc, out: out, local: local, remote: remote, end: end, buf: make([]byte, 64<<10),
		wake: make(chan struct{}), done: make(chan struct{})}
	dc.SetBufferedAmountLowThreshold(0)
	dc.OnBufferedAmountLow(s.poke)
	return s
}

func (s *Stream) poke() {
	s.mu.Lock()
	close(s.wake)
	s.wake = make(chan struct{})
	s.mu.Unlock()
}

func (s *Stream) Read(p []byte) (int, error) {
	for len(s.rest) == 0 {
		n, _, err := s.dc.ReadDataChannel(s.buf)
		if err != nil {
			if err == io.EOF {
				return 0, io.EOF
			}
			select {
			case <-s.done:
				return 0, net.ErrClosed
			default:
			}
			return 0, err
		}
		s.rest = s.buf[:n]
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

func (s *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n, err := s.room()
		if err != nil {
			return written, err
		}
		n = min(n, len(p))
		if _, err := s.dc.WriteDataChannel(p[:n], false); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// room waits until little waits to go, and returns how much may be written then;
// or until the deadline passes or the stream is closed.
func (s *Stream) room() (int, error) {
	for {
		s.mu.Lock()
		wake, wd := s.wake, s.wd
		s.mu.Unlock()
		n, soon := s.out.room(int(s.dc.BufferedAmount()))
		if n > 0 {
			return n, nil
		}
		var timeout <-chan time.Time
		var t *time.Timer
		if !wd.IsZero() {
			d := time.Until(wd)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			timeout = t.C
		}
		var err error
		select {
		case <-wake:
		case <-soon:
		case <-timeout:
			err = os.ErrDeadlineExceeded
		case <-s.done:
			err = net.ErrClosed
		case <-s.out.closed:
			err = net.ErrClosed // the peer is gone
		}
		if t != nil {
			t.Stop()
		}
		if err != nil {
			return 0, err
		}
	}
}

func (s *Stream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.dc.Close()
		if s.end != nil {
			s.end()
		}
	})
	return nil
}

func (s *Stream) LocalAddr() net.Addr  { return s.local }
func (s *Stream) RemoteAddr() net.Addr { return s.remote }

func (s *Stream) SetDeadline(t time.Time) error {
	s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error { return s.dc.SetReadDeadline(t) }

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wd = t
	close(s.wake)
	s.wake = make(chan struct{})
	s.mu.Unlock()
	return nil
}
