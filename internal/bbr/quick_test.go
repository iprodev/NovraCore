// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
)

// wire is one end of a line between two programs, in the time of a test: what is written
// comes out at the other end late seconds after it was through, at rate bytes a second. A
// packet takes the system some microseconds to send, as on a server.
type wire struct {
	net.PacketConn // what else there is to it is not asked for
	addr           net.Addr
	rate           float64
	late           time.Duration
	other          *wire

	mu     sync.Mutex
	free   time.Time // when the line has carried all that this end wrote
	coming []datagram
	news   chan struct{}
	ends   chan struct{}
	once   sync.Once
}

type datagram struct {
	of []byte
	at time.Time
}

func newWire(rate float64, late time.Duration) (a, b *wire) {
	end := func(port int) *wire {
		return &wire{addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}, rate: rate, late: late, news: make(chan struct{}, 1), ends: make(chan struct{})}
	}
	a, b = end(1), end(2)
	a.other, b.other = b, a
	return a, b
}

func (w *wire) WriteTo(p []byte, _ net.Addr) (int, error) {
	time.Sleep(4 * time.Microsecond)
	w.mu.Lock()
	if now := time.Now(); w.free.Before(now) {
		w.free = now
	}
	w.free = w.free.Add(time.Duration(float64(len(p)) / w.rate * float64(time.Second)))
	at := w.free.Add(w.late)
	w.mu.Unlock()
	o := w.other
	o.mu.Lock()
	o.coming = append(o.coming, datagram{append([]byte(nil), p...), at})
	o.mu.Unlock()
	select {
	case o.news <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (w *wire) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		w.mu.Lock()
		var wait <-chan time.Time
		if len(w.coming) > 0 {
			d := w.coming[0]
			in := time.Until(d.at)
			if in <= 0 {
				w.coming = w.coming[1:]
				w.mu.Unlock()
				return copy(p, d.of), w.other.addr, nil
			}
			wait = time.After(in)
		}
		w.mu.Unlock()
		select {
		case <-wait:
		case <-w.news:
		case <-w.ends:
			return 0, nil, net.ErrClosed
		}
	}
}

func (w *wire) LocalAddr() net.Addr              { return w.addr }
func (w *wire) SetReadDeadline(time.Time) error  { return w.Close() } // when quic-go ends
func (w *wire) SetWriteDeadline(time.Time) error { return nil }
func (w *wire) SetDeadline(time.Time) error      { return w.Close() }
func (w *wire) Close() error {
	w.once.Do(func() { close(w.ends) })
	return nil
}

func certificate(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"t.test"}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// One connection fills a line that carries 300 Mbit/s: how many packets may wait for the
// system to take them does not bound how many leave in a millisecond, the time that is
// between two times that packets leave.
func TestAQuickLineIsFilled(t *testing.T) {
	today := time.Now()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(today)) // quic-go's clock begins with the program, and this one in 2000
		const rate = 300e6 / 8
		near, far := newWire(rate, 10*time.Millisecond)
		conf := &quic.Config{NewCongestionController: New, InitialStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20, MaxConnectionReceiveWindow: 8 << 20}
		server := &quic.Transport{Conn: far}
		ln, err := server.Listen(&tls.Config{Certificates: []tls.Certificate{certificate(t)}, NextProtos: []string{"t"}}, conf)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept(t.Context())
			if err != nil {
				return
			}
			str, err := conn.OpenUniStream()
			if err != nil {
				return
			}
			for buf := make([]byte, 64<<10); ; {
				if _, err := str.Write(buf); err != nil {
					return
				}
			}
		}()
		client := &quic.Transport{Conn: near}
		conn, err := client.Dial(t.Context(), far.addr, &tls.Config{InsecureSkipVerify: true, ServerName: "t.test", NextProtos: []string{"t"}}, conf)
		if err != nil {
			t.Fatal(err)
		}
		str, err := conn.AcceptUniStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var came int64
		read := func(long time.Duration) float64 {
			came = 0
			began := time.Now()
			for buf := make([]byte, 64<<10); time.Since(began) < long; {
				n, err := io.ReadFull(str, buf)
				if err != nil {
					t.Fatal(err)
				}
				came += int64(n)
			}
			return float64(came) / time.Since(began).Seconds()
		}
		read(500 * time.Millisecond)
		if got := read(500 * time.Millisecond); got < 0.8*rate {
			t.Errorf("%.0f Mbit/s of the 300 that the line carries", got*8/1e6)
		} else {
			t.Logf("%.0f Mbit/s", got*8/1e6)
		}
		conn.CloseWithError(0, "")
		client.Close()
		ln.Close()
		server.Close()
		near.Close()
		far.Close()
	})
}
