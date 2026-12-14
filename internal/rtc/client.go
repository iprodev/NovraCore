// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/sctp"
	"github.com/pion/stun/v3"
)

// Peer is what a client knows of a server: its ICE credentials and the
// fingerprint of its DTLS certificate.
type Peer struct {
	Credentials Credentials
	Fingerprint [32]byte
}

// ErrNotTheServer is a server whose certificate is not the one the link
// names.
var ErrNotTheServer = errors.New("rtc: the server's certificate is not the one the link names")

// Dial opens a data channel to the server at raddr over pc, as Chrome
// does: ICE checks, DTLS, SCTP, then the channel. The stream owns pc.
func Dial(ctx context.Context, pc net.PacketConn, raddr net.Addr, p Peer) (*Stream, error) {
	c := &client{pc: pc, raddr: raddr, checks: newChecks(NewCredentials(), p.Credentials),
		waiting: map[[stun.TransactionIDSize]byte]chan struct{}{}, done: make(chan struct{})}
	c.q = newQueueConn(c.send, raddr)
	c.heard.Store(time.Now().UnixNano())
	go c.read()
	fail := func(err error) (*Stream, error) {
		c.close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := c.check(ctx, false); err != nil {
		return fail(fmt.Errorf("rtc: no answer to ICE checks: %w", err))
	}
	go c.consent()
	cert, err := NewCertificate(30 * 24 * time.Hour)
	if err != nil {
		return fail(err)
	}
	var wrong atomic.Bool
	conn, err := dtls.Client(c.q, raddr, &dtls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || sha256.Sum256(raw[0]) != p.Fingerprint {
				wrong.Store(true)
				return ErrNotTheServer
			}
			return nil
		},
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AES128_CM_HMAC_SHA1_80, dtls.SRTP_AEAD_AES_256_GCM, dtls.SRTP_AEAD_AES_128_GCM,
		},
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			dtls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, dtls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		},
		EllipticCurves:         []elliptic.Curve{elliptic.X25519, elliptic.P256, elliptic.P384},
		ClientHelloMessageHook: chromeHello(),
		// Handshake fragments of 1175 bytes: datagrams of 1200, as Chrome's.
		MTU:           1175,
		LoggerFactory: quiet,
	})
	if err != nil {
		return fail(err)
	}
	c.dtls = conn
	if err := conn.HandshakeContext(ctx); err != nil {
		if wrong.Load() {
			return fail(ErrNotTheServer)
		}
		return fail(fmt.Errorf("rtc: DTLS: %w", err))
	}
	assoc, err := sctp.ClientContext(ctx, sctp.WithNetConn(conn), sctp.WithLoggerFactory(quiet),
		sctp.WithMaxReceiveBufferSize(receiveBuffer))
	if err != nil {
		return fail(fmt.Errorf("rtc: SCTP: %w", err))
	}
	c.assoc = assoc
	// As Chrome opens a channel: the first even stream (the DTLS client's),
	// reliable and ordered.
	dc, err := datachannel.Dial(assoc, 0, &datachannel.Config{
		ChannelType: datachannel.ChannelTypeReliable, Priority: 256, Label: "data", LoggerFactory: quiet,
	})
	if err != nil {
		return fail(fmt.Errorf("rtc: the data channel: %w", err))
	}
	return NewStream(dc, pc.LocalAddr(), raddr, c.close), nil
}

type client struct {
	pc     net.PacketConn
	raddr  net.Addr
	q      *queueConn
	checks *checks
	dtls   *dtls.Conn
	assoc  *sctp.Association
	heard  atomic.Int64 // when an answer last came, in Unix nanoseconds

	mu      sync.Mutex
	waiting map[[stun.TransactionIDSize]byte]chan struct{}
	once    sync.Once
	done    chan struct{}
}

func (c *client) close() {
	c.once.Do(func() {
		close(c.done)
		if c.assoc != nil {
			c.assoc.Close()
		}
		if c.dtls != nil {
			c.dtls.Close()
		}
		c.q.Close()
		c.pc.Close()
	})
}

// send writes DTLS's packets, the first hello's records marked DTLS 1.0
// as Chrome marks them.
func (c *client) send(b []byte) (int, error) {
	for i := 0; i+13 <= len(b); {
		n := int(b[i+11])<<8 | int(b[i+12])
		if b[i] == 22 && b[i+3] == 0 && b[i+4] == 0 && i+13 < len(b) && b[i+13] == 1 {
			b[i+1], b[i+2] = 0xfe, 0xff
		}
		i += 13 + n
	}
	return c.pc.WriteTo(b, c.raddr)
}

func (c *client) read() {
	defer c.close()
	buf := make([]byte, 64<<10)
	for {
		n, from, err := c.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		p := buf[:n]
		if !IsSTUN(p) {
			c.q.put(p)
			continue
		}
		if resp, ok := c.checks.answer(p, from); ok {
			c.pc.WriteTo(resp, c.raddr)
			continue
		}
		m := &stun.Message{Raw: append([]byte(nil), p...)}
		if m.Decode() != nil {
			continue
		}
		c.mu.Lock()
		ch := c.waiting[m.TransactionID]
		c.mu.Unlock()
		if ch != nil && c.checks.answered(p, m.TransactionID) {
			c.heard.Store(time.Now().UnixNano())
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// check sends a check, again as an answer does not come, until one does
// or ctx is done.
func (c *client) check(ctx context.Context, nominate bool) error {
	m, err := c.checks.request(nominate)
	if err != nil {
		return err
	}
	ch := make(chan struct{}, 1)
	c.mu.Lock()
	c.waiting[m.TransactionID] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, m.TransactionID)
		c.mu.Unlock()
	}()
	wait := 250 * time.Millisecond
	for {
		if _, err := c.pc.WriteTo(m.Raw, c.raddr); err != nil {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-ch:
			t.Stop()
			return nil
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-c.done:
			t.Stop()
			return net.ErrClosed
		case <-t.C:
		}
		wait = min(wait*2, 1600*time.Millisecond)
	}
}

// consent nominates the pair and keeps checking it as Chrome does, and
// ends the stream when the server has not answered for 30 seconds.
func (c *client) consent() {
	waits := []time.Duration{50 * time.Millisecond, 60 * time.Millisecond, 1100 * time.Millisecond, 1060 * time.Millisecond}
	for i := 0; ; i++ {
		wait := 2650 * time.Millisecond
		if i < len(waits) {
			wait = waits[i]
		}
		wait += time.Duration(rand.Int64N(int64(20 * time.Millisecond)))
		t := time.NewTimer(wait)
		select {
		case <-c.done:
			t.Stop()
			return
		case <-t.C:
		}
		if time.Since(time.Unix(0, c.heard.Load())) > quietFor {
			c.close()
			return
		}
		m, err := c.checks.request(true)
		if err != nil {
			continue
		}
		ch := make(chan struct{}, 1)
		c.mu.Lock()
		c.waiting[m.TransactionID] = ch
		c.mu.Unlock()
		c.pc.WriteTo(m.Raw, c.raddr)
		go func(id [stun.TransactionIDSize]byte) {
			t := time.NewTimer(10 * time.Second)
			select {
			case <-ch:
			case <-t.C:
			case <-c.done:
			}
			t.Stop()
			c.mu.Lock()
			delete(c.waiting, id)
			c.mu.Unlock()
		}(m.TransactionID)
	}
}
