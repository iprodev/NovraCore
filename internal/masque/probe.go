// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/iprodev/novracore/internal/sockmark"
)

// ErrNoAnswer is returned by Probe when the endpoint did not answer the
// handshake in time.
var ErrNoAnswer = errors.New("masque: no answer to the handshake")

// Prober tells whether MASQUE endpoints answer: it starts the handshake a
// tunnel starts with and counts an endpoint that presents one of the pinned
// keys, which only WARP's endpoints hold. That is as far as it goes. No
// request is made and no tunnel opened, and the key it presents is one made
// for the purpose, so a device is neither needed nor touched; an endpoint
// that goes on to turn that key away has answered all the same.
//
// What it does not tell is whether an endpoint gives a device a tunnel, or
// carries anything through it.
type Prober struct {
	// ServerName is the name asked for in the handshake, ServerName if
	// empty; NoServerName asks for none.
	ServerName   string
	NoServerName bool
	// Pins are the keys an endpoint may present.
	Pins []Pin
	// Before, if set, is given a way to write datagrams to the endpoint
	// on the probe's socket before the handshake starts: the noise a
	// tunnel sends there first.
	Before func(ctx context.Context, write func([]byte) error) error

	once sync.Once
	key  *ecdsa.PrivateKey
	err  error
}

// Probe starts a handshake with the endpoint and returns how long it took
// the endpoint to present its key.
func (p *Prober) Probe(ctx context.Context, endpoint netip.AddrPort) (time.Duration, error) {
	p.once.Do(func() { p.key, p.err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	if p.err != nil {
		return 0, p.err
	}
	tlsConfig, untrusted, err := clientTLS(Config{Key: p.key, ServerName: p.ServerName, NoServerName: p.NoServerName, Pins: p.Pins}, "h3")
	if err != nil {
		return 0, err
	}
	tlsConfig.MinVersion = tls.VersionTLS13
	// The moment the endpoint's key was found among the pins.
	var answered atomic.Int64
	start := time.Now()
	verify := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		err := verify(state)
		if err == nil {
			answered.CompareAndSwap(0, int64(time.Since(start)))
		}
		return err
	}

	network := "udp4"
	if endpoint.Addr().Is6() {
		network = "udp6"
	}
	socket, err := sockmark.ListenUDP(ctx, network)
	if err != nil {
		return 0, err
	}
	defer socket.Close()
	if p.Before != nil {
		to := net.UDPAddrFromAddrPort(endpoint)
		if err := p.Before(ctx, func(b []byte) error { _, err := socket.WriteTo(b, to); return err }); err != nil {
			if ctx.Err() != nil {
				return 0, ErrNoAnswer
			}
			return 0, err
		}
	}
	tr := &quic.Transport{Conn: socket, ConnectionIDLength: connectionIDLength}
	defer tr.Close()
	conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(endpoint), tlsConfig, &quic.Config{
		HandshakeIdleTimeout:    handshakeIdle,
		InitialPacketSize:       packetSize,
		DisablePathMTUDiscovery: true,
	})
	if err == nil {
		conn.CloseWithError(errNoError, "")
	}
	if took := answered.Load(); took > 0 {
		// Whatever the endpoint made of this end's key afterwards.
		return time.Duration(took), nil
	}
	switch {
	case *untrusted != nil:
		return 0, *untrusted
	case err == nil:
		return 0, errors.New("masque: the handshake ended without the endpoint's key")
	}
	var idle *quic.IdleTimeoutError
	var handshake *quic.HandshakeTimeoutError
	if ctx.Err() != nil || errors.As(err, &idle) || errors.As(err, &handshake) {
		return 0, ErrNoAnswer
	}
	return 0, fmt.Errorf("masque: %w", err)
}

// ProbeH2 starts the handshake a tunnel over HTTP/2 starts with on conn,
// and returns how long it took the endpoint to present one of cfg's pins.
// As Probe, it presents a key made for the purpose, so a device is neither
// needed nor touched. It closes conn.
func ProbeH2(ctx context.Context, conn net.Conn, cfg Config) (time.Duration, error) {
	defer conn.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return 0, err
	}
	cfg.Key = key
	tlsConfig, untrusted, err := clientTLS(cfg, "h2")
	if err != nil {
		return 0, err
	}
	var answered atomic.Int64
	start := time.Now()
	verify := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		err := verify(state)
		if err == nil {
			answered.CompareAndSwap(0, int64(time.Since(start)))
		}
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	err = tls.Client(conn, tlsConfig).HandshakeContext(ctx)
	if took := answered.Load(); took > 0 {
		return time.Duration(took), nil
	}
	switch {
	case *untrusted != nil:
		return 0, *untrusted
	case err == nil:
		return 0, errors.New("masque: the handshake ended without the endpoint's key")
	case ctx.Err() != nil:
		return 0, ErrNoAnswer
	}
	return 0, fmt.Errorf("masque: %w", err)
}
