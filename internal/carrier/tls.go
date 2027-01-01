// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

// Fingerprint names the TLS client whose handshake is imitated on
// connections to TLS and HTTPS resolvers. A censor that cannot read a
// connection can still tell clients apart by the first message of the
// handshake, and Go's own is rare enough among ordinary traffic to be
// singled out.
type Fingerprint string

// Fingerprints. The zero value means FingerprintChrome.
const (
	FingerprintChrome  Fingerprint = "chrome"
	FingerprintFirefox Fingerprint = "firefox"
	FingerprintSafari  Fingerprint = "safari"
	// FingerprintGo is Go's own handshake, imitating nothing.
	FingerprintGo Fingerprint = "go"
)

// handshakes are the handshakes imitated for each fingerprint; the latest of
// each browser that the library knows.
var handshakes = map[Fingerprint]utls.ClientHelloID{
	FingerprintChrome:  utls.HelloChrome_Auto,
	FingerprintFirefox: utls.HelloFirefox_Auto,
	FingerprintSafari:  utls.HelloSafari_Auto,
}

// ParseFingerprint checks a fingerprint name. The empty name is Chrome.
func ParseFingerprint(s string) (Fingerprint, error) {
	f := Fingerprint(s)
	if f == "" {
		return FingerprintChrome, nil
	}
	if _, ok := handshakes[f]; !ok && f != FingerprintGo {
		return "", fmt.Errorf("carrier: unknown TLS fingerprint %q (want chrome, firefox, safari or go)", s)
	}
	return f, nil
}

// browserProtocols is what browsers offer by ALPN.
var browserProtocols = []string{"h2", "http/1.1"}

// dialTLS connects to e and completes a TLS handshake that looks like the
// chosen client's, with the certificate verified. protocols is what to
// offer by ALPN; nil means what a browser offers. It returns the
// connection and the protocol the resolver chose.
func (o Options) dialTLS(ctx context.Context, e Endpoint, protocols []string) (net.Conn, string, error) {
	if _, err := ParseFingerprint(string(o.Fingerprint)); err != nil {
		return nil, "", err
	}
	return o.DialTLS(ctx, e.serverName(), protocols, func(ctx context.Context) (net.Conn, error) {
		raw, err := o.dial(ctx, e.Addr)
		if err != nil {
			return nil, err
		}
		if o.Fragment != nil && o.Dial == nil {
			if tcp, ok := raw.(*net.TCPConn); ok {
				tcp.SetNoDelay(true)
			}
			raw = tlsfrag.Client(raw, *o.Fragment)
		}
		return raw, nil
	})
}

// HandshakeTLS completes a TLS handshake over raw that looks like the chosen
// client's, with the certificate verified for name (or its key pinned).
// protocols is what to offer by ALPN; nil means what a browser offers. It
// returns the connection and the protocol the server chose; on failure raw
// is closed. A name with an ECH configuration goes encrypted; DialTLS also
// asks again where the server gives another configuration.
func (o Options) HandshakeTLS(ctx context.Context, raw net.Conn, name string, protocols []string) (net.Conn, string, error) {
	fingerprint, err := ParseFingerprint(string(o.Fingerprint))
	if err != nil {
		raw.Close()
		return nil, "", err
	}
	if err := checkECH(fingerprint, o.ECH); err != nil {
		raw.Close()
		return nil, "", fmt.Errorf("carrier: %w", err)
	}
	ech := o.ECHFor(name)
	raw = phase.Answering(ctx, raw)
	// With pins, the certificate is checked here: one an authority signed
	// for the name passes, and so does one with a pinned key.
	skip, verify := false, (func([][]byte, [][]*x509.Certificate) error)(nil)
	if len(o.Pins) > 0 {
		skip, verify = true, o.verifyPinned(name)
	}

	longer := o.Before13 && (o.Least > 0 || len(o.Inside) > 0)
	if fingerprint == FingerprintGo && !longer {
		if protocols == nil {
			protocols = browserProtocols
		}
		cfg := &tls.Config{
			ServerName: name, RootCAs: o.Roots, NextProtos: protocols, MinVersion: tls.VersionTLS12,
			InsecureSkipVerify: skip, VerifyPeerCertificate: verify,
		}
		if o.Before13 {
			cfg.MaxVersion = tls.VersionTLS12
		}
		if ech != nil {
			cfg.EncryptedClientHelloConfigList, cfg.MinVersion = ech, tls.VersionTLS13
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, "", err
		}
		phase.Mark(ctx, phase.Handshake)
		return conn, conn.ConnectionState().NegotiatedProtocol, nil
	}

	// The browser's handshake, with only the ALPN list changed if asked; or Go's own, made
	// longer.
	var spec utls.ClientHelloSpec
	if fingerprint == FingerprintGo {
		spec, err = goSpec(name, protocols, o.Least)
	} else {
		spec, err = specOf(fingerprint, name, o.NameWithin, o.Small)
	}
	if err != nil {
		raw.Close()
		return nil, "", err
	}
	if len(o.Inside) > 0 {
		putInside(&spec, o.Inside)
	}
	if protocols != nil {
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = protocols
			}
		}
	}
	cfg := &utls.Config{ServerName: name, RootCAs: o.Roots, InsecureSkipVerify: skip, VerifyPeerCertificate: verify}
	if o.Tickets != nil && ech == nil {
		// The last of the extensions, as in a browser's; left out where there is no ticket. (One
		// of a kind that the browser has no place for is not said.)
		cfg.ClientSessionCache, cfg.OmitEmptyPsk, cfg.PreferSkipResumptionOnNilExtension = o.Tickets, true, true
		spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
	}
	if ech != nil {
		cfg.EncryptedClientHelloConfigList, cfg.MinVersion = ech, utls.VersionTLS13
		// Of a server that refuses the encrypted hello, the library checks
		// the certificate for the name asked for, which that server did
		// not see: refusedBy checks it instead, below.
		cfg.EncryptedClientHelloRejectionVerify = func(utls.ConnectionState) error { return nil }
	}
	var waits *together
	if o.Together > 0 {
		waits = newTogether(raw, o.Together)
		raw = waits
	}
	conn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := conn.ApplyPreset(&spec); err != nil {
		raw.Close()
		return nil, "", err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		o.Tickets.failed(ctx, err)
		if rejected := (*utls.ECHRejectionError)(nil); errors.As(err, &rejected) {
			err = o.refusedBy(ech, conn.ConnectionState().PeerCertificates, err)
		}
		raw.Close()
		return nil, "", err
	}
	if waits != nil {
		waits.done()
	}
	phase.Mark(ctx, phase.Handshake)
	state := conn.ConnectionState()
	o.Tickets.went(state.DidResume)
	return conn, state.NegotiatedProtocol, nil
}

// Resumed reports whether conn, which HandshakeTLS made, goes on with an earlier session
// (Options.Tickets).
func Resumed(conn net.Conn) bool {
	c, ok := conn.(*utls.UConn)
	return ok && c.ConnectionState().DidResume
}

// NotTLS reports whether err is that what answered on a connection was no TLS: not
// a server that was asked for by a ClientHello, but someone on the way to it, as a
// filter that shows a page of its own in the place of a site it stops.
func NotTLS(err error) bool {
	var ours tls.RecordHeaderError
	var theirs utls.RecordHeaderError
	return errors.As(err, &ours) || errors.As(err, &theirs)
}

// verifyPinned returns a check of a resolver's certificates for when pins
// are given: a leaf whose key is pinned passes; any other must be signed
// for name by an authority among the roots, as without pins.
func (o Options) verifyPinned(name string) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("carrier: the resolver presented no certificate")
		}
		certs := make([]*x509.Certificate, len(raw))
		for i, der := range raw {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			certs[i] = c
		}
		pin := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
		for _, p := range o.Pins {
			if p == pin {
				return nil
			}
		}
		intermediates := x509.NewCertPool()
		for _, c := range certs[1:] {
			intermediates.AddCert(c)
		}
		if _, err := certs[0].Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: intermediates, DNSName: name}); err != nil {
			return fmt.Errorf("carrier: the resolver's key (%x) is not pinned, and %w", pin, err)
		}
		return nil
	}
}

// BrowserConn returns a TLS client on raw that sends the hello of a
// browser's fingerprint, with only the ALPN list changed if protocols is
// not nil, not yet handshaken: for a caller that has more to do with the
// hello before it is sent. Go's own handshake imitates no browser and is
// not offered.
func BrowserConn(raw net.Conn, cfg *utls.Config, f Fingerprint, protocols []string) (*utls.UConn, error) {
	f, err := ParseFingerprint(string(f))
	if err != nil {
		return nil, err
	}
	id, ok := handshakes[f]
	if !ok {
		return nil, fmt.Errorf("carrier: the fingerprint %q is no browser's", f)
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, err
	}
	if protocols != nil {
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = protocols
			}
		}
	}
	conn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := conn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return conn, nil
}
