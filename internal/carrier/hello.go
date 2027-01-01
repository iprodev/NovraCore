// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"

	utls "github.com/refraction-networking/utls"
)

// seenHellos are the browsers' ClientHellos HelloFor makes, the longest first:
// those from before their key shares grew past a packet, and one without what
// it is padded with.
var seenHellos = []struct {
	id  utls.ClientHelloID
	pad bool
}{{utls.HelloChrome_120, true}, {utls.HelloChrome_100, true}, {utls.HelloChrome_100, false}}

// HelloFor makes a ClientHello for name, in a TLS record of at most so many
// bytes, as a browser sends it, with new random values each time. It is to be
// seen: no handshake goes on from it.
func HelloFor(name string, most int) ([]byte, error) {
	for _, h := range seenHellos {
		spec, err := utls.UTLSIdToSpec(h.id)
		if err != nil {
			return nil, err
		}
		if !h.pad {
			spec.Extensions = slices.DeleteFunc(spec.Extensions, func(e utls.TLSExtension) bool { _, pads := e.(*utls.UtlsPaddingExtension); return pads })
		}
		c := utls.UClient(struct{ net.Conn }{}, &utls.Config{ServerName: name}, utls.HelloCustom)
		if err := c.ApplyPreset(&spec); err != nil {
			return nil, err
		}
		if err := c.BuildHandshakeState(); err != nil {
			return nil, err
		}
		raw := c.HandshakeState.Hello.Raw
		if len(raw)+5 <= most {
			return append(binary.BigEndian.AppendUint16([]byte{0x16, 3, 1}, uint16(len(raw))), raw...), nil
		}
	}
	return nil, fmt.Errorf("carrier: no hello for %s fits in %d bytes", name, most)
}

// draws is how many orders of a browser's extensions are looked at for one in which
// the name is as far ahead as it is to be: more than half are, of Chrome's.
const draws = 100

// smallChrome is the last of Chrome's whose hello fits in a packet (Options.Small). The other
// browsers' that are imitated do.
var smallChrome = utls.HelloChrome_120

// specOf is the handshake of a browser, for name; within, if set, is by which byte
// of the ClientHello's record that is to end (Options.NameWithin), and small is Options.Small.
func specOf(f Fingerprint, name string, within int, small bool) (spec utls.ClientHelloSpec, err error) {
	id := handshakes[f]
	if small && f == FingerprintChrome {
		id = smallChrome
	}
	for range draws {
		spec, err = utls.UTLSIdToSpec(id)
		if err != nil || within == 0 || nameEnds(&spec, name) <= within {
			return spec, err
		}
	}
	// None by chance: right after what always goes first.
	is := func(e utls.TLSExtension) bool { _, ok := e.(*utls.SNIExtension); return ok }
	at := slices.IndexFunc(spec.Extensions, is)
	first := slices.IndexFunc(spec.Extensions, func(e utls.TLSExtension) bool { _, ok := e.(*utls.UtlsGREASEExtension); return !ok })
	spec.Extensions[first], spec.Extensions[at] = spec.Extensions[at], spec.Extensions[first]
	return spec, nil
}

// goSpec is Go's own handshake of TLS 1.2 for name, as it makes it itself, its ClientHello in a
// record of least bytes at the least.
func goSpec(name string, protocols []string, least int) (utls.ClientHelloSpec, error) {
	var its helloKept
	tls.Client(&its, &tls.Config{ServerName: name, NextProtos: protocols, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}).Handshake()
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).FingerprintClientHello(its.hello)
	if err != nil {
		return utls.ClientHelloSpec{}, fmt.Errorf("carrier: Go's own hello: %w", err)
	}
	spec.Extensions = append(spec.Extensions, &utls.UtlsPaddingExtension{GetPaddingLen: func(without int) (int, bool) {
		const headers = 5 + 4 // the record's, and the extension's
		return max(0, least-without-headers), without+headers <= least
	}})
	return *spec, nil
}

// helloKept is a connection that keeps what is first written, and is over then.
type helloKept struct {
	net.Conn
	hello []byte
}

func (k *helloKept) Write(b []byte) (int, error) {
	k.hello = append(k.hello, b...)
	return 0, net.ErrClosed
}

// putInside has b in the ClientHello that spec is of, in an extension right behind the name's
// (Options.Inside): of a kind for private use, one of those that nobody was given.
func putInside(spec *utls.ClientHelloSpec, b []byte) {
	at := slices.IndexFunc(spec.Extensions, func(e utls.TLSExtension) bool { _, ok := e.(*utls.SNIExtension); return ok })
	if at < 0 {
		return
	}
	const first, last = 0xff02, 0xfffe // 0xff01 is renegotiation_info
	spec.Extensions = slices.Insert(spec.Extensions, at+1, utls.TLSExtension(&utls.GenericExtension{Id: first + uint16(rand.IntN(last-first+1)), Data: b}))
}

// nameEnds is by which byte of its record the name of a ClientHello as spec has it
// ends; 0 of one that has none. One that is behind the keys is too far for any use of
// this.
func nameEnds(spec *utls.ClientHelloSpec, name string) int {
	if net.ParseIP(name) != nil {
		return 0 // an address is not sent
	}
	const (
		// The record's header, the message's, its version, random value and session.
		ahead = 5 + 4 + 2 + 32 + 1 + 32
		// The name's extension but for the name.
		around = 4 + 2 + 1 + 2
	)
	at := ahead + 2 + 2*len(spec.CipherSuites) + 1 + len(spec.CompressionMethods) + 2
	for _, e := range spec.Extensions {
		switch e.(type) {
		case *utls.SNIExtension:
			return at + around + len(name)
		case *utls.KeyShareExtension:
			at += 1 << 14 // they are not made yet
		default:
			at += e.Len()
		}
	}
	return 0
}
