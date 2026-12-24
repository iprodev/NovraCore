// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"encoding/binary"
	"fmt"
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
