// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/quic-go/qpack"

	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
)

// The little of HTTP/3 (RFC 9114) a tunnel needs: the control stream that
// says what this end takes, one request, its answer, and the capsules that
// follow the answer.
//
// It is written out here, on QUIC streams, instead of taken from an HTTP/3
// client, because WARP's endpoints do not announce extended CONNECT
// (RFC 9220) in their settings and HTTP/3 clients rightly refuse to send
// such a request to a server that has not. Nothing here depends on what
// the endpoint announces.

const (
	// streamControl is the type of the control stream (RFC 9114, 6.2.1).
	streamControl = 0x00

	frameData     = 0x00
	frameHeaders  = 0x01
	frameSettings = 0x04

	settingMaxFieldSection = 0x06
	// HTTP datagrams (RFC 9297), and the identifier they had in the
	// drafts, which WARP's client still sends besides.
	settingDatagram      = 0x33
	settingDatagramDraft = 0x276

	// maxFieldSection is the largest header section this end reads, and
	// says it reads. maxSettings bounds the settings frame it reads, and
	// maxCapsule the capsules it looks into.
	maxFieldSection = 64 << 10
	maxSettings     = 4 << 10
	maxCapsule      = 4 << 10

	// capsuleDatagram carries an HTTP datagram where there are no
	// datagrams to carry it (RFC 9297, 3.5), and capsuleAddressAssign the
	// addresses an endpoint assigns (RFC 9484, 4.7.1).
	capsuleDatagram      = 0x00
	capsuleAddressAssign = 0x01
)

// appendPreface appends what goes on the control stream: its type, and the
// settings.
func appendPreface(b []byte) []byte {
	var settings []byte
	for _, s := range [][2]uint64{
		{settingMaxFieldSection, maxFieldSection},
		{settingDatagram, 1},
		{settingDatagramDraft, 1},
	} {
		settings = quicvarint.Append(settings, s[0])
		settings = quicvarint.Append(settings, s[1])
	}
	b = quicvarint.Append(b, streamControl)
	b = quicvarint.Append(b, frameSettings)
	b = quicvarint.Append(b, uint64(len(settings)))
	return append(b, settings...)
}

// appendRequest appends the request that opens a tunnel, as one frame. The
// fields and their order are those of the HTTP/3 client the one known to
// work against WARP is built on; the header section uses the static table
// alone, as it must while no dynamic table has been agreed.
func appendRequest(b []byte) []byte {
	var section bytes.Buffer
	enc := qpack.NewEncoder(&section)
	for _, f := range []qpack.HeaderField{
		{Name: ":authority", Value: authority},
		{Name: ":method", Value: "CONNECT"},
		{Name: ":path", Value: "/"},
		{Name: ":scheme", Value: "https"},
		{Name: ":protocol", Value: protocol},
		{Name: "capsule-protocol", Value: "?1"},
	} {
		enc.WriteField(f) // writes to a buffer: no error
	}
	b = quicvarint.Append(b, frameHeaders)
	b = quicvarint.Append(b, uint64(section.Len()))
	return append(b, section.Bytes()...)
}

// readFrame reads the type and length of the next frame. The stream ending
// between two frames is io.EOF.
func readFrame(r *bufio.Reader) (typ, length uint64, err error) {
	if typ, err = quicvarint.Read(r); err != nil {
		return 0, 0, err
	}
	if length, err = quicvarint.Read(r); err != nil {
		return 0, 0, unexpected(err)
	}
	return typ, length, nil
}

// unexpected turns the end of the stream into an error where more had to
// follow.
func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// skip reads past n bytes.
func skip(r io.Reader, n uint64) error {
	_, err := io.CopyN(io.Discard, r, int64(n))
	return unexpected(err)
}

// readStatus reads frames up to the answer to the request and returns its
// status. Interim answers are passed over, and so are frames of types
// this end has no use for, which a server may send at any time.
func readStatus(r *bufio.Reader) (int, error) {
	for {
		typ, n, err := readFrame(r)
		if err != nil {
			return 0, unexpected(err)
		}
		switch typ {
		case frameHeaders:
			if n > maxFieldSection {
				return 0, fmt.Errorf("an answer with %d bytes of headers", n)
			}
			section := make([]byte, n)
			if _, err := io.ReadFull(r, section); err != nil {
				return 0, unexpected(err)
			}
			status, err := sectionStatus(section)
			if err != nil {
				return 0, err
			}
			if status/100 != 1 {
				return status, nil
			}
		case frameData:
			return 0, errors.New("data before the answer to the request")
		default:
			if err := skip(r, n); err != nil {
				return 0, err
			}
		}
	}
}

// sectionStatus returns the status in the header section of an answer.
func sectionStatus(section []byte) (int, error) {
	next := qpack.NewDecoder().Decode(section)
	for {
		f, err := next()
		if err == io.EOF {
			return 0, errors.New("an answer without a status")
		}
		if err != nil {
			return 0, fmt.Errorf("the answer's headers: %w", err)
		}
		if f.Name != ":status" {
			continue
		}
		status, err := strconv.Atoi(f.Value)
		if err != nil || status < 100 || status > 599 {
			return 0, fmt.Errorf("an answer with status %q", f.Value)
		}
		return status, nil
	}
}

// readSettings reads the settings an endpoint opens its control stream
// with, the stream's type already read. They are of interest to whoever
// reads the log, not to the tunnel.
func readSettings(r *bufio.Reader) (string, error) {
	typ, n, err := readFrame(r)
	if err != nil {
		return "", unexpected(err)
	}
	if typ != frameSettings || n > maxSettings {
		return "", fmt.Errorf("a control stream that opens with frame %#x of %d bytes", typ, n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", unexpected(err)
	}
	var settings []string
	for len(payload) > 0 {
		id, used, err := quicvarint.Parse(payload)
		if err != nil {
			return "", err
		}
		payload = payload[used:]
		value, used, err := quicvarint.Parse(payload)
		if err != nil {
			return "", err
		}
		payload = payload[used:]
		settings = append(settings, fmt.Sprintf("%#x=%d", id, value))
	}
	sort.Strings(settings)
	return strings.Join(settings, " "), nil
}

// body reads what follows the answer on the request stream: the payload of
// its data frames, one after the other.
type body struct {
	r    *bufio.Reader
	left uint64 // of the data frame being read
}

func (b *body) Read(p []byte) (int, error) {
	for b.left == 0 {
		typ, n, err := readFrame(b.r)
		if err != nil {
			return 0, err
		}
		if typ == frameData {
			b.left = n
		} else if err := skip(b.r, n); err != nil {
			return 0, err
		}
	}
	if uint64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= uint64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF // the frame said more would come
	}
	return n, err
}

// readCapsules reads the capsules (RFC 9297, 3.2) an endpoint sends on the
// request stream until the stream ends, and hands over the addresses it
// assigns. Over HTTP/3 a tunnel's packets travel as datagrams beside the
// stream; over HTTP/2 they are capsules too, and are handed to packet, in a
// buffer that is the reader's again once packet returns. Capsules of other
// types are passed over.
func readCapsules(r io.Reader, assigned func([]netip.Prefix), packet func([]byte)) error {
	br := bufio.NewReaderSize(r, 16<<10)
	value := make([]byte, maxCapsule)
	for {
		typ, err := quicvarint.Read(br)
		if err != nil {
			return err
		}
		n, err := quicvarint.Read(br)
		if err != nil {
			return unexpected(err)
		}
		wanted := typ == capsuleAddressAssign || (typ == capsuleDatagram && packet != nil)
		if !wanted || n > maxCapsule {
			if err := skip(br, n); err != nil {
				return err
			}
			continue
		}
		if _, err := io.ReadFull(br, value[:n]); err != nil {
			return unexpected(err)
		}
		if typ == capsuleDatagram {
			packet(value[:n])
			continue
		}
		// One that cannot be read is passed over like one of another
		// type: nothing depends on it.
		if prefixes, ok := parseAssigned(value[:n]); ok && assigned != nil {
			assigned(prefixes)
		}
	}
}

// parseAssigned reads the addresses in an ADDRESS_ASSIGN capsule: for each,
// a request ID, the IP version, the address and the length of its prefix.
func parseAssigned(b []byte) ([]netip.Prefix, bool) {
	var prefixes []netip.Prefix
	for len(b) > 0 {
		_, used, err := quicvarint.Parse(b) // the request ID
		if err != nil || len(b) < used+1 {
			return nil, false
		}
		version := b[used]
		b = b[used+1:]
		size := 4
		if version == 6 {
			size = 16
		} else if version != 4 {
			return nil, false
		}
		if len(b) < size+1 {
			return nil, false
		}
		addr, _ := netip.AddrFromSlice(b[:size])
		bits := int(b[size])
		if bits > addr.BitLen() {
			return nil, false
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
		b = b[size+1:]
	}
	return prefixes, true
}
