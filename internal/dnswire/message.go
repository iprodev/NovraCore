// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"errors"
	"math/rand/v2"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// ednsPayloadSize is the UDP payload size advertised in queries and
	// the size responses are kept under (DNS Flag Day 2020).
	ednsPayloadSize = 1232
	// responseTTL is the TTL of tunnel answers. Every query name is
	// unique, so caching cannot serve stale data.
	responseTTL = 60
	// rcodeBadVers is the extended RCODE for an unsupported EDNS version.
	rcodeBadVers dnsmessage.RCode = 16
)

var errNotResponse = errors.New("dnswire: not a usable response")

// buildQuery returns a query for name, of the type of the record that is
// to carry the answer, with EDNS(0).
func buildQuery(name dnsmessage.Name, rec Record) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:               uint16(rand.Uint32()),
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.Type(rec), Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(ednsPayloadSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// parseResponse returns the payload of a response to a tunnel query, in
// whatever records of the types that carry data it came (the query's type
// may have been chosen below, for the resolver it went to). It rejects
// anything that is not a successful answer, in one such type, inside z.
func parseResponse(msg []byte, z Zone) ([]byte, error) {
	payload, _, _, err := parseAnswer(msg, z)
	return payload, err
}

// questionData is what the name msg asks about has before its zone, one of zones, in
// lower case, as resolvers may change the case of its letters: what a query and its twin
// share, whatever zone each went under. That zone is z.
func questionData(msg []byte, zones []Zone) (data string, z Zone, err error) {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return "", Zone{}, err
	}
	q, err := p.Question()
	if err != nil {
		return "", Zone{}, err
	}
	prefix, z, ok := splitIn(q.Name.String(), zones)
	if !ok {
		return "", Zone{}, errNotResponse
	}
	return strings.ToLower(prefix), z, nil
}

// parseAnswer is parseResponse, which also says the record type the
// payload came in and the room the server had for records in its answer.
func parseAnswer(msg []byte, z Zone) (payload []byte, rec Record, room int, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, 0, 0, err
	}
	if !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, 0, errNotResponse
	}
	q, err := p.Question()
	if err != nil {
		return nil, 0, 0, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, 0, err
	}
	// Room for records: what the server had under the answer's size
	// besides the header, the question and EDNS(0) (an OPT record of 11
	// bytes).
	room = ednsPayloadSize - 12 - (int(q.Name.Length) + 1 + 4) - 11
	var addrs [][16]byte
	var v4 [][4]byte
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, 0, 0, err
		}
		if t, ok := recordOf(ah.Type); !ok || (rec != 0 && t != rec) {
			return nil, 0, 0, errNotResponse
		}
		rec = Record(ah.Type)
		if _, ok := splitName(ah.Name.String(), z); !ok {
			return nil, 0, 0, errNotResponse
		}
		switch rec {
		case RecordAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, 0, 0, err
			}
			addrs = append(addrs, r.AAAA)
			continue
		case RecordA:
			r, err := p.AResource()
			if err != nil {
				return nil, 0, 0, err
			}
			v4 = append(v4, r.A)
			continue
		}
		// One TXT record carries everything.
		txt, err := p.TXTResource()
		if err != nil {
			return nil, 0, 0, err
		}
		n := 0
		for _, s := range txt.TXT {
			n += len(s)
		}
		payload := make([]byte, 0, n)
		for _, s := range txt.TXT {
			payload = append(payload, s...)
		}
		return payload, rec, room, nil
	}
	if rec == RecordA {
		payload, err = aDecode(v4)
	} else {
		payload, err = aaaaDecode(addrs) // fails without records, whatever the type
	}
	if err != nil {
		return nil, 0, 0, err
	}
	return payload, rec, room, nil
}

// query is what the server needs to know about an incoming query.
type query struct {
	header   dnsmessage.Header
	question dnsmessage.Question
	// ednsSize is the requester's UDP payload size, 0 without EDNS(0).
	ednsSize    int
	ednsVersion int
	optCount    int
}

// parseQuery parses a query. Malformed messages and responses return an
// error and get no answer at all.
func parseQuery(msg []byte) (query, error) {
	var q query
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return q, err
	}
	if h.Response {
		return q, errors.New("dnswire: message is a response")
	}
	q.header = h
	qs, err := p.AllQuestions()
	if err != nil {
		return q, err
	}
	if len(qs) == 1 {
		q.question = qs[0]
	}
	if err := p.SkipAllAnswers(); err != nil {
		return q, err
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return q, err
	}
	for {
		rh, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return q, err
		}
		if rh.Type == dnsmessage.TypeOPT {
			q.optCount++
			q.ednsSize = max(int(rh.Class), 512)
			q.ednsVersion = int(rh.TTL>>16) & 0xff
		}
		if err := p.SkipAdditional(); err != nil {
			return q, err
		}
	}
	return q, nil
}

// buildResponse answers q with rcode and, when payload is non-nil, records
// of the type q asked for carrying it. authoritative sets the AA bit. Names
// are compressed.
func buildResponse(q query, rcode dnsmessage.RCode, authoritative bool, payload []byte) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, ednsPayloadSize), dnsmessage.Header{
		ID:                 q.header.ID,
		Response:           true,
		OpCode:             q.header.OpCode,
		Authoritative:      authoritative,
		RecursionDesired:   q.header.RecursionDesired,
		RCode:              rcode & 0xf,
		CheckingDisabled:   q.header.CheckingDisabled,
		AuthenticData:      false,
		RecursionAvailable: false,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if q.question.Name.Length > 0 {
		if err := b.Question(q.question); err != nil {
			return nil, err
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if payload != nil {
		if err := Record(q.question.Type).appendAnswer(&b, q.question.Name, payload); err != nil {
			return nil, err
		}
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	// RFC 6891 section 6.1.1: include OPT only if the query had one.
	if q.optCount > 0 {
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(ednsPayloadSize, rcode, false); err != nil {
			return nil, err
		}
		if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// headerTC is the TC (truncated) bit in the third byte of a DNS header.
const headerTC = 0x02

// buildTruncated answers q with no records and the TC bit set, which tells
// the requester to ask again over TCP.
func buildTruncated(q query) ([]byte, error) {
	resp, err := buildResponse(q, dnsmessage.RCodeSuccess, true, nil)
	if err != nil {
		return nil, err
	}
	resp[2] |= headerTC
	return resp, nil
}

// splitTXT splits p into TXT character-strings of at most 255 bytes. An
// empty p becomes one empty string, because TXT RDATA holds at least one.
func splitTXT(p []byte) []string {
	if len(p) == 0 {
		return []string{""}
	}
	out := make([]string, 0, (len(p)+254)/255)
	for len(p) > 0 {
		n := min(len(p), 255)
		out = append(out, string(p[:n]))
		p = p[n:]
	}
	return out
}

// txtCapacity is the largest payload whose TXT encoding (with one length
// byte per 255 bytes) fits in room bytes.
func txtCapacity(room int) int {
	if room <= 1 {
		return 0
	}
	n := room - (room+255)/256
	for n+(n+254)/255 > room {
		n--
	}
	return n
}
