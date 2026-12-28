// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay is the protocol a client uses to ask a Novra server to open
// a connection on its behalf, and the server side that answers it.
//
// Each tunnel stream starts with one request and one reply:
//
//	request: version(1)=1 | command(1) | address
//	reply:   version(1)=1 | code(1)
//
// The address uses transport.AppendAddress's encoding and the code is a
// transport.DialCode, both shared with SOCKS5, so a SOCKS5 front end can
// pass replies through unchanged. After a successful reply the stream
// carries what the command asked for:
//
//   - CmdConnect (1): a TCP connection's bytes as they are;
//   - CmdPacket (2): datagrams, each with its length in front;
//   - CmdFramed (3): a TCP connection's bytes in frames, so that each side
//     can say it has finished sending and still hear the other, and a
//     connection that failed is not taken for one that ended (FramedConn);
//   - CmdAccount (4): no connection, but the user's own account (Account),
//     as JSON with its length in front; the address is not used.
//   - CmdReport (5): no connection: the client tells the server how its
//     ways did when it connected (Report), as JSON with its length in
//     front, after the request and before the reply; the address is not
//     used. A server that does not keep them answers "command not
//     supported", and the client tells it no more.
//   - CmdHints (6): no connection, but how the server's ways did for the
//     clients that told it, by network (Hints), as JSON with its length in
//     front; the address is not used.
//   - CmdWays (8): no connection, but the user's link as the server makes
//     it now, with its length in front, or a length of 0 where the ways
//     are those the client has: it sends their tag (config.WaysTag), its
//     length in front, after the request and before the reply. The
//     address is not used.
//
// A server older than CmdFramed answers it with "command not supported",
// and the client asks again with CmdConnect.
package relay

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// Version is the relay protocol version.
	Version = 1
	// CmdConnect asks for a TCP connection to the address; CmdPacket for
	// datagrams to be exchanged with it; CmdFramed for a TCP connection
	// carried in frames.
	CmdConnect = 1
	CmdPacket  = 2
	CmdFramed  = 3
	// CmdAccount asks for the user's own account.
	CmdAccount = 4
	// CmdReport tells the server how the client's ways did.
	CmdReport = 5
	// CmdHints asks how the server's ways did, by network.
	CmdHints = 6
	// CmdWays asks for the user's link, as the server's ways are now.
	CmdWays = 8

	defaultDialTimeout    = 15 * time.Second
	requestTimeout        = 30 * time.Second
	maxResolvedCandidates = 4
)

// ErrVersion is returned for a request or reply of another version.
var ErrVersion = errors.New("relay: unsupported version")

// WriteRequest asks for what command says to be done with dst.
func WriteRequest(w io.Writer, command byte, dst transport.Address) error {
	b := transport.AppendAddress([]byte{Version, command}, dst)
	_, err := w.Write(b)
	return err
}

// ReadRequest reads a request. An unknown command or address type comes
// back as a *transport.DialError carrying the reply code to send.
func ReadRequest(r io.Reader) (command byte, dst transport.Address, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, transport.Address{}, err
	}
	if hdr[0] != Version {
		return 0, transport.Address{}, fmt.Errorf("%w: %d", ErrVersion, hdr[0])
	}
	if hdr[1] < CmdConnect || hdr[1] > CmdWays {
		return 0, transport.Address{}, &transport.DialError{Code: transport.DialCommandNotSupported}
	}
	dst, err = transport.ReadAddress(r)
	if errors.Is(err, transport.ErrAddrType) {
		return hdr[1], dst, &transport.DialError{Code: transport.DialAddrTypeUnsupported, Err: err}
	}
	return hdr[1], dst, err
}

// WriteReply sends the outcome of a request.
func WriteReply(w io.Writer, code transport.DialCode) error {
	_, err := w.Write([]byte{Version, byte(code)})
	return err
}

// ReadReply reads the outcome of a request; a failure is a
// *transport.DialError.
func ReadReply(r io.Reader) error {
	var b [2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] != Version {
		return fmt.Errorf("%w: %d", ErrVersion, b[0])
	}
	if code := transport.DialCode(b[1]); code != transport.DialOK {
		return &transport.DialError{Code: code, Told: true}
	}
	return nil
}

// Connect runs the client side of the protocol on a fresh stream, asking
// for a TCP connection to dst. After it the stream is that connection.
func Connect(stream io.ReadWriter, dst transport.Address) error {
	if err := WriteRequest(stream, CmdConnect, dst); err != nil {
		return err
	}
	return ReadReply(stream)
}

// ConnectFramed runs the client side of the protocol on a fresh stream,
// asking for a TCP connection to dst carried in frames. After it the
// stream is that connection, as NewFramedConn reads and writes it.
func ConnectFramed(stream io.ReadWriter, dst transport.Address) error {
	if err := WriteRequest(stream, CmdFramed, dst); err != nil {
		return err
	}
	return ReadReply(stream)
}

// Packet runs the client side of the protocol on a fresh stream, asking
// for datagrams to be exchanged with dst. After it the stream carries
// them, each with its length in front; NewPacketConn speaks that.
func Packet(stream io.ReadWriter, dst transport.Address) error {
	if err := WriteRequest(stream, CmdPacket, dst); err != nil {
		return err
	}
	return ReadReply(stream)
}

// Account is what a server tells a user about their own account.
type Account struct {
	Name string `json:"name"`
	// Up and Down are the bytes the user has sent and received.
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
	// Quota is how many bytes the user may move in all, up and down; 0
	// for no limit.
	Quota int64 `json:"quota,omitempty"`
	// Expires is when the user's access ends; zero for never.
	Expires time.Time `json:"expires,omitzero"`
	// Hide is what the user's app is not to show of what is left:
	// HideVolume, HideDays. What is hidden is not told either.
	Hide []string `json:"hide,omitempty"`
}

// What an account may keep from its user's app: what they may still move,
// and until when.
const (
	HideVolume = "volume"
	HideDays   = "days"
)

// noAddress is what an account request names, since it needs none: an
// address must have a port, so it has port 1.
var noAddress = transport.AddressFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), 1))

// maxAccount bounds an account's JSON.
const maxAccount = 4096

// AskAccount runs the client side of the protocol on a fresh stream,
// asking for the user's own account. A server that keeps no accounts
// answers with "command not supported" (*transport.DialError).
func AskAccount(stream io.ReadWriter) (Account, error) {
	if err := WriteRequest(stream, CmdAccount, noAddress); err != nil {
		return Account{}, err
	}
	if err := ReadReply(stream); err != nil {
		return Account{}, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return Account{}, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n > maxAccount {
		return Account{}, fmt.Errorf("relay: an account of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(stream, b); err != nil {
		return Account{}, err
	}
	var a Account
	if err := json.Unmarshal(b, &a); err != nil {
		return Account{}, fmt.Errorf("relay: account: %w", err)
	}
	return a, nil
}

func writeAccount(w io.Writer, a Account) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if len(b) > maxAccount {
		return fmt.Errorf("relay: an account of %d bytes", len(b))
	}
	_, err = w.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
	return err
}

// Report is what a client tells its server of how its ways did when it
// connected: which it tried, which connected and how soon, and why the
// others did not. It says nothing of where the client is: the server may
// tell the country from the address the client came from, and keeps
// neither the address nor anything else of it.
type Report struct {
	// Engine is the version of the client's engine; OS, the system it
	// runs on ("android", "windows", …).
	Engine string `json:"engine,omitempty"`
	OS     string `json:"os,omitempty"`
	// Operator is the mobile network the client is on, by its country
	// and network codes ("432-11"); "" on any other network.
	Operator string `json:"operator,omitempty"`
	// Tries are the ways tried, in the order they ended.
	Tries []Try `json:"tries"`
}

// Try is one way a client tried.
type Try struct {
	// Way is its kind, as the server names its ways in: "tls",
	// "reality", "xhttp", "cdn", "quic", "webrtc", "ssh", "scrambled" or
	// "dns"; "quic-obfs" is a QUIC way with its packets scrambled. Form is
	// its form as a profile has it, where the way says: how a TLS
	// ClientHello was sent ("whole", "pieces", "decoy", "oob", …), that it
	// went over HTTP/3 ("h3", "h3-stun", "h3-dns", "h3-own"), or what went first ("stun",
	// "dns"; "own", what was written for the network; "uneven", scrambled TCP's second
	// form).
	Way  string `json:"way"`
	Form string `json:"form,omitempty"`
	// Port is the port it was reached on.
	Port int `json:"port,omitempty"`
	// OK says it connected, in MS milliseconds.
	OK bool `json:"ok,omitempty"`
	MS int  `json:"ms,omitempty"`
	// Fate is what became of one that connected: FateHealthy, FateChoked,
	// or "" where that is not known, as of one let go at once. LivedMS is
	// how long it lived, a choked one until something last came on it, a
	// healthy one until this was told; Packets and KB, what went and came
	// on that one connection, [up, down], where the client can tell.
	Fate    string `json:"fate,omitempty"`
	LivedMS int    `json:"lived_ms,omitempty"`
	Packets []int  `json:"packets,omitempty"`
	KB      []int  `json:"kb,omitempty"`
	// Moves is how often a QUIC way that connected went on over another of
	// the server's ports, Stops, how many of those it left the network had
	// stopped, and StopsAt, after how many packets, up and down together, each
	// of the last of them. Clients from 0.82 on.
	Moves   int   `json:"moves,omitempty"`
	Stops   int   `json:"stops,omitempty"`
	StopsAt []int `json:"stops_at,omitempty"`
	// STUN is whether it helped a QUIC way that ports begin as a call does,
	// with STUN, once the network had stopped one that did not, then or
	// before: STUNHelped, STUNNoHelp, or "" where that is not known, as where
	// none was stopped. Clients from 0.83 on.
	STUN string `json:"stun,omitempty"`
	// Limit is what the client learned there of how much the network lets a connection
	// of the way carry, where it stopped one lately; of the way itself, and not of its kind,
	// from clients of core 0.99 on. Clients from 0.90 on.
	Limit *Limit `json:"limit,omitempty"`
	// TroubleMS is of a way over DNS that was made beside the others when they were in
	// trouble, the one in use silent, lost or not holding: how long after that began it was
	// up; or, one that did not connect, given up. Clients from 0.99 on.
	TroubleMS int `json:"trouble_ms,omitempty"`
	// Short is how it fared as a way of many short connections, where the network stops
	// each of the kind's after a few packets: one row is of all of them. Clients from 0.91
	// on.
	Short *Short `json:"short,omitempty"`
	// Names are those shown in the place of the server's own on the connections
	// this one took, by a way behind a decoy, in the order they were tried, and
	// how each fared: the last is that of the connection it is about, where one
	// was made. Clients from 0.84 on. Of a way that begins with what was written for the
	// network ("own", "h3-own") they are what that is called, and Texts tells which list
	// of them the client had (firsts.Digest): nothing says what is in them.
	Names []NameTry `json:"names,omitempty"`
	Texts string    `json:"texts,omitempty"`
	// Why is why it did not, in a word: "timeout", "refused", "reset",
	// "tls", "dns", "no_traffic", "account", "ech_rejected", "given_up"
	// (the user called connecting off, having waited) or "other".
	Why string `json:"why,omitempty"`
	// Phases are the steps of connecting it got through, each by when it
	// was done, in milliseconds from the start (phase.Name, phase.Connect,
	// phase.Answer, phase.Handshake, phase.Up): where the time went, or where a way
	// that did not connect stopped. Clients from 0.66 on.
	Phases map[string]int `json:"phases,omitempty"`
}

// Limit is how much a connection carried that the network stopped, the least of the
// last day's by each: packets and KB, both ways together, and milliseconds, 0 where
// one is not known. Renewed is how many connections were made anew before that since it
// was last told, or went on over another port, and Stopped how many were stopped all the
// same.
type Limit struct {
	Packets int `json:"packets,omitempty"`
	KB      int `json:"kb,omitempty"`
	MS      int `json:"ms,omitempty"`
	Renewed int `json:"renewed,omitempty"`
	Stopped int `json:"stopped,omitempty"`
	// NoShort is for how many minutes the way is not to go over short connections, those
	// having been stopped as well: they are of no use to it there. Clients from 0.99 on.
	NoShort int `json:"no_short,omitempty"`
}

// Short is how a way fared that went over short connections: how many there were, on how
// many something did not come in time, and how many of those the network had stopped; and
// of the last, how many bytes it was to carry, Share, after how many packets the network
// stops one, Packets, and how many making one took, Setup. Tickets is how many went on with
// an earlier one's TLS session, for which the server sends no certificate; and Begun, how
// many connections over TCP were begun for them all, 0 from a client that does not say.
type Short struct {
	Conns   int `json:"conns"`
	Late    int `json:"late,omitempty"`
	Stopped int `json:"stopped,omitempty"`
	Share   int `json:"share,omitempty"`
	Packets int `json:"packets,omitempty"`
	Setup   int `json:"setup,omitempty"`
	Tickets int `json:"tickets,omitempty"`
	Begun   int `json:"begun,omitempty"`
}

// NameTry is a name that was shown on a connection, and how it fared there.
type NameTry struct {
	Name string `json:"name"`
	// Fate is NameThrough, NameStopped, NameSilent, or "" where it is not known,
	// as of a connection that was let go before it carried much.
	Fate string `json:"fate,omitempty"`
}

// How a name fared (NameTry.Fate).
const (
	// NameThrough: the connection carried 64 KiB or more.
	NameThrough = "through"
	// NameStopped: it was cut as it began, or stopped after its first packets.
	NameStopped = "stopped"
	// NameSilent: no answer came. That may be the network, or that the server's
	// own first message did not get there.
	NameSilent = "silent"
	// NameAnswered, of what was written for the network: the connection behind it was
	// answered, and it is not known that it carried so much, nor that it was stopped.
	NameAnswered = "answered"
)

// ofOwn reports whether t is a try of a way that begins with what was written for the
// network.
func (t *Try) ofOwn() bool { return t.Form == config.FormOwn || t.Form == config.FormH3Own }

// textsDigest is Try.Texts.
var textsDigest = regexp.MustCompile(`^[0-9a-f]{12}$`)

// What became of a way that connected (Try.Fate).
const (
	// FateHealthy: 64 KiB or more came over its one connection, and it
	// answered when that was told, a minute on, or when it was let go.
	FateHealthy = "healthy"
	// FateChoked: nothing more came on it, though another connection
	// answered: the network stopped it.
	FateChoked = "choked"
)

// Whether a call's beginning helped (Try.STUN).
const (
	// STUNHelped: a port that began so let twice as many packets through as
	// the one that was stopped, or more.
	STUNHelped = "helped"
	// STUNNoHelp: one that began so was stopped as soon, or none was
	// answered. From then on ports are left before they are stopped.
	STUNNoHelp = "no"
)

// maxReport bounds a report's JSON, maxTries its tries, and MostNames the names
// of one.
const (
	maxReport = 16 << 10
	maxTries  = 32
	MostNames = 8
)

// SendReport runs the client side of the protocol on a fresh stream,
// telling the server how the client's ways did. A server that does not
// keep reports answers "command not supported" (*transport.DialError).
func SendReport(stream io.ReadWriter, r Report) error {
	if len(r.Tries) > maxTries {
		r.Tries = r.Tries[len(r.Tries)-maxTries:]
	}
	b, err := json.Marshal(r)
	for err == nil && len(b) > maxReport && len(r.Tries) > 1 {
		r.Tries = r.Tries[len(r.Tries)/2:] // the newest are told
		b, err = json.Marshal(r)
	}
	if err != nil {
		return err
	}
	if len(b) > maxReport {
		return fmt.Errorf("relay: a report of %d bytes", len(b))
	}
	req := transport.AppendAddress([]byte{Version, CmdReport}, noAddress)
	req = append(req, byte(len(b)>>8), byte(len(b)))
	if _, err := stream.Write(append(req, b...)); err != nil {
		return err
	}
	return ReadReply(stream)
}

func readReport(r io.Reader) (Report, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Report{}, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n > maxReport {
		return Report{}, fmt.Errorf("relay: a report of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return Report{}, err
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return Report{}, fmt.Errorf("relay: report: %w", err)
	}
	if len(rep.Tries) > maxTries {
		rep.Tries = rep.Tries[:maxTries]
	}
	for i := range rep.Tries {
		// What a client says is kept and shown: only what makes sense.
		t := &rep.Tries[i]
		if t.Fate != FateHealthy && t.Fate != FateChoked || !t.OK {
			t.Fate = ""
		}
		t.LivedMS, t.Packets, t.KB, t.TroubleMS = max(t.LivedMS, 0), both(t.Packets), both(t.KB), max(t.TroubleMS, 0)
		if l := t.Limit; l != nil {
			*l = Limit{max(l.Packets, 0), max(l.KB, 0), max(l.MS, 0), max(l.Renewed, 0), max(l.Stopped, 0), max(l.NoShort, 0)}
		}
		own := t.ofOwn()
		if !own || !textsDigest.MatchString(t.Texts) {
			t.Texts = ""
		}
		t.Names = slices.DeleteFunc(t.Names, func(n NameTry) bool {
			if own {
				return !firsts.CheckName(n.Name)
			}
			return hellos.CheckName(n.Name) != nil
		})
		if len(t.Names) > MostNames {
			t.Names = t.Names[len(t.Names)-MostNames:]
		}
		for k := range t.Names {
			if f := t.Names[k].Fate; f != NameThrough && f != NameStopped && f != NameSilent && !(own && f == NameAnswered) {
				t.Names[k].Fate = ""
			}
		}
	}
	return rep, nil
}

// both is v where it is two counts, up and down.
func both(v []int) []int {
	if len(v) != 2 || v[0] < 0 || v[1] < 0 {
		return nil
	}
	return v
}

// Hints are how a server's ways did for the clients that told it (their
// reports), by network: for a client to try first the ways that worked on
// its network for others.
type Hints struct {
	// You is the network the server sees the client come from.
	You Place `json:"you"`
	// Networks are, by network, each way's tries, the way that did best
	// first: a mobile network by its codes ("432-11"), a provider's by its
	// number ("AS58224"), a country by its code ("IR").
	Networks map[string][]WayDid `json:"networks,omitempty"`
	// Learn is "off" where the server's owner has its clients learn nothing of how much a
	// network lets a connection carry, but for those whose user set it (servers of core 0.91
	// on).
	Learn string `json:"learn,omitempty"`
	// Firsts is what the owner wrote to go ahead of the ways over UDP that begin so, by
	// network (servers of core 0.98 on). It is told here and not with the ways, for it is
	// longer than they are, and a link has to be short.
	Firsts *firsts.Given `json:"firsts,omitempty"`
}

// Place is a network a client is on: its country and, where known, its
// provider's network.
type Place struct {
	Country string `json:"country,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
	ISP     string `json:"isp,omitempty"`
}

// WayDid is how one of a server's ways did on a network: how many tries
// connected and how many did not, and how soon the middle one connected.
type WayDid struct {
	Way    string `json:"way"`
	Form   string `json:"form,omitempty"`
	Port   int    `json:"port,omitempty"`
	OK     int    `json:"ok"`
	Failed int    `json:"failed"`
	MS     int    `json:"ms,omitempty"`
	// RecentOK and RecentFailed are those of the last hours (servers of
	// core 0.57 on): where what gets through changes by the hour, they
	// are believed first.
	RecentOK     int `json:"recent_ok,omitempty"`
	RecentFailed int `json:"recent_failed,omitempty"`
}

// maxHints bounds hints' JSON.
const maxHints = 0xffff

// AskHints runs the client side of the protocol on a fresh stream, asking
// how the server's ways did by network. A server older than hints answers
// "command not supported" (*transport.DialError).
func AskHints(stream io.ReadWriter) (Hints, error) {
	if err := WriteRequest(stream, CmdHints, noAddress); err != nil {
		return Hints{}, err
	}
	if err := ReadReply(stream); err != nil {
		return Hints{}, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return Hints{}, err
	}
	b := make([]byte, int(hdr[0])<<8|int(hdr[1]))
	if _, err := io.ReadFull(stream, b); err != nil {
		return Hints{}, err
	}
	var h Hints
	if err := json.Unmarshal(b, &h); err != nil {
		return Hints{}, fmt.Errorf("relay: hints: %w", err)
	}
	return h, nil
}

func writeHints(w io.Writer, h Hints) error {
	b, err := json.Marshal(h)
	for err == nil && len(b) > maxHints && len(h.Networks) > 0 {
		h.Networks = withoutLeast(h.Networks)
		b, err = json.Marshal(h)
	}
	if err != nil {
		return err
	}
	if len(b) > maxHints {
		return fmt.Errorf("relay: hints of %d bytes", len(b))
	}
	_, err = w.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
	return err
}

// withoutLeast is networks without the quarter of them, one at the least, that the fewest
// tries came from: where all is more than a client is told, the rest of it is told.
func withoutLeast(networks map[string][]WayDid) map[string][]WayDid {
	tries := func(k string) (n int) {
		for _, d := range networks[k] {
			n += d.OK + d.Failed
		}
		return n
	}
	keys := slices.SortedFunc(maps.Keys(networks), func(a, b string) int {
		return cmp.Or(cmp.Compare(tries(b), tries(a)), cmp.Compare(a, b))
	})
	out := map[string][]WayDid{}
	for _, k := range keys[:min(len(keys)*3/4, len(keys)-1)] {
		out[k] = networks[k]
	}
	return out
}

// maxTag bounds the tag of a client's ways, and maxLink a link.
const (
	maxTag  = 64
	maxLink = 0xffff
)

// AskWays runs the client side of the protocol on a fresh stream, asking
// for the user's link: "" where the ways are still those of tag. A server
// older than this answers "command not supported", and one that does not
// know the user "not allowed" (*transport.DialError).
func AskWays(stream io.ReadWriter, tag []byte) (string, error) {
	if len(tag) > maxTag {
		return "", fmt.Errorf("relay: a tag of %d bytes", len(tag))
	}
	req := transport.AppendAddress([]byte{Version, CmdWays}, noAddress)
	if _, err := stream.Write(append(append(req, byte(len(tag))), tag...)); err != nil {
		return "", err
	}
	if err := ReadReply(stream); err != nil {
		return "", err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return "", err
	}
	link := make([]byte, int(hdr[0])<<8|int(hdr[1]))
	if _, err := io.ReadFull(stream, link); err != nil {
		return "", err
	}
	return string(link), nil
}

func readTag(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	if n[0] > maxTag {
		return nil, fmt.Errorf("relay: a tag of %d bytes", n[0])
	}
	tag := make([]byte, n[0])
	_, err := io.ReadFull(r, tag)
	return tag, err
}

// Policy limits where a relay connects.
type Policy struct {
	// AllowPrivate permits loopback, private, link-local and similar
	// addresses. Off by default, so clients cannot reach the server's
	// own network.
	AllowPrivate bool
	// Ports, when not empty, is the only set of ports allowed.
	Ports []uint16
}

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	sharedCGNAT = netip.MustParsePrefix("100.64.0.0/10")
)

// AllowsIP reports whether the policy permits connecting to ip.
func (p Policy) AllowsIP(ip netip.Addr) bool {
	if p.AllowPrivate {
		return ip.IsValid()
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!thisNetwork.Contains(ip) && !sharedCGNAT.Contains(ip)
}

// AllowsPort reports whether the policy permits connecting to port.
func (p Policy) AllowsPort(port uint16) bool {
	return len(p.Ports) == 0 || slices.Contains(p.Ports, port)
}

// Server answers relay requests.
type Server struct {
	Policy Policy
	// Resolver resolves domain names; nil means net.DefaultResolver.
	Resolver *net.Resolver
	// DialTimeout bounds each outgoing connection attempt.
	DialTimeout time.Duration
	// Control, if set, is given each socket opened towards a destination
	// before it connects (net.Dialer.Control): for a server whose
	// machine sends its own traffic elsewhere, as one beside a client
	// whose tunnel device takes everything.
	Control func(network, address string, c syscall.RawConn) error
	// Account, if set, returns the account of the user whose stream it
	// is; false when there is none to tell (a client without a key).
	// Unset, account requests are answered "command not supported".
	Account func(ctx context.Context) (Account, bool)
	// Report, if set, is told each report a client sends, and says
	// whether it took it: one it did not (too many through one session)
	// is answered "not allowed", and the client keeps it for later.
	// Unset, they are answered "command not supported".
	Report func(ctx context.Context, r Report) bool
	// Hints, if set, returns how the server's ways did by network, for
	// the client whose stream it is; unset, hints are answered "command
	// not supported".
	Hints func(ctx context.Context) Hints
	// Ways, if set, returns the link of the user whose stream it is, ""
	// where its ways are still those of tag; a *transport.DialError says
	// why there is none. Unset, such requests are answered "command not
	// supported".
	Ways func(ctx context.Context, tag []byte) (string, error)
	// Route, if set, decides where each destination is reached from:
	// the server's own network, a proxy, or nowhere.
	Route Router
	// Guard, if set, refuses some of what goes through, by what it is.
	Guard Guard
	// Keep, if set, is told of each UDP socket opened towards a destination
	// before anything is sent over it (udpfrag.Sockets); an error has it not
	// used.
	Keep func(*net.UDPConn) error
	// Idle, if set, ends a connection that nothing went over, either way,
	// for that long (transport.JoinIdle).
	Idle time.Duration
	// NamesOverHTTPS, if set, are resolvers whose port 53 a stream is not
	// passed on to: the DNS queries in it are asked over HTTPS at the
	// address given (https://1.1.1.1/dns-query), and plain only if that
	// fails. A client that asks names plain through the tunnel, as one on
	// a way over DNS does to spare the tunnel a TLS handshake, has them
	// encrypted again from here to the resolver (PublicNamesOverHTTPS).
	NamesOverHTTPS map[netip.Addr]string
	// NamesRoots, if set, are the authorities trusted for them.
	NamesRoots *x509.CertPool
	Logger     *slog.Logger

	namesOnce sync.Once
	namesAt   *namesClients
	swallow   time.Duration // swallowFor, but in tests
}

// A Router decides where a relay's destinations are reached from.
type Router interface {
	// Names reports whether destinations known by their address are decided by
	// the name an application wants there too, Protocols whether any are
	// by what it speaks, and Attrs whether any on that port are by what an HTTP
	// request says. What the application sends first says all that, and is read
	// for it only then.
	Names() bool
	Protocols() bool
	Attrs(port uint16) bool
	// Decide says how dst, over network ("tcp" or "udp"), is reached: by
	// the server itself (a nil Outbound) or through an Outbound; an
	// error refuses it. seen is what the application's first bytes said, where
	// they were read.
	Decide(ctx context.Context, network string, dst transport.Address, seen Seen) (Outbound, error)
	// DecideQUIC is Decide for a flow of datagrams that begins a QUIC
	// connection to an address; name is the one it gave, where one was read.
	// opened, if not nil, is called once the flow is open, and what it returns
	// when it is over.
	DecideQUIC(ctx context.Context, dst transport.Address, name string) (out Outbound, opened func() (over func()), err error)
	// ContinueQUIC is the same for a flow that begins in the middle of a QUIC
	// connection, as far as its first datagram says, and so gives no name: it
	// goes the way that the connections of the same device to the same address
	// went. known is false where there were none of late, and the flow is
	// decided as any other.
	ContinueQUIC(ctx context.Context, dst transport.Address) (out Outbound, opened func() (over func()), known bool, err error)
}

// Seen is what an application's first bytes said: the name it wants, what it speaks (as
// router.Protocol has it), and what its HTTP request says (router.Attrs).
type Seen struct {
	Name, Protocol string
	Attrs          map[string]string
}

// An Outbound reaches destinations for a relay, as a proxy does.
type Outbound interface {
	DialStream(ctx context.Context, dst transport.Address) (net.Conn, error)
	DialPacket(ctx context.Context, dst transport.Address) (net.Conn, error)
}

// A Guard looks at what goes through a relay, and refuses some of it. A
// destination is reached as without it, and nothing waits for it: what an
// application sends first is looked at as it goes by.
type Guard interface {
	// Reach returns an error for a destination, over network ("tcp" or
	// "udp"), that is refused before anything is sent to it.
	Reach(ctx context.Context, network string, dst transport.Address) error
	// First returns what is shown the bytes an application sends first to
	// dst, a piece at a time (over UDP, a datagram), each before it goes
	// on: more reports that the next is wanted too, and an error has the
	// connection broken off, that piece not sent.
	First(ctx context.Context, network string, dst transport.Address) func(p []byte) (more bool, err error)
}

const (
	// sniffWait is how long an application has to say whom it wants, where
	// the router asks.
	sniffWait = 300 * time.Millisecond
	// swallowFor is how long the datagrams of a QUIC flow that is refused are
	// thrown away before it is ended. A browser that hears nothing sends its first
	// ones again, for 10 seconds or so: were the flow ended at once, one of those
	// would begin another, and might not have the whole name in it.
	swallowFor = 30 * time.Second
)

// Handle serves one stream: it reads the request, checks the policy,
// connects, replies, and then copies bytes until both sides have finished
// or the connection fails.
func (s *Server) Handle(ctx context.Context, stream net.Conn) {
	log := s.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	stream.SetReadDeadline(time.Now().Add(requestTimeout))
	command, dst, err := ReadRequest(stream)
	stream.SetReadDeadline(time.Time{})
	if err != nil {
		var de *transport.DialError
		if errors.As(err, &de) {
			WriteReply(stream, de.Code)
		}
		log.Debug("bad request", "err", err)
		return
	}

	if command == CmdAccount {
		if s.Account == nil {
			WriteReply(stream, transport.DialCommandNotSupported)
			return
		}
		a, ok := s.Account(ctx)
		if !ok {
			WriteReply(stream, transport.DialNotAllowed)
			return
		}
		if err := WriteReply(stream, transport.DialOK); err == nil {
			writeAccount(stream, a)
		}
		return
	}
	if command == CmdHints {
		if s.Hints == nil {
			WriteReply(stream, transport.DialCommandNotSupported)
			return
		}
		if err := WriteReply(stream, transport.DialOK); err == nil {
			writeHints(stream, s.Hints(ctx))
		}
		return
	}
	if command == CmdReport {
		if s.Report == nil {
			WriteReply(stream, transport.DialCommandNotSupported)
			return
		}
		stream.SetReadDeadline(time.Now().Add(requestTimeout))
		rep, err := readReport(stream)
		stream.SetReadDeadline(time.Time{})
		if err != nil {
			WriteReply(stream, transport.DialGeneralFailure)
			log.Debug("a report could not be read", "err", err)
			return
		}
		if !s.Report(ctx, rep) {
			WriteReply(stream, transport.DialNotAllowed)
			return
		}
		WriteReply(stream, transport.DialOK)
		return
	}
	if command == CmdWays {
		stream.SetReadDeadline(time.Now().Add(requestTimeout))
		tag, err := readTag(stream)
		stream.SetReadDeadline(time.Time{})
		if err != nil {
			WriteReply(stream, transport.DialGeneralFailure)
			return
		}
		if s.Ways == nil {
			WriteReply(stream, transport.DialCommandNotSupported)
			return
		}
		link, err := s.Ways(ctx, tag)
		if err == nil && len(link) > maxLink {
			err = fmt.Errorf("a link of %d bytes", len(link))
		}
		if err != nil {
			log.Debug("a user's ways could not be told", "err", err)
		}
		if werr := WriteReply(stream, transport.CodeOf(err)); werr == nil && err == nil {
			stream.Write(append([]byte{byte(len(link) >> 8), byte(len(link))}, link...))
		}
		return
	}
	network := "tcp"
	if command == CmdPacket {
		network = "udp"
	}
	var look func(p []byte) (more bool, err error)
	if s.Guard != nil {
		if err := s.Guard.Reach(ctx, network, dst); err != nil {
			WriteReply(stream, transport.DialNotAllowed)
			log.Debug("relay failed", "dst", dst, "err", err)
			return
		}
		look = s.Guard.First(ctx, network, dst)
	}
	if command == CmdPacket {
		if s.sniffs("udp", dst) {
			s.sniffedPackets(ctx, stream, dst, look, log)
			return
		}
		conn, err := s.routePacket(ctx, dst, func() (Outbound, error) { return s.Route.Decide(ctx, "udp", dst, Seen{}) })
		if werr := WriteReply(stream, transport.CodeOf(err)); werr != nil || conn == nil {
			if conn != nil {
				conn.Close()
			}
			logFailed(log, dst, err, werr)
			return
		}
		relayPackets(ctx, stream, &datagrams{r: stream}, conn, look)
		return
	}
	if s.sniffs("tcp", dst) {
		s.sniffed(ctx, stream, command, dst, look, log)
		return
	}
	conn, err := s.routeStream(ctx, dst, Seen{})
	if werr := WriteReply(stream, transport.CodeOf(err)); werr != nil || conn == nil {
		if conn != nil {
			conn.Close()
		}
		logFailed(log, dst, err, werr)
		return
	}
	if command == CmdFramed {
		transport.JoinLooking(ctx, NewFramedConn(stream), conn, s.Idle, look)
		return
	}
	transport.JoinLooking(ctx, stream, conn, s.Idle, look)
}

// sniffs reports whether what an application sends first to dst, over network, is read
// before it is decided where that is reached from.
func (s *Server) sniffs(network string, dst transport.Address) bool {
	if s.Route == nil {
		return false
	}
	_, isIP := dst.IP()
	return (s.Route.Protocols() || isIP && s.Route.Names() || network == "tcp" && s.Route.Attrs(dst.Port())) && s.permits(dst)
}

// permits reports whether the policy permits dst, as far as is known before a
// name is looked up.
func (s *Server) permits(dst transport.Address) bool {
	ip, isIP := dst.IP()
	return s.Policy.AllowsPort(dst.Port()) && (!isIP || s.Policy.AllowsIP(ip))
}

// logFailed says why a destination was not reached (err), or, where it
// was, that the client had gone before it was told so (told).
func logFailed(log *slog.Logger, dst transport.Address, err, told error) {
	if err != nil {
		log.Debug("relay failed", "dst", dst, "err", err)
		return
	}
	log.Debug("the client was gone before it was told its destination was reached", "dst", dst, "err", told)
}

// sniffed serves a connection whose destination is decided by what its
// application sends first: it is told the destination is reached, what it
// sends is read, and only then is the destination reached, or the
// connection broken off.
func (s *Server) sniffed(ctx context.Context, stream net.Conn, command byte, dst transport.Address, look func(p []byte) (more bool, err error), log *slog.Logger) {
	if err := WriteReply(stream, transport.DialOK); err != nil {
		return
	}
	var app net.Conn = stream
	if command == CmdFramed {
		app = NewFramedConn(stream)
	}
	head := s.Route.Attrs(dst.Port())
	first, name := router.ReadFirst(app, sniffWait, head)
	seen := Seen{Name: name, Protocol: router.Protocol(first)}
	if head {
		seen.Attrs = router.Attrs(first)
	}
	var conn net.Conn
	var err error
	if look != nil && len(first) > 0 {
		var more bool
		if more, err = look(first); !more {
			look = nil
		}
	}
	if err == nil {
		conn, err = s.routeStream(ctx, dst, seen)
	}
	if err != nil {
		log.Debug("relay failed", "dst", dst, "name", name, "err", err)
		if f, ok := app.(*FramedConn); ok {
			f.Abort()
		} else {
			stream.Close()
		}
		return
	}
	if len(first) > 0 {
		if _, err := conn.Write(first); err != nil {
			conn.Close()
			app.Close()
			return
		}
	}
	transport.JoinLooking(ctx, app, conn, s.Idle, look)
}

// sniffedPackets serves a flow of datagrams whose destination is decided by what
// its application sends first: it is told the destination is reached, its first
// datagram is read, and as many more as it takes to know the name a QUIC client
// wants; and only then is the destination reached, or the flow ended.
func (s *Server) sniffedPackets(ctx context.Context, stream net.Conn, dst transport.Address, look func(p []byte) (more bool, err error), log *slog.Logger) {
	defer stream.Close()
	if err := WriteReply(stream, transport.DialOK); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	_, isIP := dst.IP()
	from := &datagrams{r: stream}
	first, name, protocol, _ := router.ReadFirstDatagrams(isIP && s.Route.Names(), sniffWait, func(until time.Time) ([]byte, error) {
		if until.IsZero() {
			until = time.Now().Add(packetIdleTimeout)
		}
		stream.SetReadDeadline(until)
		return from.next()
	})
	stream.SetReadDeadline(time.Time{})
	if len(first) == 0 {
		return
	}
	// An error after the first datagram comes again when more are read: what was
	// sent before it goes on in any case.
	for _, d := range first {
		if look == nil {
			break
		}
		more, err := look(d)
		if err != nil {
			log.Debug("relay failed", "dst", dst, "err", err)
			return
		}
		if !more {
			look = nil
		}
	}
	var opened func() (over func())
	quic := isIP && protocol == "quic"
	conn, err := s.routePacket(ctx, dst, func() (out Outbound, err error) {
		if quic {
			out, opened, err = s.Route.DecideQUIC(ctx, dst, name)
			return out, err
		}
		if isIP && router.GoesOnWithQUIC(first[0]) {
			if out, opened, quic, err = s.Route.ContinueQUIC(ctx, dst); quic {
				return out, err
			}
		}
		return s.Route.Decide(ctx, "udp", dst, Seen{Protocol: protocol})
	})
	if err != nil {
		log.Debug("relay failed", "dst", dst, "name", name, "err", err)
		if quic {
			stream.SetReadDeadline(time.Now().Add(cmp.Or(s.swallow, swallowFor)))
			io.Copy(io.Discard, stream)
		}
		return
	}
	if opened != nil {
		defer opened()()
	}
	for _, d := range first {
		conn.Write(d) // an unreachable destination is no reason to stop
	}
	relayPackets(ctx, stream, from, conn, look)
}

// routeStream reaches dst for a connection, where the router says.
func (s *Server) routeStream(ctx context.Context, dst transport.Address, seen Seen) (net.Conn, error) {
	if s.Route == nil {
		return s.dial(ctx, dst)
	}
	if !s.Policy.AllowsPort(dst.Port()) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	out, err := s.Route.Decide(ctx, "tcp", dst, seen)
	if err != nil {
		return nil, &transport.DialError{Code: transport.DialNotAllowed, Err: err}
	}
	if out == nil {
		return s.dial(ctx, dst)
	}
	if ip, isIP := dst.IP(); isIP && !s.Policy.AllowsIP(ip) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	return out.DialStream(ctx, dst)
}

// routePacket opens a flow of datagrams to dst, where the router says when it is asked
// (decide).
func (s *Server) routePacket(ctx context.Context, dst transport.Address, decide func() (Outbound, error)) (net.Conn, error) {
	if s.Route == nil {
		return s.dialPacket(ctx, dst)
	}
	if !s.Policy.AllowsPort(dst.Port()) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	out, err := decide()
	if err != nil {
		return nil, &transport.DialError{Code: transport.DialNotAllowed, Err: err}
	}
	if out == nil {
		return s.dialPacket(ctx, dst)
	}
	if ip, isIP := dst.IP(); isIP && !s.Policy.AllowsIP(ip) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	return out.DialPacket(ctx, dst)
}

// dialPacket opens a UDP socket connected to the first permitted address
// of dst, so that only dst can answer on it.
func (s *Server) dialPacket(ctx context.Context, dst transport.Address) (net.Conn, error) {
	if !s.Policy.AllowsPort(dst.Port()) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	candidates, err := s.resolve(ctx, dst)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Control: s.Control}
	conn, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(candidates[0], dst.Port()).String())
	if err != nil {
		return nil, err
	}
	if c, ok := conn.(*net.UDPConn); ok && s.Keep != nil {
		if err := s.Keep(c); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func (s *Server) dial(ctx context.Context, dst transport.Address) (net.Conn, error) {
	if !s.Policy.AllowsPort(dst.Port()) {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	candidates, err := s.resolve(ctx, dst)
	if err != nil {
		return nil, err
	}
	if conn := s.names(dst); conn != nil {
		return conn, nil
	}
	timeout := s.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	d := net.Dialer{Timeout: timeout, Control: s.Control}
	var lastErr error
	for _, ip := range candidates {
		conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, dst.Port()).String())
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// resolve returns up to a few permitted addresses for dst.
func (s *Server) resolve(ctx context.Context, dst transport.Address) ([]netip.Addr, error) {
	if ip, ok := dst.IP(); ok {
		if !s.Policy.AllowsIP(ip) {
			return nil, &transport.DialError{Code: transport.DialNotAllowed}
		}
		return []netip.Addr{ip}, nil
	}
	resolver := s.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", dst.Host())
	if err != nil {
		return nil, err
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		if s.Policy.AllowsIP(ip) {
			allowed = append(allowed, ip.Unmap())
		}
	}
	if len(allowed) == 0 {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	return allowed[:min(len(allowed), maxResolvedCandidates)], nil
}

// Pipe connects every stream to one fixed upstream address, without a
// request or reply. Pointed at a Cloudflare MASQUE edge, it makes the
// server a pipe that carries only TLS it cannot read.
type Pipe struct {
	Upstream    string
	DialTimeout time.Duration
	Logger      *slog.Logger
}

// Handle serves one stream.
func (p *Pipe) Handle(ctx context.Context, stream net.Conn) {
	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", p.Upstream)
	if err != nil {
		if p.Logger != nil {
			p.Logger.Debug("pipe upstream", "err", err)
		}
		return
	}
	transport.Join(ctx, stream, conn)
}
