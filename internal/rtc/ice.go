// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// Credentials are an ICE agent's name and password (ice-ufrag, ice-pwd).
type Credentials struct {
	Ufrag string
	Pwd   string
}

// Check says whether credentials are ones ICE takes: a name of 4 to 256
// characters and a password of 22 to 256, of letters, digits, + and /.
func (c Credentials) Check() error {
	if len(c.Ufrag) < 4 || len(c.Ufrag) > 256 || !iceChars(c.Ufrag) {
		return errors.New("the ICE name is 4 to 256 letters, digits, + or /")
	}
	if len(c.Pwd) < 22 || len(c.Pwd) > 256 || !iceChars(c.Pwd) {
		return errors.New("the ICE password is 22 to 256 letters, digits, + or /")
	}
	return nil
}

func iceChars(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/') {
			return false
		}
	}
	return true
}

const iceAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"

// NewCredentials makes credentials as a browser makes its own: a name of
// 4 characters and a password of 24.
func NewCredentials() Credentials {
	return Credentials{Ufrag: iceString(4), Pwd: iceString(24)}
}

func iceString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = iceAlphabet[int(b[i])%len(iceAlphabet)]
	}
	return string(b)
}

// Answer answers b, from from, if it is an ICE check for these
// credentials, as an ICE-lite agent does: a check whose name starts with
// this agent's and that is signed with its password. Anything else gets
// no answer.
func (c Credentials) Answer(b []byte, from net.Addr) ([]byte, bool) {
	m, ok := stunmsg.Parse(b)
	if !ok || m.Kind != stunmsg.BindingRequest {
		return nil, false
	}
	u, ok := m.Get(stunmsg.AttrUsername)
	if !ok || !strings.HasPrefix(string(u.Value), c.Ufrag+":") {
		return nil, false
	}
	if !m.IntegrityOK(c.Pwd) || !m.FingerprintOK() {
		return nil, false
	}
	ip, port := addrOf(from)
	r := stunmsg.New(stunmsg.BindingSuccess, m.ID)
	r.Add(stunmsg.AttrXORMappedAddress, stunmsg.XORAddress(ip, port, m.ID))
	r.Integrity(c.Pwd)
	r.Fingerprint()
	return r.B, true
}

func addrOf(a net.Addr) (net.IP, int) {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.IP, a.Port
	case *net.TCPAddr:
		return a.IP, a.Port
	}
	host, port, _ := net.SplitHostPort(a.String())
	var p int
	fmt.Sscan(port, &p)
	return net.ParseIP(host), p
}

// IsSTUN says whether a packet is STUN, not DTLS (RFC 7983).
func IsSTUN(b []byte) bool { return stunmsg.Is(b) }

// isDTLS says whether a packet may be DTLS (RFC 7983: a first byte of 20
// to 63).
func isDTLS(b []byte) bool { return len(b) > 13 && b[0] >= 20 && b[0] <= 63 }

// checks are a controlling agent's checks of its one pair, as Chrome
// sends them.
type checks struct {
	local, remote Credentials
	tiebreaker    uint64
	priority      uint32
	network       uint32 // GOOG-NETWORK-INFO: network id and cost
}

func newChecks(local, remote Credentials) *checks {
	var t [8]byte
	rand.Read(t[:])
	var id [2]byte
	rand.Read(id[:])
	// A host candidate's priority, as Chrome gives it: type preference
	// 126, local preference by network, component 1.
	return &checks{
		local: local, remote: remote, tiebreaker: binary.BigEndian.Uint64(t[:]),
		priority: 126<<24 | (0x7e00|uint32(id[0]&0x7f))<<8 | 255,
		network:  uint32(1+id[1]%8)<<16 | 10,
	}
}

// Attributes of ICE checks (RFC 8445, 7.1.1), and Chrome's own.
const (
	attrPriority     = 0x0024
	attrUseCandidate = 0x0025
	attrControlling  = 0x802A
	attrNetworkInfo  = 0xC057
)

// request is a check, nominating the pair if nominate, as Chrome writes
// it, and its transaction id.
func (c *checks) request(nominate bool) ([]byte, [12]byte) {
	var id [12]byte
	rand.Read(id[:])
	m := stunmsg.New(stunmsg.BindingRequest, id)
	m.Add(stunmsg.AttrUsername, []byte(c.remote.Ufrag+":"+c.local.Ufrag))
	m.Add(attrNetworkInfo, binary.BigEndian.AppendUint32(nil, c.network))
	m.Add(attrControlling, binary.BigEndian.AppendUint64(nil, c.tiebreaker))
	if nominate {
		m.Add(attrUseCandidate, nil)
	}
	m.Add(attrPriority, binary.BigEndian.AppendUint32(nil, c.priority))
	m.Integrity(c.remote.Pwd)
	m.Fingerprint()
	return m.B, id
}

// answered says whether b answers the check with transaction id, signed
// with the remote agent's password.
func (c *checks) answered(b []byte, id [12]byte) bool {
	m, ok := stunmsg.Parse(b)
	return ok && m.ID == id && m.Kind == stunmsg.BindingSuccess && m.IntegrityOK(c.remote.Pwd)
}

// answer answers a check the remote agent sends this one (it may check
// the pair too), and whether b was one.
func (c *checks) answer(b []byte, from net.Addr) ([]byte, bool) {
	return c.local.Answer(b, from)
}

// CheckFor is a check of a server with these credentials, as a client
// would send it first.
func CheckFor(server Credentials) []byte {
	b, _ := newChecks(NewCredentials(), server).request(false)
	return b
}
