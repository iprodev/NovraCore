// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/pion/stun/v3"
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
	if !stun.IsMessage(b) {
		return nil, false
	}
	m := &stun.Message{Raw: append([]byte(nil), b...)}
	if m.Decode() != nil || m.Type != stun.BindingRequest {
		return nil, false
	}
	var u stun.Username
	if u.GetFrom(m) != nil || !strings.HasPrefix(string(u), c.Ufrag+":") {
		return nil, false
	}
	if stun.NewShortTermIntegrity(c.Pwd).Check(m) != nil {
		return nil, false
	}
	if m.Contains(stun.AttrFingerprint) && stun.Fingerprint.Check(m) != nil {
		return nil, false
	}
	ip, port := addrOf(from)
	r, err := stun.Build(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess,
		&stun.XORMappedAddress{IP: ip, Port: port},
		stun.NewShortTermIntegrity(c.Pwd), stun.Fingerprint)
	if err != nil {
		return nil, false
	}
	return r.Raw, true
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

// IsSTUN says whether a packet is STUN, not DTLS.
func IsSTUN(b []byte) bool { return stun.IsMessage(b) }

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
	attrPriority     = stun.AttrType(0x0024)
	attrUseCandidate = stun.AttrType(0x0025)
	attrControlling  = stun.AttrType(0x802A)
	attrNetworkInfo  = stun.AttrType(0xC057)
)

// request is a check, nominating the pair if nominate.
func (c *checks) request(nominate bool) (*stun.Message, error) {
	m := stun.New()
	m.Type = stun.BindingRequest
	if err := m.NewTransactionID(); err != nil {
		return nil, err
	}
	m.WriteHeader()
	stun.NewUsername(c.remote.Ufrag + ":" + c.local.Ufrag).AddTo(m)
	var net4 [4]byte
	binary.BigEndian.PutUint32(net4[:], c.network)
	m.Add(attrNetworkInfo, net4[:])
	var tb [8]byte
	binary.BigEndian.PutUint64(tb[:], c.tiebreaker)
	m.Add(attrControlling, tb[:])
	if nominate {
		m.Add(attrUseCandidate, nil)
	}
	var pr [4]byte
	binary.BigEndian.PutUint32(pr[:], c.priority)
	m.Add(attrPriority, pr[:])
	if err := stun.NewShortTermIntegrity(c.remote.Pwd).AddTo(m); err != nil {
		return nil, err
	}
	if err := stun.Fingerprint.AddTo(m); err != nil {
		return nil, err
	}
	return m, nil
}

// answered says whether b answers the check with transaction id, signed
// with the remote agent's password.
func (c *checks) answered(b []byte, id [stun.TransactionIDSize]byte) bool {
	m := &stun.Message{Raw: append([]byte(nil), b...)}
	if m.Decode() != nil || m.TransactionID != id || m.Type != stun.BindingSuccess {
		return false
	}
	return stun.NewShortTermIntegrity(c.remote.Pwd).Check(m) == nil
}

// answer answers a check the remote agent sends this one (it may check
// the pair too), and whether b was one.
func (c *checks) answer(b []byte, from net.Addr) ([]byte, bool) {
	return c.local.Answer(b, from)
}
