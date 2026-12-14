// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"net"
	"testing"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// A check as the client writes it is answered by the server's
// credentials alone, and the answer checks.
func TestChecksAndAnswers(t *testing.T) {
	server := NewCredentials()
	c := newChecks(NewCredentials(), server)
	from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 40000}
	for _, nominate := range []bool{false, true} {
		req, id := c.request(nominate)
		m, ok := stunmsg.Parse(req)
		if !ok || !m.FingerprintOK() || !m.IntegrityOK(server.Pwd) {
			t.Fatal("the check does not read")
		}
		if _, ok := m.Get(attrUseCandidate); ok != nominate {
			t.Errorf("USE-CANDIDATE %v, nominating %v", ok, nominate)
		}
		resp, ok := server.Answer(req, from)
		if !ok || !c.answered(resp, id) {
			t.Fatal("not answered")
		}
		r, _ := stunmsg.Parse(resp)
		a, _ := r.Get(stunmsg.AttrXORMappedAddress)
		if ip, port, ok := stunmsg.ParseXORAddress(a.Value, id); !ok || !ip.Equal(from.IP) || port != from.Port {
			t.Errorf("mapped address %x", a.Value)
		}
		if _, ok := NewCredentials().Answer(req, from); ok {
			t.Error("answered with other credentials")
		}
	}
}
