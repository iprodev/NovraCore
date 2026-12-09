// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

func TestDNSStageOptions(t *testing.T) {
	ctx := context.Background()
	st, err := DNSSpec.New(ctx, transport.Env{}, nil,
		json.RawMessage(`{"type":"dns","resolvers":["8.8.8.8","udp://8.8.8.8:53","tcp://8.8.8.8","tls://dns.example#1.1.1.1"],"fanout":2,"timeout_ms":1500,"fingerprint":"firefox","rate_limit":40,"cover":{"every_ms":2000,"names":["example.org","www.example.net."]}}`))
	if err != nil {
		t.Fatal(err)
	}
	d := st.(*DNS)
	c := d.cfg
	if len(d.resolvers) != 3 || c.fanout != 2 || c.timeout != 1500*time.Millisecond || c.options.Fingerprint != FingerprintFirefox ||
		c.rate != 40 || c.cover == nil || c.cover.every != 2*time.Second || len(c.cover.names) != 2 {
		t.Errorf("parsed %+v", d)
	}
	// Cover traffic with nothing said about it uses the defaults.
	st, err = DNSSpec.New(ctx, transport.Env{}, nil, json.RawMessage(`{"resolvers":["8.8.8.8"],"cover":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c := st.(*DNS).cfg.cover; c == nil || c.every != defaultCoverInterval || len(c.names) != len(defaultCoverNames) {
		t.Errorf("default cover traffic: %+v", c)
	}
	for _, bad := range []string{
		`{"resolvers":[]}`,
		`{"resolvers":["8.8.8.8"],"fanout":-1}`,
		`{"resolvers":["8.8.8.8"],"retries":3}`,
		`{"resolvers":["8.8.8.8"],"fingerprint":"netscape"}`,
		`{"resolvers":["8.8.8.8"],"rate_limit":-1}`,
		`{"resolvers":["8.8.8.8"],"cover":{"every_ms":-5}}`,
		`{"resolvers":["8.8.8.8"],"cover":{"names":["not a name"]}}`,
		`{"resolvers":["8.8.8.8"],"cover":{"names":[""]}}`,
		`{"resolvers":["8.8.8.8"],"cover":{"interval":3}}`,
	} {
		if _, err := DNSSpec.New(ctx, transport.Env{}, nil, json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
