// SPDX-License-Identifier: AGPL-3.0-or-later

package sharelink

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/config"
)

// A link is packed closer and holds the same, and what is no link is an error.
func TestALinkPackedCloser(t *testing.T) {
	key := strings.Repeat("4d", 32)
	raw := `{"schema":1,"id":"p1","name":"Poland","chains":[` +
		`{"session":{"type":"quic","server":"203.0.113.7:443","server_key":"` + key + `"},"exit":{"type":"relay"},"carrier":{"type":"direct"}},` +
		`{"session":{"type":"tls","server":"203.0.113.7:443","server_key":"` + key + `"},"exit":{"type":"relay"},"carrier":{"type":"direct"}}]}`
	var p config.Profile
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	link, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}
	short, err := Short(link)
	if err != nil || len(short) >= len(link) {
		t.Fatalf("a link of %d characters, short %d: %v", len(link), len(short), err)
	}
	was, err := Profile(link)
	if err != nil || !strings.Contains(string(was), `"name":"Poland"`) {
		t.Fatalf("what a link holds: %s, %v", was, err)
	}
	if is, err := Profile(short); err != nil || string(is) != string(was) {
		t.Errorf("a short link holds %s, %v\nnot %s", is, err, was)
	}
	if again, err := Short(short); err != nil || again != short {
		t.Errorf("a short link, made short: %v, %v", again == short, err)
	}
	for _, l := range []string{"", "novra://", "novra://nonsense", short[:len(short)-3]} {
		if s, err := Short(l); err == nil {
			t.Errorf("%q made short: %s", l, s)
		}
		if raw, err := Profile(l); err == nil {
			t.Errorf("%q holds %s", l, raw)
		}
	}
}
