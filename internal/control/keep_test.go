// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"fmt"
	"slices"
	"testing"

	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// Resolvers that searches find are put into the profile before its own,
// and no more than maxKept stay: those earlier searches put in go, the
// oldest first, and those the profile came with stay, however many
// searches there are. What was remembered of the chain goes with it.
func TestWhatIsKeptIsBounded(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	own := []string{"192.0.2.1:53", "tls://dns.example#192.0.2.2", "https://dns.example/q#192.0.2.3"}
	p, err := server.ClientProfile(server.LinkOptions{Zone: "t.example.com", PublicKey: make([]byte, 32), Resolvers: own})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}
	for search := 0; search < 6; search++ {
		stored, err := st.Profile(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		network := fmt.Sprintf("net-%d", search)
		var found []string
		for k := 0; k < 8; k++ {
			found = append(found, fmt.Sprintf("198.51.100.%d", search*8+k+1))
		}
		// The engine remembers what a search found, then it is kept.
		if err := st.RememberFound(p.ID, network, stored.Chains[0].Digest(), found); err != nil {
			t.Fatal(err)
		}
		if err := st.Remember(p.ID, network, stored.Chains[0].Digest()); err != nil {
			t.Fatal(err)
		}
		s.keepFound(stored, 0, found)

		kept, err := st.Profile(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		tun, err := discover.TunnelOf(kept.Chains[0])
		if err != nil {
			t.Fatal(err)
		}
		if want := min(len(own)+8*(search+1), maxKept); len(tun.Resolvers) != want {
			t.Fatalf("after search %d: %d resolvers, not %d: %v", search, len(tun.Resolvers), want, tun.Resolvers)
		}
		if !slices.Equal(tun.Resolvers[:8], found) || !slices.Equal(tun.Resolvers[len(tun.Resolvers)-len(own):], own) {
			t.Errorf("after search %d: %v", search, tun.Resolvers)
		}
		// The oldest of those found before went first.
		if search >= 3 && !slices.Contains(tun.Resolvers, fmt.Sprintf("198.51.100.%d", (search-1)*8+1)) {
			t.Errorf("after search %d, those of the search before went: %v", search, tun.Resolvers)
		}
		digest := kept.Chains[0].Digest()
		if got := st.Recall(p.ID, network); got != digest {
			t.Errorf("after search %d: remembered %q, not the chain as it now is", search, got)
		}
		if got := st.RecallFound(p.ID, network, digest); !slices.Equal(got, found) {
			t.Errorf("after search %d: remembered as found %v", search, got)
		}
	}
}
