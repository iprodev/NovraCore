// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
)

func profile(id string) config.Profile {
	return config.Profile{Schema: config.SchemaVersion, ID: id, Name: "Profile " + id, Chains: []config.Chain{{
		Exit:    config.Stage{Type: "relay", Options: []byte(`{"type":"relay"}`)},
		Carrier: config.Stage{Type: "direct", Options: []byte(`{"type":"direct"}`)},
	}}}
}

func TestProfiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "novra")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Profiles(); err != nil || len(got) != 0 {
		t.Fatalf("a new store has %v, %v", got, err)
	}
	for _, id := range []string{"warp", "home-dns", "a"} {
		if err := s.PutProfile(profile(id), false); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Profiles()
	if err != nil || len(got) != 3 || got[0].ID != "a" || got[1].ID != "home-dns" || got[2].ID != "warp" {
		t.Fatalf("profiles %+v, %v", got, err)
	}
	p, err := s.Profile("warp")
	if err != nil || !reflect.DeepEqual(p, got[2]) || p.Name != "Profile warp" || p.Chains[0].Exit.Type != "relay" {
		t.Errorf("profile %+v, %v", p, err)
	}

	// An ID that is taken is kept unless the caller says otherwise.
	changed := profile("warp")
	changed.Name = "Changed"
	if err := s.PutProfile(changed, false); !errors.Is(err, ErrExists) {
		t.Errorf("putting a profile again: %v", err)
	}
	if err := s.PutProfile(changed, true); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Profile("warp"); p.Name != "Changed" {
		t.Errorf("after replacing: %+v", p)
	}
	// A free ID for one more of the same.
	for _, c := range []struct{ id, want string }{{"warp", "warp-2"}, {"new", "new"}} {
		if got, err := s.FreeID(c.id); err != nil || got != c.want {
			t.Errorf("FreeID(%q) = %q, %v", c.id, got, err)
		}
	}
	s.PutProfile(profile("warp-2"), false)
	if got, _ := s.FreeID("warp"); got != "warp-3" {
		t.Errorf("FreeID with two taken: %q", got)
	}
	long := strings.Repeat("x", 64)
	s.PutProfile(profile(long), false)
	if got, err := s.FreeID(long); err != nil || got != strings.Repeat("x", 62)+"-2" {
		t.Errorf("FreeID of the longest ID: %q, %v", got, err)
	}

	// What is not a profile is not stored, and what is not an ID is not
	// looked for: an ID becomes a file name.
	if err := s.PutProfile(config.Profile{ID: "x"}, false); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("a profile that is none: %v", err)
	}
	for _, id := range []string{"", "nope", "../settings", "..", "a/b", "Warp", `a\b`} {
		if _, err := s.Profile(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Profile(%q): %v", id, err)
		}
		if err := s.DeleteProfile(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteProfile(%q): %v", id, err)
		}
	}

	// Files that are not profiles do not hide the ones that are.
	os.WriteFile(filepath.Join(dir, "profiles", "broken.json"), []byte("{"), 0o600)
	os.WriteFile(filepath.Join(dir, "profiles", "other.json"), []byte(`{"schema":1,"id":"warp","name":"x","chains":[{"exit":{"type":"relay"},"carrier":{"type":"direct"}}]}`), 0o600)
	os.WriteFile(filepath.Join(dir, "profiles", "notes.txt"), []byte("hello"), 0o600)
	if got, err := s.Profiles(); err != nil || len(got) != 5 {
		t.Errorf("with stray files: %d profiles, %v", len(got), err)
	}
	if _, err := s.Profile("broken"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a broken file: %v", err)
	}
	if _, err := s.Profile("other"); err == nil {
		t.Error("a file that holds another profile was taken")
	}

	if err := s.DeleteProfile("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Profile("a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted profile: %v", err)
	}

	// Everything is for its owner alone, and nothing is left half
	// written.
	if runtime.GOOS != "windows" {
		for _, path := range []string{dir, filepath.Join(dir, "profiles"), filepath.Join(dir, "profiles", "warp.json")} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s has mode %v, %v", path, info.Mode(), err)
			}
		}
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "profiles"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".new-") {
			t.Errorf("left behind: %s", e.Name())
		}
	}

	// Another store on the same directory sees the same.
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := again.Profile("warp"); err != nil || p.Name != "Changed" {
		t.Errorf("opened again: %+v, %v", p, err)
	}
	if _, err := Open(""); err == nil {
		t.Error("a store with no directory")
	}
}

func TestSettings(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Settings()
	if err != nil || !reflect.DeepEqual(got, config.DefaultSettings()) {
		t.Fatalf("settings of a new store: %+v, %v", got, err)
	}
	got.SOCKS5.Listen = "127.0.0.1:1085"
	got.ConnectOnStart = "warp"
	if err := s.PutSettings(got); err != nil {
		t.Fatal(err)
	}
	if again, err := s.Settings(); err != nil || !reflect.DeepEqual(again, got) {
		t.Errorf("settings came back as %+v, %v", again, err)
	}
	got.Health.IntervalS = 0
	if err := s.PutSettings(got); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("settings that are not valid: %v", err)
	}
	// A file somebody broke is reported, not papered over with defaults.
	os.WriteFile(filepath.Join(s.Dir(), "settings.json"), []byte(`{"sock5": {}}`), 0o600)
	if _, err := s.Settings(); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("a settings file with a field nobody knows: %v", err)
	}
}

func TestMemory(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Recall("warp", "wifi"); got != "" {
		t.Errorf("a new store remembers %q", got)
	}
	s.PutProfile(profile("warp"), false)
	for _, r := range [][3]string{{"warp", "wifi", "aaa"}, {"warp", "mobile", "bbb"}, {"other", "wifi", "ccc"}} {
		if err := s.Remember(r[0], r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ profile, network, want string }{
		{"warp", "wifi", "aaa"},
		{"warp", "mobile", "bbb"},
		// A network nothing is known of, and no network at all: what
		// connected last anywhere.
		{"warp", "hotel", "bbb"},
		{"warp", "", "bbb"},
		{"other", "mobile", "ccc"},
		{"nobody", "wifi", ""},
	} {
		if got := s.Recall(c.profile, c.network); got != c.want {
			t.Errorf("Recall(%q, %q) = %q, want %q", c.profile, c.network, got, c.want)
		}
	}
	// With no network to name, only the last is noted.
	s.Remember("warp", "", "ddd")
	if got := s.Recall("warp", "wifi"); got != "aaa" {
		t.Errorf("after a connection on no network, wifi is %q", got)
	}
	if got := s.Recall("warp", "hotel"); got != "ddd" {
		t.Errorf("after a connection on no network, the last is %q", got)
	}

	// Only so many networks are kept, the ones seen last.
	for i := range maxNetworks + 5 {
		s.Remember("warp", fmt.Sprintf("net-%02d", i), "eee")
	}
	raw, _ := os.ReadFile(filepath.Join(s.Dir(), "memory.json"))
	if n := strings.Count(string(raw), `"net-`); n > maxNetworks {
		t.Errorf("%d networks are remembered", n)
	}
	if got := s.Recall("warp", fmt.Sprintf("net-%02d", maxNetworks+4)); got != "eee" {
		t.Errorf("the network seen last: %q", got)
	}

	// A profile takes its memory with it, and leaves the others'.
	if err := s.DeleteProfile("warp"); err != nil {
		t.Fatal(err)
	}
	if got := s.Recall("warp", "wifi"); got != "" {
		t.Errorf("a deleted profile is remembered: %q", got)
	}
	if got := s.Recall("other", "wifi"); got != "ccc" {
		t.Errorf("another profile's memory: %q", got)
	}
	// A memory that cannot be read is no memory, and can be written anew.
	os.WriteFile(filepath.Join(s.Dir(), "memory.json"), []byte("not json"), 0o600)
	if got := s.Recall("other", "wifi"); got != "" {
		t.Errorf("a broken memory says %q", got)
	}
	if err := s.Remember("other", "wifi", "fff"); err != nil || s.Recall("other", "wifi") != "fff" {
		t.Errorf("after a broken memory: %v", err)
	}
}

// Chains put in another order are tried in that order: which connected is
// forgotten, what searches found for each is not. Any other change keeps
// what is remembered.
func TestAnOrderIsAChoice(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := profile("warp")
	second := config.Chain{
		Exit:    config.Stage{Type: "socks5", Options: []byte(`{"type":"socks5"}`)},
		Carrier: config.Stage{Type: "direct", Options: []byte(`{"type":"direct"}`)},
	}
	p.Chains = append(p.Chains, second)
	a, b := p.Chains[0].Digest(), p.Chains[1].Digest()
	if err := s.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	s.Remember("warp", "wifi", b)
	s.Remember("warp", "mobile", b)
	s.RememberFound("warp", "wifi", "mq "+b, []string{`{"endpoint":"192.0.2.1:443"}`})
	s.Remember("other", "wifi", "zzz")

	// Written again as it is, or with a name changed: nothing forgotten.
	p.Name = "WARP"
	if err := s.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}
	if got := s.Recall("warp", "wifi"); got != b {
		t.Fatalf("after the name changed: %q", got)
	}

	// In another order: the order is what counts now.
	p.Chains[0], p.Chains[1] = p.Chains[1], p.Chains[0]
	if err := s.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"wifi", "mobile", "hotel"} {
		if got := s.Recall("warp", network); got != "" {
			t.Errorf("on %s after the order changed: %q", network, got)
		}
	}
	if got := s.RecallFound("warp", "wifi", "mq "+b); len(got) != 1 {
		t.Errorf("what a search found was forgotten too: %q", got)
	}
	if got := s.Recall("other", "wifi"); got != "zzz" {
		t.Errorf("another profile's memory: %q", got)
	}

	// Learnt again, and kept when a chain is changed rather than moved.
	s.Remember("warp", "wifi", a)
	p.Chains[1].Exit.Options = []byte(`{"type":"relay","note":"changed"}`)
	if err := s.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}
	if got := s.Recall("warp", "wifi"); got != a {
		t.Errorf("after a chain was changed: %q", got)
	}
}

// The directory used when none is named is the one in NOVRA_DIR, where
// that is set.
func TestDefaultDir(t *testing.T) {
	t.Setenv(DirVariable, "")
	t.Setenv("XDG_CONFIG_HOME", "/somewhere")
	t.Setenv("HOME", "/somewhere")
	dir, err := DefaultDir()
	if err != nil || filepath.Base(dir) != "novra" {
		t.Errorf("without %s: %q, %v", DirVariable, dir, err)
	}
	t.Setenv(DirVariable, "/etc/novra")
	if dir, err := DefaultDir(); err != nil || dir != "/etc/novra" {
		t.Errorf("with %s: %q, %v", DirVariable, dir, err)
	}
}

// The device's name is made once and kept.
func TestDevice(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Device()
	if err != nil || len(a) != 16 {
		t.Fatalf("the device: %x, %v", a, err)
	}
	again, _ := Open(dir)
	b, err := again.Device()
	if err != nil || string(a) != string(b) {
		t.Errorf("the device again: %x, %v; was %x", b, err, a)
	}
	other, _ := Open(t.TempDir())
	if c, _ := other.Device(); string(c) == string(a) {
		t.Error("two stores, one device")
	}
}

// What servers said of their ways, and where networks are, are kept, the
// ones heard of longest ago going past their number.
func TestHintsKept(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := relay.Hints{You: relay.Place{Country: "IR", ASN: 44244}, Networks: map[string][]relay.WayDid{"IR": {{Way: "tls", Port: 443, OK: 3}}}}
	if err := s.RememberHints("server/user", h); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.RecallHints("server/user"); !ok || got.Networks["IR"][0].OK != 3 || got.You.ASN != 44244 {
		t.Errorf("hints: %+v %v", got, ok)
	}
	if _, ok := s.RecallHints("another"); ok {
		t.Error("hints of a server never asked")
	}
	for i := range maxPlaces + 3 {
		if err := s.RememberPlace(fmt.Sprintf("net-%d", i), relay.Place{Country: "IR"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := s.RecallPlace("net-0"); ok {
		t.Error("the oldest place is kept past the number")
	}
	if p, ok := s.RecallPlace(fmt.Sprintf("net-%d", maxPlaces+2)); !ok || p.Country != "IR" {
		t.Errorf("the newest place: %+v %v", p, ok)
	}
	// What the engine remembers of profiles is untouched.
	if err := s.Remember("p", "net-1", "abc"); err != nil || s.Recall("p", "net-1") != "abc" {
		t.Errorf("profiles' memory: %v", err)
	}
	if _, ok := s.RecallHints("server/user"); !ok {
		t.Error("hints lost when a chain is remembered")
	}
}
