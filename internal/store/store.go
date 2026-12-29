// SPDX-License-Identifier: AGPL-3.0-or-later

// Package store keeps what outlives a run of the engine, as files under one
// directory: profiles, settings, and what the engine has learnt about which
// chain of a profile connects on which network.
//
// Profiles hold keys, so the directory and everything in it is for its
// owner alone. A file is replaced in one step, by writing a new one beside
// it and renaming that: a run that is cut short leaves the old file or the
// new one, never half of one.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
)

// Errors of the store.
var (
	// ErrNotFound is returned for a profile that is not in the store.
	ErrNotFound = errors.New("store: no such profile")
	// ErrExists is returned by PutProfile for an ID that is taken, when
	// it was not told to replace.
	ErrExists = errors.New("store: a profile with this ID is there already")
)

const (
	profilesDir  = "profiles"
	settingsFile = "settings.json"
	memoryFile   = "memory.json"

	dirMode = 0o700

	// maxNetworks is how many networks are remembered for one profile;
	// the ones not seen for longest are forgotten first.
	maxNetworks = 32
)

// Store is a directory of profiles, settings and memory. Its methods may be
// called from any goroutine. Two processes may share a directory: each
// write replaces a whole file, and the last one stands.
type Store struct {
	dir string
	mu  sync.Mutex
}

// DirVariable is the environment variable that names the directory used
// when none is named, as on a router, where the service's store is in /etc
// and the command line has to find it.
const DirVariable = "NOVRA_DIR"

// DefaultDir returns the directory used when none is named: the one in
// DirVariable, or else novra, under the user's configuration directory.
func DefaultDir() (string, error) {
	if dir := os.Getenv(DirVariable); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("store: no place for settings is known (%v); name a directory", err)
	}
	return filepath.Join(base, "novra"), nil
}

// Open returns the store in dir, creating the directory if it is not there.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store: no directory")
	}
	if err := os.MkdirAll(filepath.Join(dir, profilesDir), dirMode); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the store's directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) profilePath(id string) string {
	return filepath.Join(s.dir, profilesDir, id+".json")
}

// Profiles returns every profile, ordered by ID. A file that is not a
// valid profile is passed over: the others are still there to use.
func (s *Store) Profiles() ([]config.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(s.dir, profilesDir))
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var out []config.Profile
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() {
			continue
		}
		if p, err := s.readProfile(id); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Profile returns the profile with an ID.
func (s *Store) Profile(id string) (config.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readProfile(id)
}

func (s *Store) readProfile(id string) (config.Profile, error) {
	// The ID becomes a file name; one that is not an ID is not looked
	// for at all.
	if !validID(id) {
		return config.Profile{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	raw, err := os.ReadFile(s.profilePath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return config.Profile{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if err != nil {
		return config.Profile{}, fmt.Errorf("store: %w", err)
	}
	var p config.Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return config.Profile{}, fmt.Errorf("store: profile %q: %w", id, err)
	}
	if err := p.Validate(); err != nil {
		return config.Profile{}, fmt.Errorf("store: profile %q: %w", id, err)
	}
	if p.ID != id {
		return config.Profile{}, fmt.Errorf("store: the file of profile %q holds profile %q", id, p.ID)
	}
	return p, nil
}

// validID reports whether id can be a profile's ID.
func validID(id string) bool {
	p := config.Profile{Schema: config.SchemaVersion, ID: id, Name: "x", Chains: []config.Chain{{
		Exit: config.Stage{Type: "x"}, Carrier: config.Stage{Type: "x"},
	}}}
	return p.Validate() == nil
}

// PutProfile stores a profile under its ID. An ID that is taken is an
// error unless replace is set. A profile that replaces one with the same
// chains in another order is a choice of order: which chain connected,
// anywhere and on each network, is forgotten, so that the chains are tried
// in the order given; what searches found for each stays.
func (s *Store) PutProfile(p config.Profile, replace bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !replace {
		if _, err := os.Stat(s.profilePath(p.ID)); err == nil {
			return fmt.Errorf("%w: %q", ErrExists, p.ID)
		}
	}
	old, oldErr := s.readProfile(p.ID)
	if err := s.write(s.profilePath(p.ID), raw); err != nil {
		return err
	}
	if oldErr == nil && reordered(old.Chains, p.Chains) {
		// The user's order is tried from now on.
		m := s.readMemory()
		m.reordered(p.ID).Ordered = time.Now().UTC()
		return s.writeMemory(m)
	}
	return nil
}

// reordered notes that a profile's chains stand in another order, which is
// what is tried: what connected before, and what the ways did before
// (engine.OrderMemory), do not stand before it.
func (m *memory) reordered(id string) *profileMemory {
	pm := m.Profiles[id]
	if pm == nil {
		if m.Profiles == nil {
			m.Profiles = map[string]*profileMemory{}
		}
		pm = &profileMemory{}
		m.Profiles[id] = pm
	}
	pm.Last = ""
	for _, r := range pm.Networks {
		r.Chain = ""
	}
	return pm
}

// RenewProfile takes up a profile's ways as they are given now, the user's
// choices of them kept (config.Profile.Renewed), and its name, unless name
// is "". It returns the profile, and whether its ways or its name are not
// what they were: keys given anew are kept without a word.
//
// What the user ordered and what searches found the store knows, and, for
// the ways a page gives (r.Peer is ""), which connected last: the old ones
// stay until one that is given now does. A profile whose page the user
// asked never to fetch again is left as it is by its servers too.
func (s *Store) RenewProfile(id, name string, r config.Renewal) (config.Profile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before, err := s.readProfile(id)
	if err != nil {
		return config.Profile{}, false, err
	}
	if r.Peer != "" && s.readSubscriptions()[id].Hours < 0 {
		return before, false, nil
	}
	m := s.readMemory()
	pm := m.Profiles[id]
	if pm != nil {
		r.Ordered = !pm.Ordered.IsZero()
		if r.Peer == "" {
			r.Works = pm.Last
		}
		r.Found = map[string][]string{}
		for _, c := range before.Chains {
			if c.OverDNS() {
				d := c.Digest()
				r.Found[d] = slices.Collect(maps.Keys(pm.foundAnywhere(d)))
			}
		}
	}
	after, became := before.Renewed(r)
	if name != "" {
		after.Name = name
	}
	if err := after.Validate(); err != nil {
		return config.Profile{}, false, err
	}
	was, err := json.Marshal(before)
	if err != nil {
		return config.Profile{}, false, err
	}
	if is, err := json.Marshal(after); err != nil || bytes.Equal(is, was) {
		return before, false, err
	}
	raw, err := json.MarshalIndent(after, "", "  ")
	if err != nil {
		return config.Profile{}, false, err
	}
	if err := s.write(s.profilePath(id), raw); err != nil {
		return config.Profile{}, false, err
	}
	if !r.Ordered && reordered(before.Chains, after.Chains) {
		// The same ways, given in another order: that of who gives them.
		m.reordered(id).Given = time.Now().UTC()
		err = s.writeMemory(m)
	} else if pm != nil && len(became) > 0 {
		for old, new := range became {
			stays := slices.ContainsFunc(after.Chains, func(c config.Chain) bool { return c.Digest() == old })
			pm.rename(old, new, stays)
		}
		err = s.writeMemory(m)
	}
	if err != nil {
		return config.Profile{}, false, err
	}
	return after, before.Name != after.Name || !config.SameWays(before.Chains, after.Chains), nil
}

// OrderedAt returns when a profile's ways were last put in another order,
// by the user or by who gives them, or the zero time.
func (s *Store) OrderedAt(profile string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.readMemory().Profiles[profile]; p != nil {
		if p.Given.After(p.Ordered) {
			return p.Given
		}
		return p.Ordered
	}
	return time.Time{}
}

// OwnOrder reports whether the user put a profile's ways in an order of their
// own, which stands before the one they are given in.
func (s *Store) OwnOrder(profile string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.readMemory().Profiles[profile]
	return p != nil && !p.Ordered.IsZero()
}

// reordered reports whether two lists of chains hold the same chains in
// another order.
func reordered(before, after []config.Chain) bool {
	if len(before) != len(after) {
		return false
	}
	count := map[string]int{}
	same := true
	for i := range before {
		b, a := before[i].Digest(), after[i].Digest()
		count[b]++
		count[a]--
		same = same && a == b
	}
	if same {
		return false
	}
	for _, n := range count {
		if n != 0 {
			return false
		}
	}
	return true
}

// FreeID returns id if no profile has it, and otherwise id with the first
// number after it that is free: warp, warp-2, warp-3.
func (s *Store) FreeID(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := 1; n < 1000; n++ {
		candidate := id
		if n > 1 {
			suffix := fmt.Sprintf("-%d", n)
			candidate = id
			if len(candidate)+len(suffix) > 64 {
				candidate = strings.TrimRight(candidate[:64-len(suffix)], "-")
			}
			candidate += suffix
		}
		if !validID(candidate) {
			return "", fmt.Errorf("%w: %q is not an ID", config.ErrInvalid, candidate)
		}
		if _, err := os.Stat(s.profilePath(candidate)); errors.Is(err, fs.ErrNotExist) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("store: no free ID like %q", id)
}

// DeleteProfile removes a profile, and what was remembered about it.
func (s *Store) DeleteProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validID(id) {
		return fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	err := os.Remove(s.profilePath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if subs := s.readSubscriptions(); subs[id].URL != "" {
		delete(subs, id)
		raw, err := json.MarshalIndent(subs, "", "  ")
		if err != nil {
			return err
		}
		if err := s.write(filepath.Join(s.dir, subscriptionsFile), raw); err != nil {
			return err
		}
	}
	m := s.readMemory()
	if _, ok := m.Profiles[id]; ok {
		delete(m.Profiles, id)
		return s.writeMemory(m)
	}
	return nil
}

// HasSettings reports whether settings were ever stored. A program whose
// defaults are not the usual ones stores its own where there are none.
func (s *Store) HasSettings() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := os.Stat(filepath.Join(s.dir, settingsFile))
	return err == nil
}

// Settings returns the settings, the defaults where there are none yet.
func (s *Store) Settings() (config.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.dir, settingsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return config.DefaultSettings(), nil
	}
	if err != nil {
		return config.Settings{}, fmt.Errorf("store: %w", err)
	}
	return config.DecodeSettings(raw)
}

// PutSettings stores the settings.
func (s *Store) PutSettings(settings config.Settings) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(filepath.Join(s.dir, settingsFile), raw)
}

// write replaces the file at path with data, in one step. The new file is
// made readable by its owner alone, as temporary files are.
func (s *Store) write(path string, data []byte) error {
	return s.writeAs(path, append(data, '\n'))
}

// writeAs is write for what is no text, and is kept as it is.
func (s *Store) writeAs(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	ok = true
	return nil
}

// memory is what the engine has learnt, by profile.
type memory struct {
	Schema   int                       `json:"schema"`
	Profiles map[string]*profileMemory `json:"profiles"`
	// Hints are what Novra servers said of how their ways did by
	// network, by the server and user they were asked as
	// (config.Chain.Peer).
	Hints map[string]*hintsMemory `json:"hints,omitempty"`
	// Places are where the networks the device was on are, as a server
	// saw them: country and provider.
	Places map[string]*placeMemory `json:"places,omitempty"`
	// Names are the last good addresses of the servers' names, for when
	// a lookup fails (names.Resolver).
	Names map[string]*namesMemory `json:"names,omitempty"`
	// Fresh is what the ways did lately, by network, as the engine keeps
	// it (engine.FreshMemory).
	Fresh json.RawMessage `json:"fresh,omitempty"`
	// Kept is what else the engine keeps between runs, by names of its
	// own (engine.KeptMemory).
	Kept map[string]json.RawMessage `json:"kept,omitempty"`
}

type namesMemory struct {
	Addrs []string  `json:"addrs"`
	At    time.Time `json:"at"`
}

type hintsMemory struct {
	Hints relay.Hints `json:"hints"`
	At    time.Time   `json:"at"`
}

type placeMemory struct {
	relay.Place
	At time.Time `json:"at"`
}

// How many servers' hints are kept, and how many networks' places: the
// ones heard of longest ago go.
const (
	maxHintPeers = 16
	maxPlaces    = 64
	maxNames     = 32
)

// profileMemory is which chain of a profile connected last, anywhere and
// on each network. A chain is named by a digest of its configuration, so
// that the memory does not outlive a chain that was changed; which chain
// connected is forgotten when the chains are put in another order
// (PutProfile), what searches found for each is not.
type profileMemory struct {
	Last     string             `json:"last,omitempty"`
	Networks map[string]*recall `json:"networks,omitempty"`
	// Pins are keys WARP's MASQUE endpoints present that the API named,
	// in hex, the latest last.
	Pins []string `json:"pins,omitempty"`
	// Ordered is when the user last put the profile's ways in another
	// order.
	Ordered time.Time `json:"ordered,omitzero"`
	// Given is when who gives the ways (its page, or its server) last
	// did, the user having ordered nothing.
	Given time.Time `json:"given,omitzero"`
}

// maxPins is how many keys of WARP's endpoints are kept for a profile.
const maxPins = 8

type recall struct {
	// Chain is the chain that connected last on the network, if one has.
	Chain string    `json:"chain"`
	At    time.Time `json:"at"`
	// Found are the resolvers a search found on the network, by chain.
	Found map[string]*found `json:"found,omitempty"`
}

// found is what a search found for a chain over DNS on a network.
type found struct {
	Resolvers []string  `json:"resolvers"`
	At        time.Time `json:"at"`
}

const (
	// maxFound is how many resolvers are kept for a chain, and
	// maxFoundChains under how many names they are for a profile on one
	// network: a chain's own, and those of what else is known of it, four
	// in all for each chain over DNS.
	maxFound       = 24
	maxFoundChains = 24
)

func (s *Store) readMemory() *memory {
	m := &memory{Schema: 1, Profiles: map[string]*profileMemory{}}
	raw, err := os.ReadFile(filepath.Join(s.dir, memoryFile))
	if err != nil {
		return m
	}
	// A memory that cannot be read is no memory: it is only ever a hint.
	var read memory
	if json.Unmarshal(raw, &read) == nil && read.Schema == 1 && read.Profiles != nil {
		return &read
	}
	return m
}

func (s *Store) writeMemory(m *memory) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return s.write(filepath.Join(s.dir, memoryFile), raw)
}

// Recall returns the chain of a profile that connected last on a network,
// or, if nothing is known of that network, the one that connected last
// anywhere. It returns "" when nothing is remembered.
func (s *Store) Recall(profile, network string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.readMemory().Profiles[profile]
	if p == nil {
		return ""
	}
	if r := p.Networks[network]; r != nil && network != "" && r.Chain != "" {
		return r.Chain
	}
	return p.Last
}

// RecallFound returns what a search found for a chain of a profile on a
// network, or nothing: resolvers, or what else the engine keeps there.
func (s *Store) RecallFound(profile, network, chain string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.readMemory().Profiles[profile]
	if p == nil || network == "" {
		return nil
	}
	r := p.Networks[network]
	if r == nil || r.Found[chain] == nil {
		return nil
	}
	return append([]string(nil), r.Found[chain].Resolvers...)
}

// RememberFound notes what a search found for a chain of a profile on a
// network, in place of what was found there before; at most eight things.
func (s *Store) RememberFound(profile, network, chain string, resolvers []string) error {
	if network == "" || len(resolvers) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	p := m.Profiles[profile]
	if p == nil {
		p = &profileMemory{}
		m.Profiles[profile] = p
	}
	if p.Networks == nil {
		p.Networks = map[string]*recall{}
	}
	r := p.Networks[network]
	if r == nil {
		r = &recall{At: time.Now().UTC()}
		p.Networks[network] = r
	}
	if r.Found == nil {
		r.Found = map[string]*found{}
	}
	r.Found[chain] = &found{Resolvers: append([]string(nil), resolvers[:min(len(resolvers), maxFound)]...), At: time.Now().UTC()}
	for len(r.Found) > maxFoundChains {
		oldest := ""
		for name, f := range r.Found {
			if name != chain && (oldest == "" || f.At.Before(r.Found[oldest].At)) {
				oldest = name
			}
		}
		delete(r.Found, oldest)
	}
	s.pruneNetworks(p, network)
	return s.writeMemory(m)
}

// RecallPins returns the keys of WARP's MASQUE endpoints kept for a
// profile, in hex.
func (s *Store) RecallPins(profile string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.readMemory().Profiles[profile]; p != nil {
		return append([]string(nil), p.Pins...)
	}
	return nil
}

// RememberPins keeps keys of WARP's MASQUE endpoints for a profile, with
// those kept before; the oldest go past maxPins.
func (s *Store) RememberPins(profile string, pins []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	if m.Profiles == nil {
		m.Profiles = map[string]*profileMemory{}
	}
	p := m.Profiles[profile]
	if p == nil {
		p = &profileMemory{}
		m.Profiles[profile] = p
	}
	for _, pin := range pins {
		p.Pins = append(slices.DeleteFunc(p.Pins, func(have string) bool { return have == pin }), pin)
	}
	if len(p.Pins) > maxPins {
		p.Pins = p.Pins[len(p.Pins)-maxPins:]
	}
	return s.writeMemory(m)
}

// FoundAnywhere returns the resolvers searches found for a chain of a
// profile, on any network.
func (s *Store) FoundAnywhere(profile, chain string) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.readMemory().Profiles[profile]; p != nil {
		return p.foundAnywhere(chain)
	}
	return map[string]bool{}
}

func (p *profileMemory) foundAnywhere(chain string) map[string]bool {
	out := map[string]bool{}
	for _, r := range p.Networks {
		if f := r.Found[chain]; f != nil {
			for _, resolver := range f.Resolvers {
				out[resolver] = true
			}
		}
	}
	return out
}

// RenameChain carries what is remembered of a chain of a profile, named
// by the digest old, over to the chain changed into the one named new:
// which connected, anywhere and on each network, and what searches found
// for it, as resolvers or WARP's ways ("wg " and "mq " before the digest).
func (s *Store) RenameChain(profile, old, new string) error {
	if old == new {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	p := m.Profiles[profile]
	if p == nil {
		return nil
	}
	p.rename(old, new, false)
	return s.writeMemory(m)
}

// rename carries what is remembered of the chain named old over to the one
// named new. Where the old one stays, so does what is remembered of it, and
// the new one is only given what searches found.
func (p *profileMemory) rename(old, new string, stays bool) {
	if p.Last == old && !stays {
		p.Last = new
	}
	for _, r := range p.Networks {
		if r.Chain == old && !stays {
			r.Chain = new
		}
		for _, prefix := range []string{"", "wg ", "mq "} {
			f, ok := r.Found[prefix+old]
			if !ok {
				continue
			}
			r.Found[prefix+new] = f
			if !stays {
				delete(r.Found, prefix+old)
			}
		}
	}
}

// Remember notes that a chain of a profile connected on a network.
func (s *Store) Remember(profile, network, chain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	p := m.Profiles[profile]
	if p == nil {
		p = &profileMemory{}
		m.Profiles[profile] = p
	}
	p.Last = chain
	if network != "" {
		if p.Networks == nil {
			p.Networks = map[string]*recall{}
		}
		r := p.Networks[network]
		if r == nil {
			r = &recall{}
			p.Networks[network] = r
		}
		// What was found there stays.
		r.Chain, r.At = chain, time.Now().UTC()
		s.pruneNetworks(p, network)
	}
	return s.writeMemory(m)
}

// pruneNetworks keeps the memory of a profile to maxNetworks networks:
// the one not seen for longest goes, and never the one just seen.
func (s *Store) pruneNetworks(p *profileMemory, network string) {
	for len(p.Networks) > maxNetworks {
		oldest := ""
		for name, r := range p.Networks {
			if name == network {
				continue
			}
			if oldest == "" || r.At.Before(p.Networks[oldest].At) || (r.At.Equal(p.Networks[oldest].At) && name < oldest) {
				oldest = name
			}
		}
		delete(p.Networks, oldest)
	}
}

// RememberHints keeps what a server said of how its ways did, in the
// place of what it said before.
func (s *Store) RememberHints(peer string, h relay.Hints) error {
	if peer == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	if m.Hints == nil {
		m.Hints = map[string]*hintsMemory{}
	}
	m.Hints[peer] = &hintsMemory{Hints: h, At: time.Now().UTC()}
	for len(m.Hints) > maxHintPeers {
		delete(m.Hints, oldest(m.Hints, func(x *hintsMemory) time.Time { return x.At }, peer))
	}
	return s.writeMemory(m)
}

// RecallHints returns what a server said last of how its ways did.
func (s *Store) RecallHints(peer string) (relay.Hints, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.readMemory().Hints[peer]; h != nil {
		return h.Hints, true
	}
	return relay.Hints{}, false
}

// RememberPlace keeps where a network is, as a server saw it.
func (s *Store) RememberPlace(network string, p relay.Place) error {
	if network == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	if m.Places == nil {
		m.Places = map[string]*placeMemory{}
	}
	m.Places[network] = &placeMemory{Place: p, At: time.Now().UTC()}
	for len(m.Places) > maxPlaces {
		delete(m.Places, oldest(m.Places, func(x *placeMemory) time.Time { return x.At }, network))
	}
	return s.writeMemory(m)
}

// RecallPlace returns where a network is, as a server saw it last.
func (s *Store) RecallPlace(network string) (relay.Place, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.readMemory().Places[network]; p != nil {
		return p.Place, true
	}
	return relay.Place{}, false
}

// RememberNames keeps a server name's last good addresses.
func (s *Store) RememberNames(host string, addrs []netip.Addr) error {
	if host == "" || len(addrs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	if m.Names == nil {
		m.Names = map[string]*namesMemory{}
	}
	n := &namesMemory{At: time.Now().UTC()}
	for _, a := range addrs {
		n.Addrs = append(n.Addrs, a.String())
	}
	m.Names[host] = n
	for len(m.Names) > maxNames {
		delete(m.Names, oldest(m.Names, func(x *namesMemory) time.Time { return x.At }, host))
	}
	return s.writeMemory(m)
}

// RecallNames returns a server name's last good addresses.
func (s *Store) RecallNames(host string) []netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.readMemory().Names[host]
	if n == nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range n.Addrs {
		if ip, err := netip.ParseAddr(a); err == nil {
			out = append(out, ip)
		}
	}
	return out
}

// RememberFresh keeps what the ways did lately.
func (s *Store) RememberFresh(raw json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	m.Fresh = raw
	return s.writeMemory(m)
}

// RecallFresh returns what the ways did lately, as kept.
func (s *Store) RecallFresh() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readMemory().Fresh
}

// Keep keeps raw under name, a name of the engine's.
func (s *Store) Keep(name string, raw json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readMemory()
	if bytes.Equal(m.Kept[name], raw) {
		return nil
	}
	if m.Kept == nil {
		m.Kept = map[string]json.RawMessage{}
	}
	m.Kept[name] = raw
	return s.writeMemory(m)
}

// Kept returns what is kept under name, nil if nothing is.
func (s *Store) Kept(name string) json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readMemory().Kept[name]
}

// oldest returns the key of m whose time is earliest, never keep.
func oldest[V any](m map[string]V, at func(V) time.Time, keep string) string {
	key, first := "", time.Time{}
	for k, v := range m {
		if k == keep {
			continue
		}
		if t := at(v); key == "" || t.Before(first) {
			key, first = k, t
		}
	}
	return key
}
