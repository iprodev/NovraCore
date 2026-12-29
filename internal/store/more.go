// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	deviceFile        = "device"
	subscriptionsFile = "subscriptions.json"
	deviceSize        = 16
)

// Device is the name of the device the store is on: random, made the first
// time, and the same from then on. A server that lets a user have a number
// of devices at once counts it; it says nothing of the device.
func (s *Store) Device() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, deviceFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		if b, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(b) == deviceSize {
			return b, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("store: %w", err)
	}
	b := make([]byte, deviceSize)
	rand.Read(b)
	if err := s.write(path, []byte(hex.EncodeToString(b))); err != nil {
		return nil, err
	}
	return b, nil
}

// Subscription is where a profile is fetched from again: a page that gives
// the profile's link, as a panel gives each customer's, and what it said
// last of the account.
type Subscription struct {
	URL string `json:"url"`
	// Fetched is when the link was last fetched.
	Fetched time.Time `json:"fetched,omitzero"`
	// What the page said of the account (Subscription-Userinfo): bytes
	// up and down, the quota (0: none), and the end (zero: none).
	Up      int64     `json:"up,omitempty"`
	Down    int64     `json:"down,omitempty"`
	Total   int64     `json:"total,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// Every is how often to fetch it, as the page asks; zero: the default.
	Every time.Duration `json:"every,omitempty"`
	// Title is the name the page gives what it gives (Profile-Title),
	// which an app shows the page's profiles under.
	Title string `json:"title,omitempty"`
	// Origin is the ID the page gave the profile, by which it is known
	// among the page's profiles when the page is fetched again.
	Origin string `json:"origin,omitempty"`
	// Hours is how often the user asks the page to be fetched again: 0,
	// as the page asks (Every); -1, never by itself; else every so many
	// hours.
	Hours int `json:"hours,omitempty"`
	// Name is the name the user gives the page's profiles, in the place
	// of Title; "" none.
	Name string `json:"name,omitempty"`
	// Customer is whose account it is, as the page says (Novra-Customer).
	Customer string `json:"customer,omitempty"`
	// Support is where its users are helped (Support-Url), and Announce
	// what the page has to tell them (Announce).
	Support  string `json:"support,omitempty"`
	Announce string `json:"announce,omitempty"`
	// Icon is the picture the page shows for itself (Novra-Icon), by its name (IconName).
	Icon string `json:"icon,omitempty"`
}

// Subscriptions returns the profiles' subscriptions, by profile ID.
func (s *Store) Subscriptions() map[string]Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readSubscriptions()
}

func (s *Store) readSubscriptions() map[string]Subscription {
	out := map[string]Subscription{}
	raw, err := os.ReadFile(filepath.Join(s.dir, subscriptionsFile))
	if err != nil {
		return out
	}
	if json.Unmarshal(raw, &out) != nil {
		return map[string]Subscription{}
	}
	return out
}

// PutSubscription keeps a profile's subscription; an empty URL takes it
// away.
func (s *Store) PutSubscription(id string, sub Subscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validID(id) {
		return fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	all := s.readSubscriptions()
	if sub.URL == "" {
		if _, ok := all[id]; !ok {
			return nil
		}
		delete(all, id)
	} else {
		all[id] = sub
	}
	raw, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return s.write(filepath.Join(s.dir, subscriptionsFile), raw)
}
