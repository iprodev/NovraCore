// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
)

// A profile can come from a page that gives its link (a subscription), as
// a panel gives each customer's: profiles.import with url fetches it and
// keeps where it came from, profiles.refresh fetches it again, and the
// engine fetches every subscription again now and then, through the tunnel
// while connected. What the page says of the account comes with it.

const (
	// subscriptionEvery is how often a subscription is fetched again
	// when its page does not say; subscriptionLeast the least.
	subscriptionEvery = 6 * time.Hour
	subscriptionLeast = time.Hour
	// subscriptionsLook is how often it is looked whether one is due.
	subscriptionsLook = 10 * time.Minute
)

// SubscriptionView is a profile's subscription, as profiles.list has it.
type SubscriptionView struct {
	URL     string    `json:"url"`
	Fetched time.Time `json:"fetched,omitzero"`
	Up      int64     `json:"up,omitempty"`
	Down    int64     `json:"down,omitempty"`
	Total   int64     `json:"total,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

// RefreshResult is what profiles.refresh did.
type RefreshResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Changed is whether the link is not what it was.
	Changed bool `json:"changed"`
}

func viewOf(sub store.Subscription) *SubscriptionView {
	if sub.URL == "" {
		return nil
	}
	return &SubscriptionView{URL: sub.URL, Fetched: sub.Fetched, Up: sub.Up, Down: sub.Down, Total: sub.Total, Expires: sub.Expires}
}

// fetchProfile fetches a subscription's page: the profile its link holds,
// and what the page says of the account.
func (s *Server) fetchProfile(ctx context.Context, url string) (config.Profile, store.Subscription, error) {
	f, err := s.fetch(ctx, url, "text/plain")
	if err != nil {
		return config.Profile{}, store.Subscription{}, &Error{Code: CodeInvalid, Message: "the subscription could not be fetched: " + err.Error()}
	}
	link := ""
	for line := range strings.Lines(string(f.Body)) {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "novra://") {
			link = line
			break
		}
	}
	if link == "" {
		return config.Profile{}, store.Subscription{}, &Error{Code: CodeInvalid, Message: "the page gives no Novra link"}
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		return config.Profile{}, store.Subscription{}, &Error{Code: CodeInvalid, Message: err.Error()}
	}
	sub := store.Subscription{URL: url, Fetched: time.Now()}
	userinfo(f.Header, &sub)
	return p, sub, nil
}

// userinfo reads Subscription-Userinfo and Profile-Update-Interval.
func userinfo(h http.Header, sub *store.Subscription) {
	for part := range strings.SplitSeq(h.Get("Subscription-Userinfo"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.TrimSpace(k) {
		case "upload":
			sub.Up = n
		case "download":
			sub.Down = n
		case "total":
			sub.Total = n
		case "expire":
			if n > 0 {
				sub.Expires = time.Unix(n, 0).UTC()
			}
		}
	}
	if hours, err := strconv.ParseFloat(strings.TrimSpace(h.Get("Profile-Update-Interval")), 64); err == nil && hours > 0 {
		sub.Every = time.Duration(hours * float64(time.Hour))
	}
}

// importURL stores the profile a subscription gives: in the place of the
// one that came from the same page, if there is one.
func (s *Server) importURL(ctx context.Context, p ImportParams) (any, error) {
	profile, sub, err := s.fetchProfile(ctx, p.URL)
	if err != nil {
		return nil, err
	}
	replace := p.Replace
	switch {
	case p.ID != "":
		profile.ID = p.ID
	default:
		for id, had := range s.Store.Subscriptions() {
			if had.URL == p.URL {
				if _, err := s.Store.Profile(id); err == nil {
					profile.ID, replace = id, true
				}
				break
			}
		}
	}
	if !replace {
		if profile.ID, err = s.Store.FreeID(profile.ID); err != nil {
			return nil, err
		}
	}
	if err := s.Store.PutProfile(profile, replace); err != nil {
		return nil, err
	}
	if err := s.Store.PutSubscription(profile.ID, sub); err != nil {
		return nil, err
	}
	return ImportResult{ID: profile.ID, Name: profile.Name}, nil
}

// refresh fetches a profile's subscription again and stores what it gives
// in the profile's place; the ways turned off stay off.
func (s *Server) refresh(ctx context.Context, id string) (RefreshResult, error) {
	sub, ok := s.Store.Subscriptions()[id]
	if !ok {
		return RefreshResult{}, &Error{Code: CodeInvalid, Message: "the profile has no subscription"}
	}
	before, err := s.Store.Profile(id)
	if err != nil {
		return RefreshResult{}, err
	}
	profile, fresh, err := s.fetchProfile(ctx, sub.URL)
	if err != nil {
		return RefreshResult{}, err
	}
	profile.ID = id
	var off []string
	for _, c := range before.Chains {
		if c.Off {
			off = append(off, c.Digest())
		}
	}
	for i, c := range profile.Chains {
		if slices.Contains(off, c.Digest()) {
			profile.Chains[i].Off = true
		}
	}
	changed := !sameChains(before, profile) || before.Name != profile.Name
	if changed {
		if err := s.Store.PutProfile(profile, true); err != nil {
			return RefreshResult{}, err
		}
	}
	if err := s.Store.PutSubscription(id, fresh); err != nil {
		return RefreshResult{}, err
	}
	return RefreshResult{ID: id, Name: profile.Name, Changed: changed}, nil
}

func sameChains(a, b config.Profile) bool {
	if len(a.Chains) != len(b.Chains) {
		return false
	}
	for i := range a.Chains {
		if a.Chains[i].Digest() != b.Chains[i].Digest() || a.Chains[i].Off != b.Chains[i].Off {
			return false
		}
	}
	return true
}

// KeepSubscriptions fetches every subscription again when it is due, until
// ctx is done. A profile changed while connected over it is taken the next
// time it connects.
func (s *Server) KeepSubscriptions(ctx context.Context) {
	for {
		for id, sub := range s.Store.Subscriptions() {
			every := sub.Every
			if every <= 0 {
				every = subscriptionEvery
			}
			every = max(every, subscriptionLeast)
			if time.Since(sub.Fetched) < every {
				continue
			}
			r, err := s.refresh(ctx, id)
			switch {
			case ctx.Err() != nil:
				return
			case err != nil:
				s.logger().Debug("a subscription could not be fetched again", "profile", id, "err", err)
				if errors.Is(err, store.ErrNotFound) {
					s.Store.PutSubscription(id, store.Subscription{})
				}
			case r.Changed:
				s.logger().Info("a subscription gave a new link", "profile", id)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(subscriptionsLook):
		}
	}
}

// fetch gets a page through the engine, or directly where there is none.
func (s *Server) fetch(ctx context.Context, url, accept string) (engine.Fetched, error) {
	if s.Engine != nil {
		return s.Engine.FetchAs(ctx, url, accept)
	}
	return engine.FetchDirect(ctx, url, accept)
}
