// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	neturl "net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
)

// A profile can come from a page that gives its link (a subscription), as
// a panel gives each customer's: profiles.import with url fetches it and
// keeps where it came from, profiles.refresh fetches it again, and the
// engine fetches every subscription again now and then, through the tunnel
// while connected. What the page says of the account comes with it.
//
// A page may give several links, one a line: a panel gives a customer on
// several servers the one with all of them, which connects to the best,
// and one for each server. Each is a profile; together they are the
// page's, under the name the page gives (Profile-Title). Fetched again,
// the page's profiles are known by the IDs it gives them: one it gives
// again takes the place of the one it gave before, one it no longer gives
// is taken away, and a new one is added.

const (
	// subscriptionEvery is how often a subscription is fetched again
	// when its page does not say; subscriptionLeast the least.
	subscriptionEvery = 6 * time.Hour
	subscriptionLeast = time.Hour
	// subscriptionsLook is how often it is looked whether one is due.
	subscriptionsLook = 10 * time.Minute
	// maxSubscriptionLinks is the most links a page may give.
	maxSubscriptionLinks = 64
	// maxHours is the longest the user may ask between fetches.
	maxHours = 7 * 24
)

// SubscriptionView is a profile's subscription, as profiles.list has it.
type SubscriptionView struct {
	URL     string    `json:"url"`
	Fetched time.Time `json:"fetched,omitzero"`
	Up      int64     `json:"up,omitempty"`
	Down    int64     `json:"down,omitempty"`
	Total   int64     `json:"total,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// Title is the name the page gives its profiles, and Name the
	// user's, which an app shows in its place.
	Title string `json:"title,omitempty"`
	Name  string `json:"name,omitempty"`
	// Customer is whose account it is, as a panel says.
	Customer string `json:"customer,omitempty"`
	// Support is where its users are helped (Support-Url), and Announce
	// what the page has to tell them (Announce), as a panel says.
	Support  string `json:"support,omitempty"`
	Announce string `json:"announce,omitempty"`
	// Hours is how often the user asked it to be fetched again: 0 as the
	// page asks, -1 never by itself.
	Hours int `json:"hours,omitempty"`
	// EveryHours is how often the page asks to be fetched again.
	EveryHours float64 `json:"every_h,omitempty"`
	// Icon is the page's picture, by the name subscriptions.icon gives it for, once it
	// was fetched (icons.go).
	Icon string `json:"icon,omitempty"`
}

// RefreshResult is what profiles.refresh did.
type RefreshResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Changed is whether the page gives other profiles than it did.
	Changed bool `json:"changed"`
}

func (s *Server) viewOf(sub store.Subscription) *SubscriptionView {
	if sub.URL == "" {
		return nil
	}
	if !s.Store.HasIcon(sub.Icon) {
		sub.Icon = ""
	}
	return &SubscriptionView{Icon: sub.Icon, URL: sub.URL, Fetched: sub.Fetched, Up: sub.Up, Down: sub.Down, Total: sub.Total, Expires: sub.Expires,
		Title: sub.Title, Name: sub.Name, Customer: sub.Customer, Support: sub.Support, Announce: sub.Announce, Hours: sub.Hours, EveryHours: sub.Every.Hours()}
}

// fetchProfiles fetches a subscription's page: the profiles its links
// hold, each with an ID of its own, and what the page says of the account.
func (s *Server) fetchProfiles(ctx context.Context, url string) ([]config.Profile, store.Subscription, error) {
	f, err := s.fetchPage(ctx, url)
	if err != nil {
		return nil, store.Subscription{}, &Error{Code: CodeInvalid, Message: "the subscription could not be fetched: " + err.Error()}
	}
	var profiles []config.Profile
	var bad error
	for line := range strings.Lines(string(f.Body)) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "novra://") {
			continue
		}
		p, err := config.DecodeLink(line)
		if err != nil {
			bad = err
			continue
		}
		profiles = append(profiles, p)
		if len(profiles) == maxSubscriptionLinks {
			break
		}
	}
	if len(profiles) == 0 {
		msg := "the page gives no Novra link"
		if bad != nil {
			msg = bad.Error()
		}
		return nil, store.Subscription{}, &Error{Code: CodeInvalid, Message: msg}
	}
	sub := store.Subscription{URL: url, Fetched: time.Now()}
	userinfo(f.Header, &sub)
	return eachOnce(profiles), sub, nil
}

// userinfo reads Subscription-Userinfo, Profile-Update-Interval,
// Profile-Title and what else a panel says beside them.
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
	sub.Title = titleOf(h.Get("Profile-Title"))
	sub.Customer = titleOf(h.Get("Novra-Customer"))
	sub.Support = supportOf(h.Get("Support-Url"))
	sub.Announce = announceOf(h.Get("Announce"))
	sub.Icon = iconOf(h.Get("Novra-Icon"))
}

// supportOf reads a Support-Url: an https, http or tg address, or a
// mailto, of at most 300 letters.
func supportOf(v string) string {
	v = strings.TrimSpace(v)
	u, err := neturl.Parse(v)
	if err != nil || len(v) > 300 || strings.ContainsFunc(v, unicode.IsControl) {
		return ""
	}
	switch u.Scheme {
	case "https", "http", "tg":
		if u.Host == "" && u.Opaque == "" {
			return ""
		}
	case "mailto":
	default:
		return ""
	}
	return v
}

// announceOf reads an Announce: plain, or "base64:" and its base64; lines
// kept, at most 500 letters.
func announceOf(v string) string {
	v = strings.TrimSpace(v)
	if rest, ok := strings.CutPrefix(v, "base64:"); ok {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		if err != nil {
			return ""
		}
		v = string(b)
	}
	if !utf8.ValidString(v) {
		return ""
	}
	v = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if r := []rune(v); len(r) > 500 {
		v = string(r[:500])
	}
	return v
}

// titleOf reads a Profile-Title: plain, or "base64:" and its base64, as
// other clients read it; at most 64 letters, without control characters.
func titleOf(v string) string {
	v = strings.TrimSpace(v)
	if rest, ok := strings.CutPrefix(v, "base64:"); ok {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		if err != nil {
			return ""
		}
		v = string(b)
	}
	if !utf8.ValidString(v) {
		return ""
	}
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if r := []rune(v); len(r) > 64 {
		v = string(r[:64])
	}
	return v
}

// importURL stores the profiles a subscription gives, in the places of
// those that came from the same page before.
func (s *Server) importURL(ctx context.Context, p ImportParams) (any, error) {
	profiles, sub, err := s.fetchProfiles(ctx, p.URL)
	if err != nil {
		return nil, err
	}
	if p.ID != "" {
		return s.importAs(profiles[0], sub, p)
	}
	return s.imported(s.takeUp(p.URL, profiles, sub))
}

// importAs stores one of a page's profiles, under the ID asked for.
func (s *Server) importAs(profile config.Profile, sub store.Subscription, p ImportParams) (any, error) {
	defer s.lookForIcons()
	sub.Origin = profile.ID
	profile.ID = p.ID
	if err := s.Store.PutProfile(profile, p.Replace); err != nil {
		return nil, err
	}
	if err := s.Store.PutSubscription(profile.ID, sub); err != nil {
		return nil, err
	}
	return ImportResult{ID: profile.ID, Name: profile.Name, IDs: []string{profile.ID}}, nil
}

// importPage stores the profiles of a link that says which page they are
// from, as if the page had given them, whether or not it can be reached
// now; it is fetched as soon as it can be.
func (s *Server) importPage(l config.PageLink, p ImportParams) (any, error) {
	defer func() {
		select {
		case s.dueNow() <- struct{}{}:
		default:
		}
	}()
	fresh := store.Subscription{URL: l.Page, Title: titleOf(l.Name)}
	if p.ID != "" {
		return s.importAs(l.Profiles[0], fresh, p)
	}
	for _, sub := range s.Store.Subscriptions() {
		if sub.URL == l.Page {
			// What the page said last of the account is still what is known.
			sub.Title = cmp.Or(fresh.Title, sub.Title)
			sub.Fetched = time.Time{}
			fresh = sub
			break
		}
	}
	return s.imported(s.takeUp(l.Page, eachOnce(l.Profiles), fresh))
}

// imported is what is told of the profiles takeUp stored.
func (s *Server) imported(ids []string, _ bool, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	first, err := s.Store.Profile(ids[0])
	if err != nil {
		return nil, err
	}
	return ImportResult{ID: ids[0], Name: first.Name, IDs: ids}, nil
}

// eachOnce gives a page's profiles IDs of their own: those it gives, each
// once.
func eachOnce(profiles []config.Profile) []config.Profile {
	ids := map[string]bool{}
	for i := range profiles {
		base := profiles[i].ID
		for n := 2; ids[profiles[i].ID]; n++ {
			profiles[i].ID = fmt.Sprintf("%s-%d", base, n)
		}
		ids[profiles[i].ID] = true
	}
	return profiles
}

// dueNow is what wakes KeepSubscriptions.
func (s *Server) dueNow() chan struct{} {
	s.dueOnce.Do(func() { s.due = make(chan struct{}, 1) })
	return s.due
}

// takeUp stores what the page at url gives: each profile in the place of
// the one the page gave under the same ID before, or of one added by hand
// that reaches the same servers as the same user, or as a new one. In the
// place of another, the user's choice of ways stays, and so do the old ways
// until a new one connects (store.RenewProfile). Those the page no longer
// gives are taken away. It returns the profiles' IDs, in the page's order,
// and whether any profile is not what it was.
func (s *Server) takeUp(url string, profiles []config.Profile, fresh store.Subscription) ([]string, bool, error) {
	defer s.lookForIcons()
	had := map[string]string{} // the page's ID: the stored one
	hours, name := 0, ""
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL != url {
			continue
		}
		if _, err := s.Store.Profile(id); err != nil {
			continue
		}
		origin := sub.Origin
		if origin == "" {
			origin = id // kept before pages gave several
		}
		had[origin] = id
		if sub.Hours != 0 {
			hours = sub.Hours
		}
		if sub.Name != "" {
			name = sub.Name
		}
	}
	// A page kept before origins were, whose one profile was stored under
	// another ID: its first profile takes that one's place.
	if len(had) == 1 {
		for origin, id := range had {
			if !slices.ContainsFunc(profiles, func(p config.Profile) bool { return p.ID == origin }) && s.Store.Subscriptions()[id].Origin == "" {
				delete(had, origin)
				had[profiles[0].ID] = id
			}
		}
	}
	if err := s.adopt(had, profiles); err != nil {
		return nil, false, err
	}
	changed := false
	var ids []string
	kept := map[string]bool{}
	for _, profile := range profiles {
		origin := profile.ID
		if id, ok := had[origin]; ok {
			_, other, err := s.Store.RenewProfile(id, profile.Name, config.Renewal{Ways: profile.Chains})
			if err != nil {
				return nil, false, err
			}
			profile.ID = id
			changed = changed || other
		} else {
			id, err := s.Store.FreeID(origin)
			if err != nil {
				return nil, false, err
			}
			profile.ID = id
			if err := s.Store.PutProfile(profile, false); err != nil {
				return nil, false, err
			}
			changed = true
		}
		sub := fresh
		sub.Origin, sub.Hours, sub.Name = origin, hours, name
		if err := s.Store.PutSubscription(profile.ID, sub); err != nil {
			return nil, false, err
		}
		ids = append(ids, profile.ID)
		kept[profile.ID] = true
	}
	for _, id := range had {
		if !kept[id] {
			if err := s.Store.DeleteProfile(id); err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, false, err
			}
			changed = true
		}
	}
	return ids, changed, nil
}

// adopt adds to had, for each of a page's profiles that is not there, the
// profile added by hand that reaches the same servers as the same user, if
// there is one: it is the same, and from now on the page's.
func (s *Server) adopt(had map[string]string, profiles []config.Profile) error {
	if !slices.ContainsFunc(profiles, func(p config.Profile) bool { return had[p.ID] == "" }) {
		return nil
	}
	all, err := s.Store.Profiles()
	if err != nil {
		return err
	}
	subs := s.Store.Subscriptions()
	taken := map[string]bool{}
	for _, p := range profiles {
		peers := peersOf(p)
		if had[p.ID] != "" || peers == nil {
			continue
		}
		for _, hand := range all {
			if _, ok := subs[hand.ID]; !ok && !taken[hand.ID] && maps.Equal(peersOf(hand), peers) {
				had[p.ID], taken[hand.ID] = hand.ID, true
				break
			}
		}
	}
	return nil
}

// peersOf are the servers a profile's ways reach, each with the user it
// reaches it as (config.Chain.Peer); nil where a way reaches none.
func peersOf(p config.Profile) map[string]bool {
	peers := map[string]bool{}
	for _, c := range p.Chains {
		peer := c.Peer()
		if peer == "" {
			return nil
		}
		peers[peer] = true
	}
	return peers
}

// refresh fetches the page a profile came from again, and takes up what
// it gives (takeUp).
func (s *Server) refresh(ctx context.Context, id string) (RefreshResult, error) {
	sub, ok := s.Store.Subscriptions()[id]
	if !ok {
		return RefreshResult{}, &Error{Code: CodeInvalid, Message: "the profile has no subscription"}
	}
	if _, err := s.Store.Profile(id); err != nil {
		return RefreshResult{}, err
	}
	profiles, fresh, err := s.fetchProfiles(ctx, sub.URL)
	if err != nil {
		return RefreshResult{}, err
	}
	ids, changed, err := s.takeUp(sub.URL, profiles, fresh)
	if err != nil {
		return RefreshResult{}, err
	}
	if !slices.Contains(ids, id) {
		id = ids[0]
	}
	p, err := s.Store.Profile(id)
	if err != nil {
		return RefreshResult{}, err
	}
	return RefreshResult{ID: id, Name: p.Name, Changed: changed}, nil
}

// setSubscription keeps what the user asks of the page at URL, for every
// profile it gave: how often it is fetched again, the name its profiles
// are shown under, and where it is.
func (s *Server) setSubscription(ctx context.Context, p SubscriptionParams) (any, error) {
	if p.Hours != nil && (*p.Hours < -1 || *p.Hours > maxHours) {
		return nil, &Error{Code: CodeInvalid, Message: fmt.Sprintf("hours: want -1 (never), 0 (as the page asks) or 1 to %d", maxHours)}
	}
	name := ""
	if p.Name != nil {
		name = titleOf(*p.Name)
		if name != strings.TrimSpace(*p.Name) {
			return nil, &Error{Code: CodeInvalid, Message: "name: at most 64 letters on one line"}
		}
	}
	subs := map[string]store.Subscription{}
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL == p.URL {
			subs[id] = sub
		}
	}
	if len(subs) == 0 {
		return nil, &Error{Code: CodeNotFound, Message: "no profile came from that page"}
	}
	for id, sub := range subs {
		if p.Hours != nil {
			sub.Hours = *p.Hours
		}
		if p.Name != nil {
			sub.Name = name
		}
		if err := s.Store.PutSubscription(id, sub); err != nil {
			return nil, err
		}
	}
	if p.NewURL == "" || p.NewURL == p.URL {
		return nil, nil
	}
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL == p.NewURL {
			if _, err := s.Store.Profile(id); err == nil {
				return nil, &Error{Code: CodeExists, Message: "profiles from that page are kept already"}
			}
		}
	}
	// Nothing changes unless the new page gives profiles.
	profiles, fresh, err := s.fetchProfiles(ctx, p.NewURL)
	if err != nil {
		return nil, err
	}
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL == p.URL {
			sub.URL = p.NewURL
			if err := s.Store.PutSubscription(id, sub); err != nil {
				return nil, err
			}
		}
	}
	return s.imported(s.takeUp(p.NewURL, profiles, fresh))
}

// deleteSubscription takes away every profile the page at URL gave.
func (s *Server) deleteSubscription(p SubscriptionURLParams) error {
	defer s.lookForIcons()
	found := false
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL != p.URL {
			continue
		}
		found = true
		if err := s.Store.DeleteProfile(id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	if !found {
		return &Error{Code: CodeNotFound, Message: "no profile came from that page"}
	}
	return nil
}

// dueEvery is how long after it was fetched a subscription is due again;
// 0, never by itself.
func dueEvery(sub store.Subscription) time.Duration {
	switch {
	case sub.Hours < 0:
		return 0
	case sub.Hours > 0:
		return time.Duration(sub.Hours) * time.Hour
	}
	every := sub.Every
	if every <= 0 {
		every = subscriptionEvery
	}
	return max(every, subscriptionLeast)
}

// KeepSubscriptions fetches every page again when it is due, and their
// pictures (keepIcons), until ctx is done. A profile changed while
// connected over it is taken the next time it connects.
func (s *Server) KeepSubscriptions(ctx context.Context) {
	var icons sync.WaitGroup
	icons.Go(func() { s.keepIcons(ctx) })
	defer icons.Wait()
	for {
		done := map[string]bool{}
		for id, sub := range s.Store.Subscriptions() {
			if done[sub.URL] {
				continue
			}
			done[sub.URL] = true
			every := dueEvery(sub)
			if every == 0 || time.Since(sub.Fetched) < every {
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
			default:
				if r.Changed {
					s.logger().Info("a subscription gave new links", "profile", id)
				}
				// What it says of the account is new, if nothing else is.
				if s.Engine != nil {
					s.Engine.TellProfile(r.ID)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-s.dueNow():
		case <-time.After(subscriptionsLook):
		}
	}
}

// fetchPage gets a subscription's page through the engine, or, where there is
// none, as one would directly that knows what the store does.
func (s *Server) fetchPage(ctx context.Context, url string) (engine.Fetched, error) {
	eng, of := s.fetcher(url)
	return eng.FetchPage(ctx, url, "text/plain", s.agent(), of)
}

// fetch gets a page through the engine, or directly where there is none.
func (s *Server) fetch(ctx context.Context, url, accept string) (engine.Fetched, error) {
	if s.Engine != nil {
		return s.Engine.FetchAsAgent(ctx, url, accept, s.agent())
	}
	return engine.FetchDirectAgent(ctx, url, accept, s.agent())
}

// agent is what it calls itself to pages: what the settings say, if anything.
func (s *Server) agent() string {
	if settings, err := s.Store.Settings(); err == nil && settings.Subscriptions.UserAgent != "" {
		return settings.Subscriptions.UserAgent
	}
	return s.Agent
}

// ping pings the profiles asked for, or every one.
func (s *Server) ping(ctx context.Context, p PingParams) ([]engine.PingResult, error) {
	var profiles []config.Profile
	if len(p.IDs) == 0 {
		all, err := s.Store.Profiles()
		if err != nil {
			return nil, err
		}
		profiles = all
	} else {
		for _, id := range p.IDs {
			profile, err := s.Store.Profile(id)
			if err != nil {
				return nil, err
			}
			profiles = append(profiles, profile)
		}
	}
	if len(p.Only) > 0 {
		if !p.Ways || len(p.IDs) != 1 {
			return nil, &Error{Code: CodeInvalid, Message: "only: for the ways of one profile, with ways"}
		}
		chains := slices.Clone(profiles[0].Chains)
		for i := range chains {
			chains[i].Off = true
		}
		for _, i := range p.Only {
			if i < 0 || i >= len(chains) {
				return nil, &Error{Code: CodeInvalid, Message: fmt.Sprintf("only: the profile has no way %d", i)}
			}
			chains[i].Off = false
		}
		profiles[0].Chains = chains
	}
	r, err := s.Engine.Ping(ctx, profiles, engine.PingOptions{URL: p.URL, Timeout: time.Duration(p.TimeoutMS) * time.Millisecond, Parallel: p.Parallel, Ways: p.Ways, Forms: p.Forms})
	if errors.Is(err, engine.ErrPingOptions) {
		return nil, &Error{Code: CodeInvalid, Message: err.Error()}
	}
	return r, err
}
