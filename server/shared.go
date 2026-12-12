// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// A user a panel keeps on several servers has one quota and one number of
// devices for all of them, which no server can see alone. The panel tells
// each server, in one request for all its users, what each used on the
// others and the devices of theirs connected there: the account a user's
// client asks for then says what they used on every server together, and
// their devices are counted on every server together. A device past the
// number is cut. What a panel said is kept in memory, and forgotten when
// it is not said again in time: a server whose panel has gone counts its
// own alone again.

// Shared is what a panel says of a user's use on the other servers.
type Shared struct {
	// UsedElsewhere is what they moved on the other servers, in bytes.
	UsedElsewhere int64 `json:"used_elsewhere"`
	// Quota is their quota on every server together; 0, none.
	Quota int64 `json:"quota"`
	// DevicesElsewhere are the devices of theirs connected to the other
	// servers that count, by their short names (Online.Device).
	DevicesElsewhere []string `json:"devices_elsewhere,omitempty"`
}

// SharedView is a user's Shared, as the API shows it, with until when it
// is kept.
type SharedView struct {
	Shared
	Until time.Time `json:"until"`
}

// SharedRequest is what a panel says of every user it keeps here: those
// it does not name have nothing kept.
type SharedRequest struct {
	// TTL is how many seconds it is kept: 180 if 0.
	TTL   int               `json:"ttl_s,omitempty"`
	Users map[string]Shared `json:"users"`
}

// SharedResult says what became of a SharedRequest.
type SharedResult struct {
	Users int `json:"users"`
	// Unknown are the names of users the server does not have.
	Unknown []string `json:"unknown,omitempty"`
	// Cut are the devices cut because the user had more connected on
	// every server together than they may.
	Cut []CutDevice `json:"cut,omitempty"`
}

// CutDevice is a device cut, of a user.
type CutDevice struct {
	User   string `json:"user"`
	Device string `json:"device"`
}

const (
	defaultSharedTTL = 180
	maxSharedTTL     = 3600
	maxSharedDevices = 256
)

// shortName is a device's short name, as Online.Device gives it.
var shortName = regexp.MustCompile(`^[0-9a-f]{8}$`)

func (req SharedRequest) check() error {
	if req.TTL < 0 || req.TTL > maxSharedTTL {
		return badRequest("ttl_s is from 30 to %d seconds", maxSharedTTL)
	}
	for name, sh := range req.Users {
		if sh.UsedElsewhere < 0 || sh.Quota < 0 {
			return badRequest("%s: used_elsewhere and quota are not below 0", name)
		}
		if len(sh.DevicesElsewhere) > maxSharedDevices {
			return badRequest("%s: more than %d devices elsewhere", name, maxSharedDevices)
		}
		for _, d := range sh.DevicesElsewhere {
			if !shortName.MatchString(d) {
				return badRequest("%s: %q is not a device's short name", name, d)
			}
		}
	}
	return nil
}

// sharedOf returns what a panel said of a's use elsewhere, if it holds
// still. Called with b.mu held.
func (a *account) sharedOf(now time.Time) (Shared, bool) {
	if a.shared == nil || !now.Before(a.sharedUntil) {
		return Shared{}, false
	}
	return *a.shared, true
}

// setShared keeps what a panel said of its users, forgets what it said
// before of the others, and cuts the devices of a user past their number
// on every server together: the newest first, of those connected here.
func (b *book) setShared(req SharedRequest) SharedResult {
	ttl := req.TTL
	if ttl == 0 {
		ttl = defaultSharedTTL
	}
	ttl = max(ttl, 30)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	until := now.Add(time.Duration(ttl) * time.Second)
	var res SharedResult
	for name, a := range b.byName {
		sh, named := req.Users[name]
		if !named || name == KeylessName {
			a.shared = nil
			continue
		}
		sh.DevicesElsewhere = slices.Compact(slices.Sorted(slices.Values(sh.DevicesElsewhere)))
		a.shared, a.sharedUntil = &sh, until
		res.Users++
		for _, d := range a.overDevices(now) {
			res.Cut = append(res.Cut, CutDevice{User: name, Device: d})
		}
	}
	for name := range req.Users {
		if b.byName[name] == nil {
			res.Unknown = append(res.Unknown, name)
		}
	}
	slices.Sort(res.Unknown)
	return res
}

// overDevices cuts the devices of a connected here that are past its
// number on every server together, the newest first, and returns their
// short names. Called with b.mu held.
func (a *account) overDevices(now time.Time) []string {
	sh, ok := a.sharedOf(now)
	if !ok || a.devices <= 0 {
		return nil
	}
	elsewhere := map[string]bool{}
	for _, d := range sh.DevicesElsewhere {
		elsewhere[d] = true
	}
	type here struct {
		name     string
		since    time.Time
		sessions []*live
	}
	byName := map[string]*here{}
	var mine []*here // devices here that are not also elsewhere
	for l := range a.sessions {
		if !l.here(now) {
			continue
		}
		name := l.shortName()
		h := byName[name]
		if h == nil {
			h = &here{name: name, since: l.since}
			byName[name] = h
			if !elsewhere[name] {
				mine = append(mine, h)
			}
		}
		if l.since.Before(h.since) {
			h.since = l.since
		}
		h.sessions = append(h.sessions, l)
	}
	over := len(elsewhere) + len(mine) - a.devices
	if over <= 0 {
		return nil
	}
	// The newest go.
	slices.SortFunc(mine, func(x, y *here) int { return y.since.Compare(x.since) })
	var cut []string
	for _, h := range mine[:min(over, len(mine))] {
		for _, l := range h.sessions {
			l.end()
		}
		cut = append(cut, h.name)
	}
	return cut
}

// shortName is the short name of the session's device, as Online gives
// it: one of its own where the device is not known.
func (l *live) shortName() string {
	if l.device == "" {
		return shortDevice(fmt.Sprintf("s:%p", l))
	}
	return shortDevice(l.device)
}

// SetShared keeps what a panel says of its users' use on its other
// servers.
func (s *Server) SetShared(req SharedRequest) (SharedResult, error) {
	if err := req.check(); err != nil {
		return SharedResult{}, err
	}
	res := s.book.setShared(req)
	for _, c := range res.Cut {
		s.log.Info("a device was cut: the user has more connected on every server together than they may", "user", c.User, "device", c.Device)
	}
	return res, nil
}

// shared returns what is kept of each user's use elsewhere.
func (b *book) shared() map[string]SharedView {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	out := map[string]SharedView{}
	for name, a := range b.byName {
		if sh, ok := a.sharedOf(now); ok {
			out[name] = SharedView{Shared: sh, Until: a.sharedUntil}
		}
	}
	return out
}

func (s *Server) apiShared(w http.ResponseWriter, r *http.Request) {
	var req SharedRequest
	if err := decode(r, &req); err != nil {
		reply(w, nil, err)
		return
	}
	res, err := s.SetShared(req)
	reply(w, res, err)
}
