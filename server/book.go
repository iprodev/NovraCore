// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
)

// book keeps the users of a server: who may come in, what each has used,
// and the sessions each has open, to end them when the user may no longer
// be in.
type book struct {
	now func() time.Time

	mu      sync.Mutex
	byKey   map[[noise.KeySize]byte]*account
	byName  map[string]*account
	keyless bool
	gone    map[string]counts // what users who were removed had used, until saved
	changed atomic.Bool       // counts changed since the last save
	// onUsedUp, if set, is told when a user's sessions are ended because
	// their quota is used up.
	onUsedUp func(name string)
	// clients are the addresses they come from.
	clients clientPlaces
	// given are the rules of state.rulesGiven.
	given rulesGiven
}

// account is one user's, or the keyless clients', part of the book.
type account struct {
	name     string
	public   [noise.KeySize]byte
	quota    atomic.Int64
	expires  time.Time
	disabled bool
	devices  int // how many devices at once; any number if 0
	hide     []string
	blocked  []string // short names of devices turned away
	// last is when one of its devices was last connected (but now).
	last time.Time

	up, down atomic.Int64
	sessions map[*live]struct{}

	// shared is what a panel said of the user's use on its other
	// servers, kept until sharedUntil (shared.go).
	shared      *Shared
	sharedUntil time.Time
}

// live is one open session. Its other fields are under book.mu.
type live struct {
	cut     chan struct{}
	once    sync.Once
	account *account
	// reports is how many reports its client has sent, less those there
	// has been time for since (reporter), and reported when it last asked.
	reports  float64
	reported time.Time

	// device names the client's device: the name it gave, else where
	// it came from.
	device string
	since  time.Time
	// ways are the ways that carry it now; seen, when the last of them
	// went, or when it began.
	ways map[*wayAt]struct{}
	seen time.Time
}

// wayAt is a way that carries a session, since when.
type wayAt struct {
	session.Way
	since time.Time
}

// stillHere is how long a session whose ways are gone still counts as its
// device's: its client is most likely finding another way.
const stillHere = 30 * time.Second

// here reports whether the session's device counts as connected.
func (l *live) here(now time.Time) bool {
	return len(l.ways) > 0 || now.Sub(l.seen) < stillHere
}

// deviceOf names a client's device for counting: the name it gave, or
// else the address it came from, or else nothing that matches another.
func deviceOf(h session.Hello) string {
	if h.Device != "" {
		return "d:" + h.Device
	}
	if host, _, err := net.SplitHostPort(h.From); err == nil && host != "" {
		return "a:" + host
	}
	return ""
}

func (l *live) end() { l.once.Do(func() { close(l.cut) }) }

// counts are what a user has used.
type counts struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func newBook(now func() time.Time) *book {
	if now == nil {
		now = time.Now
	}
	return &book{now: now, clients: clientPlaces{now: now}, byKey: map[[noise.KeySize]byte]*account{}, byName: map[string]*account{}, gone: map[string]counts{}}
}

// set makes the book's users those of f, keeping what each has used, and
// ends the sessions of those who may no longer be in.
func (b *book) set(users []User, keyless bool) error {
	type entry struct {
		u       User
		public  [noise.KeySize]byte
		expires time.Time
	}
	entries := make([]entry, len(users))
	for i, u := range users {
		pub, err := publicKeyOf(u.Key)
		if err != nil {
			return err
		}
		exp, err := ParseExpires(u.Expires)
		if err != nil {
			return err
		}
		entries[i] = entry{u, pub, exp}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	byName := make(map[string]*account, len(entries)+1)
	byKey := make(map[[noise.KeySize]byte]*account, len(entries))
	for _, e := range entries {
		a := b.byName[e.u.Name]
		if a == nil {
			a = &account{name: e.u.Name, sessions: map[*live]struct{}{}}
			if c, ok := b.gone[e.u.Name]; ok {
				a.up.Store(c.Up)
				a.down.Store(c.Down)
				delete(b.gone, e.u.Name)
			}
		} else if a.public != e.public {
			a.cutAll() // the user's key changed: the old one is out
		}
		a.public = e.public
		a.quota.Store(int64(e.u.Quota))
		a.expires = e.expires
		a.disabled = e.u.Disabled
		a.devices = e.u.Devices
		a.hide = slices.Clone(e.u.Hide)
		a.blocked = slices.Clone(e.u.Blocked)
		for l := range a.sessions {
			if l.device != "" && slices.Contains(a.blocked, shortDevice(l.device)) {
				l.end()
			}
		}
		byName[a.name] = a
		byKey[a.public] = a
	}
	kl := b.byName[KeylessName]
	if kl == nil {
		kl = &account{name: KeylessName, sessions: map[*live]struct{}{}}
		if c, ok := b.gone[KeylessName]; ok {
			kl.up.Store(c.Up)
			kl.down.Store(c.Down)
			delete(b.gone, KeylessName)
		}
	}
	byName[KeylessName] = kl
	b.keyless = keyless
	if !keyless {
		kl.cutAll()
	}
	for name, a := range b.byName {
		if byName[name] == nil {
			a.cutAll()
			b.gone[name] = counts{a.up.Load(), a.down.Load()}
			b.changed.Store(true)
		}
	}
	b.byName, b.byKey = byName, byKey
	now := b.now()
	for _, a := range byName {
		if a.refusal(now) != noise.Admitted {
			a.cutAll()
		}
	}
	return nil
}

// refusal says whether the account may be in now. Called with b.mu held.
func (a *account) refusal(now time.Time) noise.Refusal {
	switch {
	case a.disabled:
		return noise.Disabled
	case !a.expires.IsZero() && !now.Before(a.expires):
		return noise.Expired
	case a.overQuota():
		return noise.UsedUp
	}
	return noise.Admitted
}

func (a *account) overQuota() bool {
	q := a.quota.Load()
	return q > 0 && a.up.Load()+a.down.Load() >= q
}

func (a *account) cutAll() {
	for l := range a.sessions {
		l.end()
	}
}

// gate is the session.Gate of the server.
func (b *book) gate(user []byte, hello session.Hello) (*session.Pass, noise.Refusal, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var a *account
	if user == nil {
		if !b.keyless {
			return nil, 0, false
		}
		a = b.byName[KeylessName]
	} else {
		if len(user) != noise.KeySize {
			return nil, 0, false
		}
		a = b.byKey[[noise.KeySize]byte(user)]
		if a == nil {
			return nil, 0, false
		}
	}
	now := b.now()
	if r := a.refusal(now); r != noise.Admitted {
		return nil, r, true
	}
	device := deviceOf(hello)
	if device != "" && slices.Contains(a.blocked, shortDevice(device)) {
		return nil, noise.DeviceBlocked, true
	}
	if a.devices > 0 && !a.mayCome(device, now) {
		return nil, noise.TooManyDevices, true
	}
	l := &live{cut: make(chan struct{}), account: a, device: device, since: now, seen: now, ways: map[*wayAt]struct{}{}}
	a.sessions[l] = struct{}{}
	return &session.Pass{
		Count: func(in, out int) { b.count(a, in, out) },
		Cut:   l.cut,
		Done: func() {
			b.mu.Lock()
			delete(a.sessions, l)
			b.mu.Unlock()
		},
		Attach: func(w session.Way) func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			at := &wayAt{Way: w, since: b.now()}
			l.ways[at] = struct{}{}
			gone := b.clients.came(w.From)
			return func() {
				gone()
				b.mu.Lock()
				defer b.mu.Unlock()
				delete(l.ways, at)
				l.seen = b.now()
				a.last = l.seen
				b.changed.Store(true)
			}
		},
		Value: l,
	}, noise.Admitted, true
}

// mayCome reports whether a client on device may come in: its device is
// connected already, or fewer devices than the user may have are.
// Called with b.mu held.
func (a *account) mayCome(device string, now time.Time) bool {
	devices := map[string]bool{}
	others := 0 // sessions whose device is not known: one each
	for l := range a.sessions {
		if !l.here(now) {
			continue
		}
		if l.device == "" {
			others++
			continue
		}
		if device != "" && l.device == device {
			return true
		}
		devices[shortDevice(l.device)] = true
	}
	// The devices connected to the user's other servers count too (a
	// panel's word, shared.go); one of them is the same device.
	if sh, ok := a.sharedOf(now); ok {
		for _, d := range sh.DevicesElsewhere {
			devices[d] = true
		}
		if device != "" && devices[shortDevice(device)] {
			return true
		}
	}
	return len(devices)+others < a.devices
}

// Online is one of a user's devices that is connected: over which ways,
// from where, since when.
type Online struct {
	// Device is a short name for the device, the same for as long as it
	// connects the same way: for telling devices apart.
	Device string `json:"device"`
	// Ways are the kinds of way that carry its sessions now.
	Ways []string `json:"ways"`
	// From are the addresses it comes from, without ports.
	From  []string  `json:"from,omitempty"`
	Since time.Time `json:"since"`
}

// online returns the devices of each user that are connected.
func (b *book) online() map[string][]Online {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string][]Online{}
	for name, a := range b.byName {
		byDevice := map[string]*Online{}
		var list []*Online
		for l := range a.sessions {
			if len(l.ways) == 0 {
				continue
			}
			key := l.device
			if key == "" {
				key = fmt.Sprintf("s:%p", l)
			}
			o := byDevice[key]
			if o == nil {
				o = &Online{Device: shortDevice(key), Since: l.since}
				byDevice[key] = o
				list = append(list, o)
			}
			if l.since.Before(o.Since) {
				o.Since = l.since
			}
			for w := range l.ways {
				if !slices.Contains(o.Ways, w.Kind) && w.Kind != "" {
					o.Ways = append(o.Ways, w.Kind)
				}
				if host, _, err := net.SplitHostPort(w.From); err == nil && host != "" && !slices.Contains(o.From, host) {
					o.From = append(o.From, host)
				}
			}
		}
		for _, o := range list {
			slices.Sort(o.Ways)
			slices.Sort(o.From)
			out[name] = append(out[name], *o)
		}
		slices.SortFunc(out[name], func(x, y Online) int {
			if c := x.Since.Compare(y.Since); c != 0 {
				return c
			}
			return strings.Compare(x.Device, y.Device)
		})
	}
	return out
}

// shortDevice is a short, stable name for a device's key.
func shortDevice(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:4])
}

// count adds what a session carried to its account and cuts the account's
// sessions when its quota is used up.
func (b *book) count(a *account, in, out int) {
	if in > 0 {
		a.up.Add(int64(in))
	}
	if out > 0 {
		a.down.Add(int64(out))
	}
	b.changed.Store(true)
	if a.overQuota() {
		b.mu.Lock()
		cut := len(a.sessions) > 0
		a.cutAll()
		b.mu.Unlock()
		if cut && b.onUsedUp != nil {
			b.onUsedUp(a.name)
		}
	}
}

// expire ends the sessions of users whose time has run out.
func (b *book) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for _, a := range b.byName {
		if len(a.sessions) > 0 && a.refusal(now) != noise.Admitted {
			a.cutAll()
		}
	}
}

// Usage is what a user has used, and how many sessions they have open.
type Usage struct {
	Up       int64 `json:"up"`
	Down     int64 `json:"down"`
	Sessions int   `json:"sessions"`
}

// usage returns every account's usage, the keyless clients' included.
func (b *book) usage() map[string]Usage {
	b.mu.Lock()
	defer b.mu.Unlock()
	u := make(map[string]Usage, len(b.byName))
	for name, a := range b.byName {
		u[name] = Usage{Up: a.up.Load(), Down: a.down.Load(), Sessions: len(a.sessions)}
	}
	return u
}

// reset sets what a user has used back to nothing.
func (b *book) reset(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.byName[name]
	if a == nil {
		return false
	}
	a.up.Store(0)
	a.down.Store(0)
	b.changed.Store(true)
	return true
}

// accountOf returns what a session's user is told of their own account.
func (b *book) accountOf(p *session.Pass) (relay.Account, bool) {
	l, ok := p.Value.(*live)
	if !ok || l.account.name == KeylessName {
		return relay.Account{}, false
	}
	a := l.account
	b.mu.Lock()
	defer b.mu.Unlock()
	acc := relay.Account{
		Name: a.name, Up: a.up.Load(), Down: a.down.Load(),
		Quota: a.quota.Load(), Expires: a.expires,
	}
	// A user on several servers is told what they used on all of them,
	// of their quota on all of them, where a panel said so.
	if sh, ok := a.sharedOf(b.now()); ok {
		acc.Down += sh.UsedElsewhere
		acc.Quota = sh.Quota
	}
	// What the user's app is not to show, it is not told.
	if slices.Contains(a.hide, relay.HideVolume) {
		acc.Up, acc.Down, acc.Quota = 0, 0, 0
	}
	if slices.Contains(a.hide, relay.HideDays) {
		acc.Expires = time.Time{}
	}
	acc.Hide = slices.Clone(a.hide)
	return acc, true
}

// A session's client may send reportsAtOnce reports, and one more every
// reportsEvery from then: what it tries while connected it tells too.
const (
	reportsAtOnce = 3
	reportsEvery  = 4 * time.Minute
)

// reporter returns who sent a report in a session, and the address it
// came from; false for a session that has sent as many as it may.
func (b *book) reporter(p *session.Pass) (user string, from netip.Addr, ok bool) {
	l, isLive := p.Value.(*live)
	if !isLive {
		return "", netip.Addr{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	l.reports = max(0, l.reports-now.Sub(l.reported).Seconds()/reportsEvery.Seconds())
	l.reported = now
	if l.reports > reportsAtOnce-1 {
		return "", netip.Addr{}, false
	}
	l.reports++
	if l.account.name != KeylessName {
		user = l.account.name
	}
	return user, l.from(), true
}

// fromOf returns the address a session's client comes from, where a way
// of it says.
func (b *book) fromOf(p *session.Pass) netip.Addr {
	l, isLive := p.Value.(*live)
	if !isLive {
		return netip.Addr{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return l.from()
}

// from is the address one of the session's ways comes from. Called with
// b.mu held.
func (l *live) from() netip.Addr {
	for w := range l.ways {
		if ap, err := netip.ParseAddrPort(w.From); err == nil {
			return ap.Addr()
		}
	}
	return netip.Addr{}
}

// state is what the state file holds.
type state struct {
	Saved time.Time         `json:"saved"`
	Users map[string]counts `json:"users"`
	// Last is when each user was last connected.
	Last map[string]time.Time `json:"last,omitempty"`
	rulesGiven
}

// rulesGiven says which of the rules that a routing begins with this one was given, or had,
// once (Server.giveRules): the one that blocks BitTorrent, and the one that blocks what is
// not on the internet.
type rulesGiven struct {
	Torrents bool `json:"torrents_rule,omitempty"`
	Local    bool `json:"local_rule,omitempty"`
}

// givenRules is state.rulesGiven, and keepRules sets it.
func (b *book) givenRules() rulesGiven {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.given
}

func (b *book) keepRules(given rulesGiven) {
	b.mu.Lock()
	b.given = given
	b.mu.Unlock()
	b.changed.Store(true)
}

// lastOnline is when one of the user's devices was last connected: now,
// while one is; zero if never, as far as this server knows.
func (b *book) lastOnline(name string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.byName[name]
	if a == nil {
		return time.Time{}
	}
	for l := range a.sessions {
		if len(l.ways) > 0 {
			return b.now().UTC()
		}
	}
	return a.last
}

// load reads what users had used from the state file. A file that is not
// there is a server that has counted nothing yet.
func (b *book) load(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.given = st.rulesGiven
	for name, c := range st.Users {
		if a := b.byName[name]; a != nil {
			a.up.Store(c.Up)
			a.down.Store(c.Down)
		} else {
			b.gone[name] = c
		}
	}
	for name, t := range st.Last {
		if a := b.byName[name]; a != nil && t.After(a.last) {
			a.last = t
		}
	}
	return nil
}

// save writes what users have used to the state file, if anything changed
// since it was last written. Users who were removed are left out.
func (b *book) save(path string) error {
	if !b.changed.Swap(false) {
		return nil
	}
	b.mu.Lock()
	st := state{Saved: b.now().UTC(), Users: make(map[string]counts, len(b.byName)), Last: map[string]time.Time{}, rulesGiven: b.given}
	for name, a := range b.byName {
		if up, down := a.up.Load(), a.down.Load(); up != 0 || down != 0 {
			st.Users[name] = counts{up, down}
		}
		if !a.last.IsZero() {
			st.Last[name] = a.last.UTC()
		}
	}
	clear(b.gone)
	b.mu.Unlock()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		b.changed.Store(true)
		return err
	}
	if err := writeAtomic(path, append(data, '\n'), 0o600); err != nil {
		b.changed.Store(true)
		return err
	}
	return nil
}
