// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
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
}

// account is one user's, or the keyless clients', part of the book.
type account struct {
	name     string
	public   [noise.KeySize]byte
	quota    atomic.Int64
	expires  time.Time
	disabled bool

	up, down atomic.Int64
	sessions map[*live]struct{}
}

// live is one open session.
type live struct {
	cut  chan struct{}
	once sync.Once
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
	return &book{now: now, byKey: map[[noise.KeySize]byte]*account{}, byName: map[string]*account{}, gone: map[string]counts{}}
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
		k, err := noise.ParseKey(u.Key)
		if err != nil {
			return err
		}
		pub, err := noise.PublicKey(k)
		if err != nil {
			return err
		}
		exp, err := ParseExpires(u.Expires)
		if err != nil {
			return err
		}
		entries[i] = entry{u, [noise.KeySize]byte(pub), exp}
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
func (b *book) gate(user []byte) (*session.Pass, noise.Refusal, bool) {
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
	if r := a.refusal(b.now()); r != noise.Admitted {
		return nil, r, true
	}
	l := &live{cut: make(chan struct{})}
	a.sessions[l] = struct{}{}
	return &session.Pass{
		Count: func(in, out int) { b.count(a, in, out) },
		Cut:   l.cut,
		Done: func() {
			b.mu.Lock()
			delete(a.sessions, l)
			b.mu.Unlock()
		},
		Value: a,
	}, noise.Admitted, true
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
	a, ok := p.Value.(*account)
	if !ok || a.name == KeylessName {
		return relay.Account{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return relay.Account{
		Name: a.name, Up: a.up.Load(), Down: a.down.Load(),
		Quota: a.quota.Load(), Expires: a.expires,
	}, true
}

// state is what the state file holds.
type state struct {
	Saved time.Time         `json:"saved"`
	Users map[string]counts `json:"users"`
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
	for name, c := range st.Users {
		if a := b.byName[name]; a != nil {
			a.up.Store(c.Up)
			a.down.Store(c.Down)
		} else {
			b.gone[name] = c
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
	st := state{Saved: b.now().UTC(), Users: make(map[string]counts, len(b.byName))}
	for name, a := range b.byName {
		if up, down := a.up.Load(), a.down.Load(); up != 0 || down != 0 {
			st.Users[name] = counts{up, down}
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
