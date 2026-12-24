// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// A chain that did well on a network, and was lost, is the one to try first
// again there: one that carried wellCarried as the one in use, or lasted
// wellLived. Where another did better within lastFor, lasting longer, that goes
// before it. One lost sooner, having carried less, goes after the others
// (session.lost). As the network may be back only a little later, it has another
// turn after the others, where one lost was tried till now; and how it did
// before says nothing once another connects where it does not, or has not in the
// time that other had to wait for it.
const wellCarried = 1_000_000

var wellLived = 30 * time.Second

// stood is how a chain did as the one in use: for how long a word came on it,
// how much it brought and took, and when it ended.
type stood struct {
	lived   time.Duration
	carried uint64
	at      time.Time
}

func (s stood) well() bool {
	return s.lived >= knob(&wellLived) || s.carried >= wellCarried
}

// stoodOf is how the chain in use did until now.
func (e *Engine) stoodOf(s *session, now time.Time) stood {
	until := now
	if heard := heardOf(s.chain); !heard.IsZero() && heard.Before(until) {
		until = heard
	}
	return stood{lived: max(until.Sub(s.since), 0), carried: e.out.moved() - s.movedBefore, at: now}
}

// didWell notes that c did well on network, as how says.
func (st *steady) didWell(network string, c config.Chain, how stood) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.net(network).chain(c.Digest()).stood = how
}

// notWell forgets that c did well on network.
func (st *steady) notWell(network string, c config.Chain) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if ns := st.nets[network]; ns != nil {
		if ch := ns.chains[c.Digest()]; ch != nil {
			ch.stood = stood{}
		}
	}
}

// didWellUntil reports whether c did well on network until about now.
func (st *steady) didWellUntil(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns := st.nets[network]
	if ns == nil {
		return false
	}
	ch := ns.chains[c.Digest()]
	return ch != nil && !ch.stood.at.IsZero() && now.Sub(ch.stood.at) < time.Minute
}

// lostLast notes whether the last connection there was on network was lost.
func (st *steady) lostLast(network string, lost bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.net(network).lost = lost
}

// thoseThatDidWell are, of tries, the chains to try first on network now that
// the last connection there was lost: those that did well there within lastFor,
// the one that lasted longest before the others. None over DNS.
func (st *steady) thoseThatDidWell(network string, chains []config.Chain, tries []int, now time.Time) []int {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns := st.nets[network]
	if ns == nil || !ns.lost {
		return nil
	}
	how := map[int]stood{}
	var well []int
	for _, i := range tries {
		if i < 0 || i >= len(chains) || chains[i].OverDNS() {
			continue
		}
		if ch := ns.chains[chains[i].Digest()]; ch != nil && !ch.stood.at.IsZero() && now.Sub(ch.stood.at) < lastFor {
			well = append(well, i)
			how[i] = ch.stood
		}
	}
	slices.SortStableFunc(well, func(a, b int) int {
		return cmp.Or(cmp.Compare(how[b].lived, how[a].lived), cmp.Compare(how[b].carried, how[a].carried))
	})
	return well
}
