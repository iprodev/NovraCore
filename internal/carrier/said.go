// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// sayResolversEvery is how often the resolvers set aside and those
	// answering again are said in the log, as one line.
	sayResolversEvery = 5 * time.Second
	// sayWayEvery is how often what the DNS way carried is said in the
	// log: queries, answers, how many of those had nothing in them, lost,
	// the budget of all services, twins.
	sayWayEvery = 30 * time.Second
	// sayNames is how many resolvers one line names.
	sayNames = 6
)

// poolSaid is what a pool says of itself in the log once a while.
type poolSaid struct {
	sent, answered, empty, lost atomic.Int64

	mu           sync.Mutex
	asideNames   []string
	backNames    []string
	resolversAt  time.Time
	wayAt        time.Time
	sentThen     int64
	answeredThen int64
	emptyThen    int64
	lostThen     int64
}

// aside notes a resolver set aside for not answering.
func (s *poolSaid) aside(name string) {
	s.mu.Lock()
	s.asideNames = append(s.asideNames, name)
	s.mu.Unlock()
}

// back notes a resolver answering again.
func (s *poolSaid) back(name string) {
	s.mu.Lock()
	s.backNames = append(s.backNames, name)
	s.mu.Unlock()
}

// namedSome is the resolvers named, the first sayNames of them, and how many
// more there were.
func namedSome(all []string) string {
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) <= sayNames {
		return strings.Join(all, " ")
	}
	return strings.Join(all[:sayNames], " ") + " and " + strconv.Itoa(len(all)-sayNames) + " more"
}

// say says in the log what is due at now.
func (p *pool) say(now time.Time) {
	s := &p.said
	s.mu.Lock()
	if s.resolversAt.IsZero() {
		s.resolversAt, s.wayAt = now, now
	}
	var aside, back []string
	if now.Sub(s.resolversAt) >= sayResolversEvery {
		aside, back = s.asideNames, s.backNames
		s.asideNames, s.backNames, s.resolversAt = nil, nil, now
	}
	way := now.Sub(s.wayAt) >= sayWayEvery
	var sent, answered, empty, lost int64
	if way {
		since := func(now *atomic.Int64, then *int64) int64 {
			n := now.Load()
			was := *then
			*then = n
			return n - was
		}
		sent, answered = since(&s.sent, &s.sentThen), since(&s.answered, &s.answeredThen)
		empty, lost = since(&s.empty, &s.emptyThen), since(&s.lost, &s.lostThen)
		s.wayAt = now
	}
	s.mu.Unlock()
	if len(aside) > 0 || len(back) > 0 {
		attrs := []any{"not_answering", len(aside), "answering_again", len(back)}
		if len(aside) > 0 {
			attrs = append(attrs, "set_aside", namedSome(aside))
		}
		if len(back) > 0 {
			attrs = append(attrs, "back", namedSome(back))
		}
		p.log.Info("resolvers not answering, set aside, and answering again", attrs...)
	}
	if way && sent > 0 {
		attrs := []any{"queries", sent, "answers", answered, "empty", empty, "lost", lost, "twins", p.twinsOn.Load()}
		if tot := p.total(); tot != nil {
			st := tot.stats(now)
			attrs = append(attrs, "rate_all", math.Round(st.Rate*10)/10, "budget_all", math.Round(st.Limit))
		}
		p.log.Info("the DNS way in the last 30 s", attrs...)
	}
}
