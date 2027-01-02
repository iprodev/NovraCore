// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A service is the operator behind one or more resolvers. Google answers
// at 8.8.8.8 and 8.8.4.4, and as dns.google over TLS and HTTPS, and what it
// lets one sender ask, it counts over all of them together; a ban, too,
// falls on the sender for the whole service, not for one of its addresses.
// So a pool keeps one budget for each service, leaves a service that stops
// answering while the others answer alone for a while, and a search counts
// services, not addresses.

// The services known by more than one address or name. The resolvers of
// the network the device is on (its modem, its operator) are one more,
// "local"; any other is a service of its own, by its address.
var knownServices = map[string][]string{
	"google":     {"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", "dns.google", "dns.google.com", "8888.google"},
	"cloudflare": {"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", "cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com"},
	"quad9":      {"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9", "dns.quad9.net", "dns9.quad9.net"},
}

// LocalService is the service of the resolvers of the network the device
// is on: its modem, and those its operator gives it.
const LocalService = "local"

var (
	serviceByAddr = map[netip.Addr]string{}
	serviceByName = map[string]string{}
	cgnat         = netip.MustParsePrefix("100.64.0.0/10")
)

func init() {
	for service, all := range knownServices {
		for _, s := range all {
			if a, err := netip.ParseAddr(s); err == nil {
				serviceByAddr[a] = service
			} else {
				serviceByName[s] = service
			}
		}
	}
}

// ServiceOf names the service a resolver belongs to. system, if not nil,
// says whether an address is one of the resolvers of the network the
// device is on; those, and every resolver at a private address, are the
// local service. One at a loopback address, which only a test or a stub
// of the device's own has, is a service of its own with its port.
func ServiceOf(e Endpoint, system func(netip.Addr) bool) string {
	a := e.Addr.Addr().Unmap()
	if s, ok := serviceByAddr[a]; ok {
		return s
	}
	if s, ok := serviceByName[strings.ToLower(strings.TrimSuffix(e.Host, "."))]; ok {
		return s
	}
	switch {
	case a.IsLoopback():
		return e.Addr.String()
	case a.IsPrivate(), a.IsLinkLocalUnicast(), cgnat.Contains(a), system != nil && system(a):
		return LocalService
	}
	return a.String()
}

// SystemSet returns, for ServiceOf, whether an address is one of
// resolvers, as the system gives them (host:port or an address alone).
func SystemSet(resolvers []string) func(netip.Addr) bool {
	set := map[netip.Addr]bool{}
	for _, r := range resolvers {
		if e, err := ParseResolver(r); err == nil {
			set[e.Addr.Addr().Unmap()] = true
		}
	}
	return func(a netip.Addr) bool { return set[a.Unmap()] }
}

const (
	// A service's budget starts at startRate queries a second and grows
	// by growBy each growEvery in which it held queries back, up to
	// maxRate, or up to half the rate it was banned at on this network.
	// While one of a pool's services is banned, none grows: its share is
	// not handed to the others. A ban is seen and backed away from; the
	// budget is not kept low against one that may never come: on the DNS
	// way the queries are the bandwidth.
	startRate = 50
	maxRate   = 200
	minRate   = 2
	// rememberAtLeast is the least rate a ban is remembered at for the
	// network: under it, a ban says more of a line that carried little
	// than of what the service allows, and holding the service at half of
	// it for days would leave the way next to nothing.
	rememberAtLeast = 10
	// modemRate is where the budget of a service with a resolver the
	// system gives at a private address (the home's modem) starts: filled,
	// the modem fails the DNS of every device in the home. It grows from
	// there as any other.
	modemRate = 5
	// foreignEnough is how many services outside the country answering
	// leave those inside unasked; one outside answers while it has been
	// silent no longer than banSilence.
	foreignEnough = 2
	growBy        = 1.2
	growEvery     = 30 * time.Second
	// bucket is how many seconds of its budget a service may be asked at
	// once, after a pause: enough that a handshake goes in one go. One
	// that banned the device on this network has half a second's worth:
	// at half the rate it banned at, no second then sees more than three
	// quarters of that rate, where two seconds' worth would see it all
	// again, and a ban counted by the second would fall again.
	bucket       = 2
	bucketBanned = 0.5

	// A service is banned when it has answered nothing for banSilence and
	// at least banAfter queries to it in a row went unanswered (one that
	// is not asked is not banned), while another answered meanwhile and
	// the line is not stalled (stalled). It is then left alone for the
	// leaves in turn, and asked one query when each is over. Its leaves
	// begin again from the first once it has gone banRested unbanned.
	banSilence = 10 * time.Second
	banAfter   = 5
	banRested  = time.Hour
	// BanStale is how long the rate a service was banned at on a network
	// is remembered: it may have changed its limits since.
	BanStale = 72 * time.Hour

	// A service's round trip counts for as much more, where the one to ask is chosen, as
	// it was asked over the last second or so (loadOver), once over for loadPart of its budget. All
	// queries would otherwise go to the one that is a little quicker, until it drops what
	// is over its limit and that is known, seconds later; and then to another.
	loadOver = time.Second
	loadPart = 0.5

	// rateWindow is the window the rate a service is asked at is counted
	// in; the rate is that of the last three.
	rateWindow = 10 * time.Second
)

// leaves are how long a banned service is left alone, the first time and
// after each failed query when one is over.
var leaves = []time.Duration{5 * time.Minute, 10 * time.Minute, 30 * time.Minute}

// service is one service of a pool and what the pool knows about it.
type service struct {
	name string

	mu sync.Mutex
	// The budget: tokens fill at limit a second, up to bucket seconds'
	// worth (bucketBanned once it has banned the device here); held counts
	// the queries it held back since it was last grown.
	limit    float64
	tokens   float64
	refilled time.Time
	held     int
	grownAt  time.Time
	// ceiling is half the rate it was banned at (0: none), banRate that
	// rate, and bannedAt when: what the engine remembers for the network.
	ceiling  float64
	banRate  float64
	bannedAt time.Time
	// banKept is that banRate is remembered for the network.
	banKept bool
	// domestic is that it is inside the country (setDomestic); modem,
	// that one of its resolvers is the home's modem (setModem).
	domestic, modem bool

	// Queries sent, counted by rateWindow, for the rate it is asked at;
	// first is when the first was sent.
	windows  [3]int
	windowAt time.Time
	first    time.Time
	lastSent time.Time
	// lately is how many were sent over about loadOver until lastSent.
	lately float64

	// srtt is its smoothed round trip, over all its resolvers.
	srtt time.Duration
	// lastAnswer is when it last answered; quietFrom when the first query
	// sent to it since was sent (zero: none sent since). silentFrom is
	// when the first of the queries it has left unanswered in a row,
	// unanswered of them, was sent.
	lastAnswer time.Time
	quietFrom  time.Time
	silentFrom time.Time
	unanswered int
	// limitThen is its budget when its silence began: the rate a ban is
	// noted at is no more than that, whatever was sent while it was not
	// yet seen to be silent.
	limitThen float64

	// bannedUntil, if set, is the end of its leave; testing that its one
	// query after the leave is out. bans counts its leaves since it last
	// went banRested unbanned; backAt is when it last came back.
	bannedUntil time.Time
	testing     bool
	bans        int
	backAt      time.Time
}

func newService(name string) *service {
	return &service{name: name, limit: startRate}
}

// setDomestic marks the service as one inside the country the device is
// in: the network's own resolvers, or those of the list of resolvers
// inside Iran (resolverlists). It is asked only while fewer than two
// services outside answer (pool.needDomestic), with the budget any service
// has: where those outside are all cut, it is the DNS way.
func (s *service) setDomestic() {
	s.mu.Lock()
	s.domestic = true
	s.mu.Unlock()
}

// setModem marks the service as one with the home's modem among its
// resolvers: its budget starts at modemRate, if it has not been used yet,
// and again at it after a leave.
func (s *service) setModem() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modem = true
	if s.refilled.IsZero() && s.limit > modemRate {
		s.limit = modemRate
	}
}

// startLocked is where its budget starts, and starts again after a leave;
// s.mu is held.
func (s *service) startLocked() float64 {
	if s.modem {
		return modemRate
	}
	return startRate
}

// isDomestic reports whether the service is one inside the country.
func (s *service) isDomestic() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domestic
}

// serviceSet is the services of a DNS carrier, shared by all the links it
// opens: two links that ask one service at once are one sender to it.
type serviceSet struct {
	mu sync.Mutex
	m  map[string]*service
	// notes are what was remembered of services' bans on this network,
	// given to each when it is first asked.
	notes map[string]BanNote
	// total is the budget of all of them together.
	total *total
}

func newServiceSet(notes map[string]BanNote) *serviceSet {
	return &serviceSet{m: map[string]*service{}, notes: notes, total: newTotal(notes, time.Now())}
}

// get returns the service called name, made at now if it is not there.
func (set *serviceSet) get(name string, now time.Time) *service {
	set.mu.Lock()
	defer set.mu.Unlock()
	svc := set.m[name]
	if svc == nil {
		svc = newService(name)
		if note, ok := set.notes[name]; ok {
			svc.remember(note.Rate, note.At, now)
		}
		set.m[name] = svc
	}
	return svc
}

// all returns the services there are.
func (set *serviceSet) all() []*service {
	set.mu.Lock()
	defer set.mu.Unlock()
	out := make([]*service, 0, len(set.m))
	for _, svc := range set.m {
		out = append(out, svc)
	}
	return out
}

// bans returns what is known of the services' bans: those noted when the
// set was made, and those found since.
func (set *serviceSet) bans(now time.Time) map[string]BanNote {
	set.mu.Lock()
	out := map[string]BanNote{}
	for name, n := range set.notes {
		out[name] = n
	}
	services := make([]*service, 0, len(set.m))
	for _, svc := range set.m {
		services = append(services, svc)
	}
	set.mu.Unlock()
	for _, svc := range services {
		svc.mu.Lock()
		name, rate, at, kept := svc.name, svc.banRate, svc.bannedAt, svc.banKept
		svc.mu.Unlock()
		if rate > 0 && kept {
			out[name] = BanNote{Rate: rate, At: at}
		}
	}
	if n, ok := set.total.diedNote(); ok {
		out[DiedNote] = n
	}
	for name, n := range out {
		if n.Rate < rememberAtLeast {
			delete(out, name)
		}
	}
	return out
}

// remember sets what was remembered of the service on this network: it
// was banned at rate, at the time given; a ban that old is forgotten.
func (s *service) remember(rate float64, at, now time.Time) {
	if rate < rememberAtLeast || now.Sub(at) > BanStale {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.banRate, s.bannedAt, s.banKept = rate, at, true
	s.ceiling = max(minRate, rate/2)
	s.limit = min(s.limit, s.ceiling)
}

// banned reports whether the service is on its leave, its one query after
// it included; s.mu is held.
func (s *service) bannedLocked(now time.Time) bool {
	return !s.bannedUntil.IsZero() && (now.Before(s.bannedUntil) || s.testing)
}

// allow takes one query out of the service's budget, fixed queries a
// second if fixed is set. A service on its leave allows none; once the
// leave is over it allows one, its test.
func (s *service) allow(now time.Time, fixed int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bannedUntil.IsZero() {
		if now.Before(s.bannedUntil) || s.testing {
			return false
		}
		s.testing = true
		return true
	}
	s.refillLocked(now, fixed)
	if s.tokens < 1 {
		s.held++
		return false
	}
	s.tokens--
	return true
}

// unspent gives back one that allow took and that was not sent.
func (s *service) unspent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.testing {
		s.testing = false
	} else {
		s.tokens++
	}
}

// spare takes one query out of the service's budget only if at least half
// its bucket is left after it: for a twin, which is sent only out of what
// is left over, and is no query held back when it is not sent.
func (s *service) spare(now time.Time, fixed int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bannedUntil.IsZero() {
		return false
	}
	burst := s.refillLocked(now, fixed)
	if s.tokens-1 < burst/2 {
		return false
	}
	s.tokens--
	return true
}

// refillLocked fills the bucket for the time gone by, at the budget, or
// fixed queries a second if fixed is set, and returns its size; s.mu is
// held.
func (s *service) refillLocked(now time.Time, fixed int) (burst float64) {
	rate := s.limit
	if fixed > 0 {
		rate = float64(fixed)
	}
	burst = s.burstLocked(rate)
	if s.refilled.IsZero() {
		s.tokens = burst
	} else {
		s.tokens = min(burst, s.tokens+now.Sub(s.refilled).Seconds()*rate)
	}
	s.refilled = now
	return burst
}

// burstLocked is how many queries its bucket holds at rate a second; s.mu
// is held.
func (s *service) burstLocked(rate float64) float64 {
	if s.ceiling > 0 {
		return max(1, rate*bucketBanned)
	}
	return max(1, rate*bucket)
}

// untilToken is how long until its budget allows a query, fixed queries a
// second if fixed is set; ok is false for a service on its leave.
func (s *service) untilToken(now time.Time, fixed int) (wait time.Duration, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bannedUntil.IsZero() {
		return 0, false
	}
	rate := s.limit
	if fixed > 0 {
		rate = float64(fixed)
	}
	tokens := s.tokens
	if !s.refilled.IsZero() {
		tokens = min(s.burstLocked(rate), tokens+now.Sub(s.refilled).Seconds()*rate)
	} else {
		return 0, true
	}
	if tokens >= 1 {
		return 0, true
	}
	return time.Duration((1 - tokens) / rate * float64(time.Second)), true
}

// sent counts a query sent to the service.
func (s *service) sent(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll(now)
	s.windows[0]++
	s.lately = s.latelyLocked(now) + 1
	if s.first.IsZero() {
		s.first = now
	}
	s.lastSent = now
	if s.quietFrom.IsZero() {
		s.quietFrom = now
	}
}

// latelyLocked is how many queries were sent over about the last loadOver; s.mu is held.
func (s *service) latelyLocked(now time.Time) float64 {
	return s.lately * math.Exp(-now.Sub(s.lastSent).Seconds()/loadOver.Seconds())
}

// load is how many times as long its round trip counts for what it is asked now.
func (s *service) load(now time.Time) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return 1 + s.latelyLocked(now)/(loadPart*s.limit)
}

// roll moves the rate's windows on to now; s.mu is held.
func (s *service) roll(now time.Time) {
	if s.windowAt.IsZero() {
		s.windowAt = now
	}
	for n := 0; now.Sub(s.windowAt) >= rateWindow && n < len(s.windows); n++ {
		copy(s.windows[1:], s.windows[:len(s.windows)-1])
		s.windows[0] = 0
		s.windowAt = s.windowAt.Add(rateWindow)
	}
	if now.Sub(s.windowAt) >= rateWindow {
		s.windows = [3]int{}
		s.windowAt = now
	}
}

// rate is the queries a second it was asked over its last windows; s.mu
// is held.
func (s *service) rateLocked(now time.Time) float64 {
	s.roll(now)
	n := s.windows[0] + s.windows[1] + s.windows[2]
	span := min(now.Sub(s.windowAt)+2*rateWindow, now.Sub(s.first))
	if n == 0 || span <= 0 {
		return 0
	}
	return float64(n) / max(span.Seconds(), 1)
}

// answered records an answer of the service, with or without the tunnel,
// after rtt; it reports whether that was its test after a leave.
func (s *service) answered(now time.Time, rtt time.Duration) (back bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rtt > 0 {
		if s.srtt == 0 {
			s.srtt = rtt
		} else {
			s.srtt += (rtt - s.srtt) / 8
		}
	}
	s.lastAnswer = now
	s.quietFrom, s.silentFrom, s.unanswered = time.Time{}, time.Time{}, 0
	if s.testing {
		s.testing = false
		s.bannedUntil, s.backAt = time.Time{}, now
		s.limit = s.startLocked()
		if s.ceiling > 0 {
			s.limit = min(s.limit, s.ceiling)
		}
		s.tokens, s.refilled, s.held = 0, time.Time{}, 0
		return true
	}
	return false
}

// missed records a query sent at sent that the service left unanswered. A
// test after a leave that goes unanswered starts the next leave at once:
// it reports that.
func (s *service) missed(sent, now time.Time, leaves []time.Duration) (again bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.testing {
		s.testing = false
		s.leaveLocked(now, leaves)
		return true
	}
	if !s.bannedUntil.IsZero() {
		return false // sent before the leave began
	}
	if s.unanswered == 0 || sent.Before(s.silentFrom) {
		s.silentFrom = sent
	}
	if s.unanswered == 0 {
		s.limitThen = s.limit
	}
	s.unanswered++
	return false
}

// mayBan reports whether the service has been silent long enough to be
// banned, if the others answer: it answered before, nothing for silence, and at
// least banAfter queries in a row were left unanswered. It returns when its
// silence began.
func (s *service) mayBan(now time.Time, silence time.Duration) (from time.Time, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bannedUntil.IsZero() || s.unanswered < banAfter || s.lastAnswer.IsZero() {
		return time.Time{}, false
	}
	since := s.silentFrom
	if s.lastAnswer.After(since) {
		since = s.lastAnswer
	}
	return s.silentFrom, now.Sub(since) >= silence
}

// banned is what a ban was seen at: the rate the service was asked at
// over its last windows, its budget when its silence began, the rate
// noted (the lower of the two), and how long it is left alone.
type banned struct {
	asked, budget, rate float64
	leave               time.Duration
	kept                bool // remembered for the network
}

// ban starts a leave of the service, and notes the rate it was asked at:
// for the network, if worth remembering (rememberAtLeast) and keep says
// so, else for as long as the carrier runs.
func (s *service) ban(now time.Time, leaves []time.Duration, keep bool) banned {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := banned{asked: s.rateLocked(now), budget: s.limitThen}
	b.rate = b.asked
	if b.budget > 0 {
		b.rate = min(b.rate, b.budget)
	}
	b.kept = keep && b.rate >= rememberAtLeast
	s.banRate, s.bannedAt, s.banKept = b.rate, now, b.kept
	s.ceiling = max(minRate, b.rate/2)
	s.limit = min(s.limit, s.ceiling)
	if now.Sub(s.backAt) > banRested {
		s.bans = 0
	}
	b.leave = s.leaveLocked(now, leaves)
	return b
}

// leaveLocked starts the next leave; s.mu is held.
func (s *service) leaveLocked(now time.Time, leaves []time.Duration) time.Duration {
	leave := leaves[min(s.bans, len(leaves)-1)]
	s.bans++
	s.bannedUntil = now.Add(leave)
	s.unanswered, s.silentFrom, s.quietFrom = 0, time.Time{}, time.Time{}
	return leave
}

// grow grows the budget, once every every, if it held queries back, left
// none unanswered since its last answer, and none of the pool's services
// is banned (held).
func (s *service) grow(now time.Time, held bool, every time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.grownAt.IsZero() {
		s.grownAt = now
		return
	}
	if now.Sub(s.grownAt) < every {
		return
	}
	s.grownAt = now
	if s.held > 0 && !held && s.bannedUntil.IsZero() && s.unanswered == 0 {
		top := float64(maxRate)
		if s.ceiling > 0 {
			top = min(top, s.ceiling)
		}
		s.limit = min(top, s.limit*growBy)
	}
	s.held = 0
}

// silentFor is how long it has been asked without answering: since the
// first query sent after its last answer.
func (s *service) silentForLocked(now time.Time) time.Duration {
	if s.quietFrom.IsZero() {
		return 0
	}
	return now.Sub(s.quietFrom)
}

// ServiceStats is a snapshot of one service of a link.
type ServiceStats struct {
	Name string
	// Rate is its budget, in queries a second.
	Rate float64
	// Banned is that it is left alone, until Until.
	Banned bool
	Until  time.Time
	// BanRate is the rate it was banned at, at BannedAt, on this network,
	// if it was within BanStale.
	BanRate  float64
	BannedAt time.Time
}

func (s *service) stats(now time.Time) ServiceStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ServiceStats{Name: s.name, Rate: s.limit, Banned: s.bannedLocked(now), BanRate: s.banRate, BannedAt: s.bannedAt}
	if st.Banned {
		st.Until = s.bannedUntil
	}
	return st
}

// String writes the note as the bans option takes it: the rate, to a tenth,
// "@", and the time in Unix seconds.
func (n BanNote) String() string {
	return strconv.FormatFloat(n.Rate, 'f', 1, 64) + "@" + strconv.FormatInt(n.At.Unix(), 10)
}

// ParseBanNote reads a note as BanNote.String writes it.
func ParseBanNote(s string) (BanNote, error) {
	rate, at, ok := strings.Cut(s, "@")
	if !ok {
		return BanNote{}, errors.New("want rate@time")
	}
	r, err := strconv.ParseFloat(rate, 64)
	if err != nil || r <= 0 {
		return BanNote{}, fmt.Errorf("the rate %q", rate)
	}
	sec, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return BanNote{}, fmt.Errorf("the time %q", at)
	}
	return BanNote{Rate: r, At: time.Unix(sec, 0)}, nil
}
