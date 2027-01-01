// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tundns answers the DNS queries applications send into a tunnel
// device.
//
// With a tunnel device up, a name must not be asked of the network the
// device is hiding from: the network would see every name, and may answer
// falsely. The ingress therefore takes every DNS query, whomever it was
// sent to, and brings it here. A name is asked through the tunnel, at
// resolvers reached like any other destination; unless the routing rules
// send the name directly, in which case it is asked where a direct
// connection would have asked, at the network's own resolvers, so that a
// service inside the country gives the answer it gives inside the country
// and is found even while there is no tunnel; and where those do not answer,
// through the tunnel as well. A name the rules refuse does not exist.
//
// Answers are remembered for as long as they say they may be, within
// bounds, so that the tunnel is not asked twice.
package tundns

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/logsum"
)

// An Action is what the routing rules make of a name.
type Action int

const (
	// Tunnel asks through the tunnel.
	Tunnel Action = iota
	// Direct asks the network's own resolvers.
	Direct
	// Block answers that there is no such name.
	Block
)

// An Exchanger asks one resolver. The clients of the carrier package are
// exchangers.
type Exchanger interface {
	Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error)
}

// Config is what a Resolver is made of.
type Config struct {
	// Tunnel are the resolvers reached through the tunnel, asked in
	// order until one answers (ask).
	Tunnel []Exchanger
	// Local, if set, returns the network's own resolvers, for names the
	// rules send directly: those of the network the device is on as such
	// a name is asked for. With none, such names are asked through the
	// tunnel, as they are where these do not answer (askNetwork).
	Local func() []Exchanger
	// Route says what the routing rules make of a name, given in lower
	// case without a dot at its end. Nil, every name goes through the
	// tunnel.
	Route func(name string) Action
	// NoIPv6 answers every question for an IPv6 address (AAAA) that
	// there is none, so that applications use IPv4: the tunnel device
	// takes no IPv6 then.
	NoIPv6 bool
	// InVain says whether an application would look for name in vain at addrs, the IPv6 addresses
	// it was found to have. It is answered to have none then, so that applications use IPv4. Nil,
	// none would.
	InVain func(name string, addrs []netip.Addr) bool
	// Again says whether a query through the tunnel that failed with err after it had
	// waited failed for its connection was lost, and is to be asked again (lostAfter). Nil,
	// none is.
	Again func(err error) bool
	// Logger gets a line at debug level for each query that failed, but for those that Unmet
	// takes.
	Logger *slog.Logger
	Unmet  *logsum.Unmet
}

const (
	// attemptTime is how long one resolver has to answer before the
	// next is asked as well, and the network's own, all of them, before
	// those through the tunnel are; and queryTime how long a query may
	// take in all.
	attemptTime = 4 * time.Second
	queryTime   = 10 * time.Second
	// A query that waited for longer than lostAfter, and then could not be answered for its
	// connection was lost, is asked again every againAfter for as long as it may take: the
	// tunnel that is made anew may be there in a moment. One that could not be asked to
	// begin with fails at once.
	lostAfter  = 500 * time.Millisecond
	againAfter = 250 * time.Millisecond
	// Answers are kept for as long as their records allow, within
	// these bounds; an answer without records, for negativeTime.
	minKeep      = 5 * time.Second
	maxKeep      = 5 * time.Minute
	negativeTime = 30 * time.Second
	// cacheSize is how many answers are kept.
	cacheSize = 4096
	// MaxUDP is the largest answer sent in one datagram, whatever the
	// application says it can take: larger ones are fragmented on some
	// paths and lost.
	MaxUDP = 1232
)

// Resolver answers queries. It may be asked from many goroutines.
type Resolver struct {
	cfg Config
	log *slog.Logger

	mu       sync.Mutex
	cache    map[key]entry
	inflight map[key]*call
	// unresolved folds "a name was not resolved" by name, and silent, of
	// all names together, that the network's own resolvers did not answer.
	unresolved, silent *logsum.Folder
}

// sayEvery is how often a name that is not resolved, again and again, is
// said so in the log: once at first, then once with how often since.
const sayEvery = 10 * time.Second

type key struct {
	name  string
	typ   dnsmessage.Type
	class dnsmessage.Class
	// do is the DNSSEC OK bit of the query: answers with and without
	// signatures are different answers.
	do bool
}

type entry struct {
	response []byte
	until    time.Time
}

// call is a question being asked, which others with the same question wait
// for.
type call struct {
	done     chan struct{}
	response []byte
}

// New returns a resolver.
func New(cfg Config) *Resolver {
	r := &Resolver{cfg: cfg, log: cfg.Logger, cache: make(map[key]entry), inflight: make(map[key]*call)}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	r.unresolved = logsum.New(r.log, slog.LevelDebug, "a name was not resolved", sayEvery)
	r.silent = logsum.New(r.log, slog.LevelDebug, "the network's own resolvers do not answer: a name is asked through the tunnel too", sayEvery)
	return r
}

// question is what a query asks, and what the answer may be.
type question struct {
	id    uint16
	key   key
	rd    bool
	limit int // the largest answer the application takes over UDP
	head  []byte
}

// parse reads a query. It returns false for what cannot be answered at
// all: something that is not a query, or too short to answer to.
func parse(query []byte) (question, dnsmessage.RCode, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return question{}, 0, false
	}
	q := question{id: h.ID, rd: h.RecursionDesired, limit: 512}
	if h.OpCode != 0 {
		return q, dnsmessage.RCodeNotImplemented, true
	}
	asked, err := p.Question()
	if err != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return q, dnsmessage.RCodeFormatError, true // more than one question
	}
	q.key = key{name: strings.TrimSuffix(strings.ToLower(asked.Name.String()), "."), typ: asked.Type, class: asked.Class}
	// The question as it was asked, to answer with.
	if b := dnsmessage.NewBuilder(nil, dnsmessage.Header{}); true {
		b.EnableCompression()
		if b.StartQuestions() == nil && b.Question(asked) == nil {
			if msg, err := b.Finish(); err == nil {
				q.head = msg[12:]
			}
		}
	}
	// The size the application takes, and whether it wants signatures,
	// are in the OPT record of the additional section.
	if p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			rh, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if rh.Type == dnsmessage.TypeOPT {
				if size := int(rh.Class); size > q.limit {
					q.limit = size
				}
				q.key.do = rh.TTL&0x8000 != 0
			}
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	if q.limit > MaxUDP {
		q.limit = MaxUDP
	}
	return q, dnsmessage.RCodeSuccess, true
}

// Exchange answers a query. Over UDP the answer is cut to what one
// datagram may hold, and says that it was cut; the application then asks
// again over TCP. It returns nil for what is not a query: nothing is
// answered to that.
func (r *Resolver) Exchange(ctx context.Context, query []byte, udp bool) []byte {
	q, rcode, ok := parse(query)
	if !ok {
		return nil
	}
	if rcode != dnsmessage.RCodeSuccess {
		return q.empty(rcode)
	}
	action := Tunnel
	if r.cfg.Route != nil {
		action = r.cfg.Route(q.key.name)
	}
	if action == Block {
		return q.empty(dnsmessage.RCodeNameError)
	}
	if r.cfg.NoIPv6 && q.key.typ == dnsmessage.TypeAAAA {
		return q.empty(dnsmessage.RCodeSuccess)
	}
	response := r.answer(ctx, q, query, action)
	if response == nil {
		return q.empty(dnsmessage.RCodeServerFailure)
	}
	if q.key.typ == dnsmessage.TypeAAAA && r.cfg.InVain != nil {
		if addrs := sixes(response); len(addrs) > 0 && r.cfg.InVain(q.key.name, addrs) {
			return q.empty(dnsmessage.RCodeSuccess)
		}
	}
	response = q.own(response)
	if udp && len(response) > q.limit {
		return q.truncated(response)
	}
	return response
}

// answer returns the response to q from memory, from another caller who is
// asking the same just now, or from the resolvers.
func (r *Resolver) answer(ctx context.Context, q question, query []byte, action Action) []byte {
	now := time.Now()
	r.mu.Lock()
	if e, ok := r.cache[q.key]; ok && now.Before(e.until) {
		r.mu.Unlock()
		return e.response
	}
	if c, ok := r.inflight[q.key]; ok {
		r.mu.Unlock()
		select {
		case <-c.done:
			return c.response
		case <-ctx.Done():
			return nil
		}
	}
	c := &call{done: make(chan struct{})}
	r.inflight[q.key] = c
	r.mu.Unlock()

	// The asking goes on when this caller gives up: others may be
	// waiting for it, and the answer is worth keeping.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), queryTime)
		defer cancel()
		response := r.ask(ctx, q, query, action)
		r.mu.Lock()
		delete(r.inflight, q.key)
		if keep := keepFor(response); response != nil && keep > 0 {
			if len(r.cache) >= cacheSize {
				r.evict(time.Now())
			}
			r.cache[q.key] = entry{response: response, until: time.Now().Add(keep)}
		}
		c.response = response
		r.mu.Unlock()
		close(c.done)
	}()
	select {
	case <-c.done:
		return c.response
	case <-ctx.Done():
		return nil
	}
}

// evict makes room: what is out of date goes, and if that is not enough,
// an arbitrary quarter. Called with the lock held.
func (r *Resolver) evict(now time.Time) {
	for k, e := range r.cache {
		if !now.Before(e.until) {
			delete(r.cache, k)
		}
	}
	if len(r.cache) < cacheSize {
		return
	}
	n := 0
	for k := range r.cache {
		delete(r.cache, k)
		if n++; n >= cacheSize/4 {
			return
		}
	}
}

// errUnusable: a resolver answered, and that it could not find the name; errNotOutside: that
// there is no such name, which one outside the network may say of a name that is only inside.
var (
	errUnusable   = errors.New("the resolver could not answer")
	errNotOutside = errors.New("no such name outside the network")
)

// ask asks for a name where the action says, and returns nil where it was not resolved.
func (r *Resolver) ask(ctx context.Context, q question, query []byte, action Action) []byte {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		local    []Exchanger
		response []byte
		where    = "tunnel"
		err      error
	)
	if action == Direct && r.cfg.Local != nil {
		local = r.cfg.Local()
	}
	if len(local) > 0 {
		response, where, err = r.askNetwork(ctx, q, query, local)
	} else {
		response, err = askEach(ctx, query, r.cfg.Tunnel, r.cfg.Again)
	}
	if err != nil && !r.cfg.Unmet.Name(q.key.name) {
		r.unresolved.Add(q.key.name, "name", q.key.name, "type", q.key.typ.String(), "through", where, "err", err)
	}
	return response
}

// askNetwork asks local, the network's own resolvers. Where none of them has answered in
// attemptTime, or sooner where none of them can, those through the tunnel are asked as well,
// beside them, and the first answer is taken, whosever it is: the network's may be silent for
// a while, or for good. That there is no such name is taken from the network's own alone: a
// modem's page, or a service of the country's, may be known to no one else, and a system may
// remember for a day that there is none. It says where was asked, too.
func (r *Resolver) askNetwork(ctx context.Context, q question, query []byte, local []Exchanger) (response []byte, where string, err error) {
	type answer struct {
		response []byte
		err      error
	}
	answers := make(chan answer, 2)
	go func() {
		response, err := askEach(ctx, query, local, nil)
		answers <- answer{response, err}
	}()
	through := func() {
		response, err := askEach(ctx, query, r.cfg.Tunnel, r.cfg.Again)
		if err == nil && rcodeOf(response) == dnsmessage.RCodeNameError {
			err = errNotOutside
		}
		answers <- answer{response, err}
	}
	where = "local"
	waited := time.NewTimer(attemptTime)
	defer waited.Stop()
	for waiting := 1; waiting > 0; {
		select {
		case a := <-answers:
			if a.err == nil {
				return a.response, where, nil
			}
			waiting, err = waiting-1, a.err
		case <-waited.C:
		}
		if where == "local" && len(r.cfg.Tunnel) > 0 && ctx.Err() == nil {
			why := "no answer"
			if err != nil {
				why = err.Error()
			}
			r.silent.Add("", "name", q.key.name, "type", q.key.typ.String(), "why", why)
			where, waiting = "local and tunnel", waiting+1
			go through()
		}
	}
	return nil, where, err
}

// askEach asks resolvers, in order, until one answers: the next at once where one could not,
// and beside it once it has had attemptTime. An answer is taken however late it comes,
// whosever it is: over a slow tunnel each takes that long. One that lost its connection, as
// again says, is asked again (lostAfter).
func askEach(ctx context.Context, query []byte, resolvers []Exchanger, again func(error) bool) ([]byte, error) {
	type answer struct {
		response []byte
		err      error
	}
	var (
		answers       = make(chan answer, len(resolvers))
		last    error = errors.New("no resolvers")
		next          = time.NewTimer(0)
		began         = time.Now()
		lost    bool  // a connection was, with the query on it
	)
	defer next.Stop()
	for asked, waiting := 0, 0; waiting > 0 || asked < len(resolvers); {
		select {
		case <-next.C:
			if asked == len(resolvers) {
				continue
			}
			resolver := resolvers[asked]
			asked, waiting = asked+1, waiting+1
			next.Reset(attemptTime)
			go func() {
				response, _, err := resolver.Exchange(ctx, query)
				if err == nil && !usable(response) {
					err = errUnusable
				}
				answers <- answer{response, err}
			}()
		case a := <-answers:
			if a.err == nil {
				return a.response, nil
			}
			waiting, last = waiting-1, a.err
			lost = lost || a.err != errUnusable && time.Since(began) >= lostAfter && again != nil && again(a.err)
			if waiting == 0 && asked == len(resolvers) && lost {
				asked = 0
				next.Reset(againAfter)
				continue
			}
			next.Reset(0)
		case <-ctx.Done():
			// Those who were asked say so themselves, if they look at their time.
			return nil, ctx.Err()
		}
	}
	return nil, last
}

// usable reports whether a response is an answer: the name exists or it
// does not. A resolver that failed or refused is not one, and the next is
// asked.
func usable(response []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(response)
	return err == nil && h.Response && (h.RCode == dnsmessage.RCodeSuccess || h.RCode == dnsmessage.RCodeNameError)
}

// rcodeOf is what a response says of the name.
func rcodeOf(response []byte) dnsmessage.RCode { return dnsmessage.RCode(response[3] & 0x0f) }

// sixes returns the IPv6 addresses in a response.
func sixes(response []byte) (addrs []netip.Addr) {
	var p dnsmessage.Parser
	if _, err := p.Start(response); err != nil || p.SkipAllQuestions() != nil {
		return nil
	}
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			return addrs
		}
		if rh.Type != dnsmessage.TypeAAAA {
			if p.SkipAnswer() != nil {
				return addrs
			}
			continue
		}
		a, err := p.AAAAResource()
		if err != nil {
			return addrs
		}
		addrs = append(addrs, netip.AddrFrom16(a.AAAA))
	}
}

// keepFor returns how long a response may be remembered: as long as the
// record that expires first, within bounds.
func keepFor(response []byte) time.Duration {
	var p dnsmessage.Parser
	h, err := p.Start(response)
	if err != nil || h.Truncated || p.SkipAllQuestions() != nil {
		return 0
	}
	least, found := uint32(0), false
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if !found || rh.TTL < least {
			least, found = rh.TTL, true
		}
		if p.SkipAnswer() != nil {
			return 0
		}
	}
	if !found {
		return negativeTime
	}
	keep := time.Duration(least) * time.Second
	return min(max(keep, minKeep), maxKeep)
}

// own returns the response as the answer to this query: with its ID, and
// with the question spelled as this query spelled it. A response may come
// from memory or from someone else's asking, and some applications mix
// capitals into a name and take only the answer that has them the same.
// The name is the same but for its capitals, so its bytes take the same
// room.
func (q question) own(response []byte) []byte {
	out := append([]byte(nil), response...)
	out[0], out[1] = byte(q.id>>8), byte(q.id)
	if len(out) >= 12+len(q.head) && out[4] == 0 && out[5] == 1 {
		copy(out[12:], q.head)
	}
	return out
}

// empty returns a response without records: the header, with rcode, and
// the question if it could be read.
func (q question) empty(rcode dnsmessage.RCode) []byte {
	out := make([]byte, 12, 12+len(q.head))
	out[0], out[1] = byte(q.id>>8), byte(q.id)
	out[2] = 0x80 // a response
	if q.rd {
		out[2] |= 0x01
	}
	out[3] = 0x80 | byte(rcode)&0x0f // recursion is available
	if len(q.head) > 0 {
		out[5] = 1
		out = append(out, q.head...)
	}
	return out
}

// truncated returns the response cut down to its header and question, and
// marked as cut.
func (q question) truncated(response []byte) []byte {
	out := q.empty(rcodeOf(response))
	out[2] |= 0x02
	return out
}
