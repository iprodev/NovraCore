// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/relay"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// How the ways over TLS begin, those through a CDN and those straight to a server
// under its own name. A network may let a connection through by the name its first
// message asks for, and reset the others, show a page of its own in their place, or
// let them carry a few dozen packets and no more. The forms of such a way are
// therefore tried in an order of their own (hellos.Settings.Forms): whole as long as
// nothing is wrong; and only once the network stopped one that showed its name, by
// which it is known to do so (decoy.Known.Stops), those in which a filter is not to
// read it (hellos.Hides): behind a decoy that shows another, then with an urgent
// byte in the name, then in two pieces; then the others. A form that came to nothing
// over one kind of session goes behind all the others over the other kind there is,
// a WebSocket and XHTTP, or TLS and XHTTP, for the round (round.stoppedBeside); and
// so do those in two pieces once a way whose name was hidden otherwise came up and
// was stopped after its first packets, which is not for its name (round.late). What
// is seen on the one road, to the CDN, says nothing of the other, to the server
// (road). The one that connected is tried first the next time, as any way is; and
// which names get through is learned by network, by all the ways there together, and
// kept between runs.
const (
	// hellosName is what it is kept under between runs.
	hellosName = "hellos"
	// hellosNetworks is how many networks it is known of at a time, and
	// helloServers of how many servers what they give is.
	hellosNetworks = 16
	helloServers   = 256
)

type helloNets struct {
	mu   sync.Mutex
	nets map[string]*decoy.Known
	// kept is what the last run left, of networks this one has not been on.
	kept   map[string]decoy.Kept
	loaded bool
	// servers is what is known of the ways to each server, by the peer they are
	// of; user is what the user set (ApplyCDN).
	servers map[string]helloServer
	user    hellos.Settings

	// writing is held while what was learned goes to the memory, which is done beside
	// what learned it; over, the engine ended, and it went there for the last time.
	writing sync.Mutex
	over    bool
}

// helloServer is what a server gives for how its ways begin, and whether the user
// put the ways to it in an order of their own.
type helloServer struct {
	given   hellos.Given
	ordered bool
}

// OwnOrderMemory says whether the user put a profile's ways in an order of
// their own. The store is one.
type OwnOrderMemory interface {
	OwnOrder(profile string) bool
}

// knownOf is what was learned on network by the ways that go as c does.
func (e *Engine) knownOf(network string, c config.Chain) *decoy.Known {
	if roadOf(c) == straight {
		return e.knownOn(network).Straight()
	}
	return e.knownOn(network)
}

// knownOn is what was learned on network of names, decoys and distances: of the ways
// through a CDN, and within it of those straight to a server.
func (e *Engine) knownOn(network string) *decoy.Known {
	h := &e.hellos
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.loaded {
		h.loaded = true
		if m, ok := e.cfg.Memory.(KeptMemory); ok {
			if raw := m.Kept(hellosName); len(raw) > 0 && json.Unmarshal(raw, &h.kept) != nil {
				h.kept = nil
			}
		}
	}
	k := h.nets[network]
	if k == nil {
		if len(h.nets) >= hellosNetworks {
			h.nets = nil
		}
		if h.nets == nil {
			h.nets = map[string]*decoy.Known{}
		}
		k = decoy.NewKnown(h.kept[network], e.log, e.keepHellos)
		delete(h.kept, network)
		h.nets[network] = k
	}
	return k
}

// keepHellos writes what was learned to the memory: not of a network without a
// name, which the next such may not be.
func (e *Engine) keepHellos() {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	all := map[string]decoy.Kept{}
	h := &e.hellos
	h.writing.Lock()
	defer h.writing.Unlock()
	if h.over {
		return
	}
	h.mu.Lock()
	for network, k := range h.kept {
		all[network] = k
	}
	for network, k := range h.nets {
		all[network] = k.Kept()
	}
	h.mu.Unlock()
	for network, k := range all {
		if network == "" || k.Empty() {
			delete(all, network)
		}
	}
	raw, err := json.Marshal(all)
	if err == nil {
		err = m.Keep(hellosName, raw)
	}
	if err != nil {
		e.log.Debug("which names get through on the network could not be kept", "err", err)
	}
}

// endHellos writes what was learned a last time, as the engine ends: none of it is written
// after that, by what is still ending beside.
func (e *Engine) endHellos() {
	e.keepHellos()
	h := &e.hellos
	h.writing.Lock()
	defer h.writing.Unlock()
	h.over = true
}

// ApplyCDN takes what the user set of the ways through a CDN: the addresses
// they try first, the names decoys show, and the forms.
func (e *Engine) ApplyCDN(c config.CDNSettings) {
	h := &e.hellos
	h.mu.Lock()
	defer h.mu.Unlock()
	h.user = c.Hellos()
}

// noteHellos takes what chains, those of a profile to be connected or tried, say
// of how their ways begin.
func (e *Engine) noteHellos(profile string, chains []config.Chain) {
	ordered := false
	if m, ok := e.cfg.Memory.(OwnOrderMemory); ok {
		ordered = m.OwnOrder(profile)
	}
	now := map[string]helloServer{}
	for _, c := range chains {
		g := givenOf(c)
		if c.Old || roadOf(c) == none && g.Empty() {
			continue
		}
		sv := now[c.Peer()]
		sv.ordered = ordered
		if !g.Empty() {
			sv.given = g // in one of the server's ways
		}
		now[c.Peer()] = sv
	}
	h := &e.hellos
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.servers == nil || len(h.servers) >= helloServers {
		h.servers = map[string]helloServer{}
	}
	maps.Copy(h.servers, now)
}

// givenOf is what the server of c gives with it for how all its ways begin, if
// anything.
func givenOf(c config.Chain) hellos.Given {
	var o struct {
		Hello *hellos.Option `json:"hello"`
	}
	if c.Session == nil || json.Unmarshal(c.Session.Options, &o) != nil || o.Hello == nil || o.Hello.Validate() != nil {
		return hellos.Given{}
	}
	return o.Hello.Given
}

// road is how a way goes whose forms these are. What stops connections on the one,
// how far a decoy goes there, and whether one goes at all, says nothing of the other.
type road int

const (
	// none: another kind of way. REALITY is one: the name it shows is another
	// site's, and let through.
	none road = iota
	// byCDN: through a CDN over TCP, in a WebSocket or in the requests of XHTTP.
	byCDN
	// straight: to the server itself, over TLS or in the requests of XHTTP over it.
	straight
)

func roadOf(c config.Chain) road {
	if c.Session == nil {
		return none
	}
	switch c.Session.Type {
	case nsession.CDNName:
		return byCDN
	case nsession.TLSName:
		return straight
	case nsession.XHTTPName:
		var o struct {
			Host  string `json:"host"`
			HTTP3 bool   `json:"http3"`
			Plain bool   `json:"plain"`
		}
		switch {
		case json.Unmarshal(c.Session.Options, &o) != nil || o.HTTP3 || o.Plain:
		case o.Host != "":
			return byCDN
		default:
			return straight
		}
	}
	return none
}

// throughCDN reports whether c goes through a CDN over TCP.
func throughCDN(c config.Chain) bool { return roadOf(c) == byCDN }

// showsItself reports whether c, one of these ways, begins with its own name to be
// seen: in none of the forms in which a filter is not to read it.
func showsItself(c config.Chain) bool { return !hellos.Hides(c.Session.Form()) }

// formOf is the form c, one of these ways, begins in.
func formOf(c config.Chain) string {
	// In pieces, where it does not say.
	return cmp.Or(c.Session.Form(), config.FormPieces)
}

// sendsForm reports whether this system can send a first message in form.
func sendsForm(form string) bool {
	switch form {
	case config.FormDecoy:
		return decoy.Supported()
	case config.FormDisorder:
		return decoy.Disorders()
	}
	return true
}

// hellosOn is what holds on network for how the ways to the server peer names begin,
// and whether the user put those in an order of their own.
func (e *Engine) hellosOn(network, peer string) (now hellos.Now, ordered bool) {
	e.hellos.mu.Lock()
	sv := e.hellos.servers[peer]
	e.hellos.mu.Unlock()
	return e.hellosGiven(network, peer, sv.given), sv.ordered
}

// hellosGiven is what holds there where the server gives given.
func (e *Engine) hellosGiven(network, peer string, given hellos.Given) hellos.Now {
	var hints relay.Hints
	if m, ok := e.cfg.Memory.(HintMemory); ok && peer != "" {
		hints, _ = m.RecallHints(peer)
	}
	keys := e.placeKeys(network, hints.You)
	e.hellos.mu.Lock()
	defer e.hellos.mu.Unlock()
	return hellos.On(e.hellos.user, given, keys)
}

// CDNNow is what holds of how the ways of a profile begin, to one of its servers, on
// the network the device is on, and where each comes from.
type CDNNow struct {
	// Host is the name the CDN serves the server under; of a server with no way
	// through a CDN, the name its ways ask for, or its address.
	Host string `json:"host"`
	hellos.Now
	// Stops: the network was seen lately to stop connections by the names they
	// show, to the CDN or to the server; until then none goes there in a form that
	// hides its own.
	Stops bool `json:"stops"`
	// Shown is the name a decoy shows next.
	Shown string `json:"shown,omitempty"`
}

// Decoys reports whether this system sends decoys.
func Decoys() bool { return decoy.Supported() }

// Disorders reports whether this system sends a first message's second half ahead
// of its first.
func Disorders() bool { return decoy.Disorders() }

// CDNNow is what holds for p, by server; none where no way of it begins in these
// forms.
func (e *Engine) CDNNow(p config.Profile) []CDNNow {
	e.noteHellos(p.ID, p.Chains)
	network := e.networkNow()
	at := map[string]int{} // by peer, in out
	cdn := map[string]bool{}
	var out []CDNNow
	for _, c := range p.Chains {
		if roadOf(c) == none {
			continue
		}
		peer, known := c.Peer(), e.knownOf(network, c)
		k, seen := at[peer]
		if !seen {
			now, _ := e.hellosOn(network, peer)
			one := CDNNow{Now: now, Host: askedFor(c)}
			if names := known.Order(now.Names); len(names) > 0 {
				one.Shown = names[0]
			}
			k = len(out)
			at[peer], out = k, append(out, one)
		}
		if throughCDN(c) && !cdn[peer] {
			cdn[peer], out[k].Host = true, askedFor(c)
		}
		out[k].Stops = out[k].Stops || known.Stops()
	}
	return out
}

// askedFor is the name c, one of these ways, asks for in its first message, or,
// where it asks for none, its server's address.
func askedFor(c config.Chain) string {
	var o struct {
		Host string `json:"host"`
		Name string `json:"name"`
	}
	json.Unmarshal(c.Session.Options, &o)
	return cmp.Or(o.Host, o.Name, c.Server())
}

// cdnWays is how the way c, if it begins in these forms, does on the network the
// device is on (transport.Env.CDN). How far a decoy goes that is set is how far it is
// to the CDN: to the server itself it is always measured.
func (e *Engine) cdnWays(c config.Chain) func() transport.CDNWays {
	peer, toCDN := c.Peer(), roadOf(c) != straight
	return func() transport.CDNWays {
		network := e.networkNow()
		now, _ := e.hellosOn(network, peer)
		ways := transport.CDNWays{Network: network, Names: now.Names, Split: now.Split, Record: now.Record, Known: e.knownOf(network, c), Fared: func(name string, stopped bool) {
			fate := relay.NameSilent
			if stopped {
				fate = relay.NameStopped
			}
			e.untold.nameFared(network, c, relay.NameTry{Name: name, Fate: fate})
		}}
		if toCDN {
			e.hellos.mu.Lock()
			ways.Own = e.hellos.user.Clean
			e.hellos.mu.Unlock()
			ways.Clean, ways.TTL = now.Clean, now.TTL
		}
		return ways
	}
}

// helloPlaces is, of each of chains that begins in one of these forms, by its index,
// the place of its form among those used on network: -1 for one in a form that is
// not, or that this system cannot send, or behind a decoy where none gets through;
// and for one over UDP that begins with what is written for the network, where nothing is
// (own.go).
// sorts are those whose places are the order they are tried in: not where the user
// put the profile's ways in an order of their own, unless the forms' is theirs too.
func (e *Engine) helloPlaces(network string, chains []config.Chain) (places map[int]int, sorts map[int]bool) {
	type holds struct {
		forms []string
		sorts bool
		// rests: no decoy goes, those of the distance measured not getting
		// through; one that was set is another matter.
		rests bool
	}
	type to struct {
		peer string
		by   road
	}
	peers := map[to]holds{}
	for i, c := range chains {
		if e.noneWritten(network, c) {
			if places == nil {
				places, sorts = map[int]int{}, map[int]bool{}
			}
			places[i] = -1
			continue
		}
		by := roadOf(c)
		if by == none {
			continue
		}
		if places == nil {
			places, sorts = map[int]int{}, map[int]bool{}
		}
		h, ok := peers[to{c.Peer(), by}]
		if !ok {
			now, ordered := e.hellosOn(network, c.Peer())
			set := by == byCDN && now.TTL > 0
			h = holds{now.Forms, !ordered || now.FormsFrom == hellos.User, !set && e.knownOf(network, c).Rests()}
			peers[to{c.Peer(), by}] = h
		}
		form := formOf(c)
		places[i], sorts[i] = slices.Index(h.forms, form), h.sorts
		if !sendsForm(form) || form == config.FormDecoy && h.rests {
			places[i] = -1
		}
	}
	return places, sorts
}

// byForms is order, chains' indexes, without the ways in a form that is not used on
// network, and with the others that begin in these in the order of their forms, in
// the places they have among the rest: those through a CDN all together, and those
// straight to a server each among its own. All there is, where nothing would be left.
func (e *Engine) byForms(network string, chains []config.Chain, order []int) []int {
	places, sorts := e.helloPlaces(network, chains)
	out := slices.DeleteFunc(slices.Clone(order), func(i int) bool {
		place, ok := places[i]
		return ok && place < 0
	})
	if len(out) == 0 {
		return order
	}
	together := map[string][]int{}
	for _, i := range out {
		if sorts[i] {
			g := groupOf(chains[i])
			together[g] = append(together[g], i)
		}
	}
	for _, group := range together {
		slices.SortStableFunc(group, func(a, b int) int { return cmp.Compare(places[a], places[b]) })
	}
	for k, i := range out {
		if sorts[i] {
			g := groupOf(chains[i])
			out[k], together[g] = together[g][0], together[g][1:]
		}
	}
	return out
}

// groupOf tells which of the ways that begin in these forms are put in their order
// together: every one through a CDN, or a way straight to a server in one form and
// another.
func groupOf(c config.Chain) string {
	if throughCDN(c) {
		return ""
	}
	var o struct {
		Server string `json:"server"`
		Name   string `json:"name"`
		Path   string `json:"path"`
	}
	json.Unmarshal(c.Session.Options, &o)
	return strings.Join([]string{c.Session.Type, c.Peer(), o.Server, o.Name, o.Path}, " ")
}

// helloWaits reports whether c is in a form that is not to be tried on network
// yet: one that hides its name, where no way that goes as it does was stopped for the
// name it showed.
func (e *Engine) helloWaits(network string, c config.Chain) bool {
	return roadOf(c) != none && !showsItself(c) && !e.knownOf(network, c).Stops()
}

// turns says of each of tries, the ways of a round in their order, whether it may be
// started now, by how those before it fared: of is a way by its index, and inTurn
// those that keep their place whatever their form.
func (e *Engine) turns(network string, now *round, of func(i int) config.Chain, tries []int, inTurn func(i int) bool) func(i int) chain.Turn {
	late := func(i int) bool { return now.late(of(i)) }
	behind := func(i int) bool { return roadOf(of(i)) != none && !late(i) && now.stoppedBeside(of(i)) }
	// waits reports whether i has yet to have its turn. A way over DNS takes some
	// seconds, and longer beside one that comes up and is stopped: the session is
	// theirs both, and waits on it.
	waits := func(i int) bool {
		if of(i).OverDNS() {
			return !now.didBegin(i, dnsAlone)
		}
		return !now.didBegin(i, 0)
	}
	return func(i int) chain.Turn {
		c := of(i)
		switch {
		case c.OverDNS() && slices.ContainsFunc(tries, func(o int) bool { return behind(o) && waits(o) }):
			return chain.Behind // as ever: after those too
		case roadOf(c) == none || inTurn(i):
			return chain.InTurn
		case e.helloWaits(network, c) && !now.suspected(roadOf(c)):
			return chain.NotYet
		case formOf(c) != config.FormDecoy && now.decoyWithin(roadOf(c), e.raceAfter):
			// One behind a decoy has its head start alone: another that goes where
			// it does may come up beside it and be stopped, and it would wait on
			// that.
			return chain.NotYet
		case late(i) && slices.ContainsFunc(tries, func(o int) bool { return !late(o) && waits(o) }):
			return chain.NotYet
		case behind(i) || late(i):
			return chain.Behind
		}
		return chain.InTurn
	}
}

// notUsed are chains' ways that are not to be tried on network now, for their form
// (helloPlaces, helloWaits).
func (e *Engine) notUsed(network string, chains []config.Chain) map[int]bool {
	places, _ := e.helloPlaces(network, chains)
	out := map[int]bool{}
	for i, place := range places {
		if place < 0 || e.helloWaits(network, chains[i]) {
			out[i] = true
		}
	}
	return out
}

// shownOf is the name a decoy showed on ch's own way; "" where its own is seen.
func shownOf(ch *chain.Chain) string {
	if ch == nil {
		return ""
	}
	for _, st := range ch.Stages() {
		if s, ok := st.(transport.Shows); ok {
			return s.Shown()
		}
	}
	return ""
}

// helloStopped notes that the network stopped a way of c after its first packets,
// which showed shown, or, where that is "", its own name. It reports whether it is
// the name's doing, of which there are others to show: it says nothing then of the
// way.
func (e *Engine) helloStopped(network string, c config.Chain, shown string) bool {
	if roadOf(c) == none {
		return false
	}
	if shown == "" {
		if showsItself(c) {
			e.knownOf(network, c).Stopped()
		}
		return false
	}
	e.knownOf(network, c).Failed(shown)
	return e.nameLeft(network, c, shown)
}

// nameLeft reports whether a way of c, behind a decoy that showed shown, may
// have been stopped for that name, there being others that were not.
func (e *Engine) nameLeft(network string, c config.Chain, shown string) bool {
	if shown == "" {
		return false
	}
	now, _ := e.hellosOn(network, c.Peer())
	return e.knownOf(network, c).Left(now.Names)
}

// helloNews takes the news n of a way of c, and reports whether it says nothing
// of the way itself (helloStopped). network is where the session's chain was
// made: news of one that is being connected come before that is known.
func (e *Engine) helloNews(network string, c config.Chain, n transport.WayNews) bool {
	network = cmp.Or(e.networkNow(), network)
	switch {
	case n.Lost && n.Counted && (n.Choked || n.Shown != "" && n.Received < transport.ProofSize && n.Lived < transport.YoungFor):
		return e.helloStopped(network, c, n.Shown)
	case n.Held && n.Received >= transport.ProofSize && roadOf(c) != none:
		known := e.knownOf(network, c)
		known.Worked(n.Shown)
		known.Went(formOf(c))
	}
	return false
}

// helloFailed takes that a way of c did not connect on network, with err, having
// got through steps, and reports whether the network may have stopped it as it
// began. It surely did, by the name it showed, where it was reset with its first
// message unanswered, or that was answered by another than the server
// (carrier.NotTLS); or, that never having been answered, where another connection
// was meanwhile (besides).
func (e *Engine) helloFailed(network string, c config.Chain, err error, steps map[string]int, besides bool) bool {
	if roadOf(c) == none || !cutOrSilent(err, steps) {
		return false
	}
	_, answered := steps[phase.Answer]
	if showsItself(c) && (!answered || carrier.NotTLS(err)) && (why(err) == "reset" || besides) {
		e.knownOf(network, c).Stopped()
	}
	return true
}

// cutOrSilent reports whether a way failed with err, having got through steps,
// as one does that the network stops: TCP was made, and then it was cut, or no
// more came.
func cutOrSilent(err error, steps map[string]int) bool {
	_, made := steps[phase.Connect]
	reason := why(err)
	return made && (reason == "reset" || reason == "timeout")
}

// stillFor is how long a way gets no further, TCP being made, for it to be one the
// network may have stopped: longer on a line that is slow to make TCP.
const stillFor = 2 * time.Second

// standsStill reports whether a try that got through steps does so.
func standsStill(steps *phase.Phases) bool { return stillAt(steps.Milliseconds(), steps.Took()) }

// stillAt is standsStill took after the try began, with the steps at.
func stillAt(at map[string]int, took time.Duration) bool {
	made, ok := at[phase.Connect]
	if _, up := at[phase.Up]; !ok || up {
		return false
	}
	last := 0
	for _, ms := range at {
		last = max(last, ms)
	}
	tcp := time.Duration(made-at[phase.Name]) * time.Millisecond
	return took-time.Duration(last)*time.Millisecond >= max(stillFor, 4*tcp)
}

// anotherName reports whether ch, a way of c that came up on network and was
// stopped after its first packets, is to be made again at once: behind a decoy
// that shows another name.
func (e *Engine) anotherName(network string, c config.Chain, ch *chain.Chain) bool {
	shown := shownOf(ch)
	if shown == "" || !e.helloStopped(network, c, shown) {
		return false
	}
	e.untold.nameFared(network, c, relay.NameTry{Name: shown, Fate: relay.NameStopped})
	e.log.Info("a way behind a decoy was stopped after its first packets: it is made again behind another name", "chain", c.Stages(), "name", redact.Shown(shown))
	return true
}

// helloTries is how many names a way behind a decoy is made with in one try.
const helloTries = 4
