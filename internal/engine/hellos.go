// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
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

// How the ways through a CDN begin. A network may let a connection through by
// the name its first message asks for, and reset the others, show a page of its
// own in their place, or let them carry a few dozen packets and no more. The
// forms of a way through a CDN are therefore tried in an order of their own
// (hellos.Settings.Forms): whole as long as nothing is wrong; and only once the
// network stopped one that showed its name, by which it is known to do so
// (decoy.Known.Stops), those in which a filter is not to read it (hellos.Hides):
// behind a decoy that shows another, then with an urgent byte in the name, then in
// two pieces; then the others. A form that came to nothing over a WebSocket goes
// behind all the others over XHTTP, and the other way about, for the round
// (round.stoppedBeside); and so do those in two pieces once a way whose name was
// hidden otherwise came up and was stopped after its first packets, which is not for
// its name (round.late). The one that connected is tried first the next time, as
// any way is; and which names get through is learned by network, by all the ways
// there together, and kept between runs.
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
}

// helloServer is what a server gives for its ways through a CDN, and whether
// the user put the ways to it in an order of their own.
type helloServer struct {
	given   hellos.Given
	ordered bool
}

// OwnOrderMemory says whether the user put a profile's ways in an order of
// their own. The store is one.
type OwnOrderMemory interface {
	OwnOrder(profile string) bool
}

// knownOn is what was learned on network of names, decoys and distances.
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

// ApplyCDN takes what the user set of the ways through a CDN: the addresses
// they try first, the names decoys show, and the forms.
func (e *Engine) ApplyCDN(c config.CDNSettings) {
	h := &e.hellos
	h.mu.Lock()
	defer h.mu.Unlock()
	h.user = c.Hellos()
}

// noteHellos takes what chains, those of a profile to be connected or tried, say
// of how the ways through a CDN begin.
func (e *Engine) noteHellos(profile string, chains []config.Chain) {
	ordered := false
	if m, ok := e.cfg.Memory.(OwnOrderMemory); ok {
		ordered = m.OwnOrder(profile)
	}
	now := map[string]helloServer{}
	for _, c := range chains {
		g := givenOf(c)
		if c.Old || !throughCDN(c) && g.Empty() {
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

// givenOf is what the server of c gives with it for all its ways through a CDN,
// and those straight to it that begin in two pieces, if anything.
func givenOf(c config.Chain) hellos.Given {
	var o struct {
		Hello *hellos.Option `json:"hello"`
	}
	if c.Session == nil || json.Unmarshal(c.Session.Options, &o) != nil || o.Hello == nil || o.Hello.Validate() != nil {
		return hellos.Given{}
	}
	return o.Hello.Given
}

// throughCDN reports whether c is a way of the kind whose forms these are:
// through a CDN over TCP, in a WebSocket or in the requests of XHTTP.
func throughCDN(c config.Chain) bool {
	if c.Session == nil {
		return false
	}
	switch c.Session.Type {
	case nsession.CDNName:
		return true
	case nsession.XHTTPName:
		var o struct {
			Host  string `json:"host"`
			HTTP3 bool   `json:"http3"`
		}
		return json.Unmarshal(c.Session.Options, &o) == nil && o.Host != "" && !o.HTTP3
	}
	return false
}

// showsItself reports whether c, through a CDN, begins with its own name to be
// seen: in none of the forms in which a filter is not to read it.
func showsItself(c config.Chain) bool { return !hellos.Hides(c.Session.Form()) }

// formOf is the form c, through a CDN, begins in.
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

// hellosOn is what holds on network for the ways through a CDN to the server
// peer names, and whether the user put those in an order of their own.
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

// CDNNow is what holds of how the ways of a profile through a CDN begin, to one
// of its servers, on the network the device is on, and where each comes from.
type CDNNow struct {
	// Host is the name the CDN serves the server under.
	Host string `json:"host"`
	hellos.Now
	// Stops: the network was seen lately to stop connections by the names they
	// show; until then none goes in a form that hides its own.
	Stops bool `json:"stops"`
	// Shown is the name a decoy shows next.
	Shown string `json:"shown,omitempty"`
}

// Decoys reports whether this system sends decoys.
func Decoys() bool { return decoy.Supported() }

// Disorders reports whether this system sends a first message's second half ahead
// of its first.
func Disorders() bool { return decoy.Disorders() }

// CDNNow is what holds for p, by server; none where no way of it goes through a
// CDN.
func (e *Engine) CDNNow(p config.Profile) []CDNNow {
	e.noteHellos(p.ID, p.Chains)
	network := e.networkNow()
	known := e.knownOn(network)
	seen := map[string]bool{}
	var out []CDNNow
	for _, c := range p.Chains {
		if !throughCDN(c) || seen[c.Peer()] {
			continue
		}
		seen[c.Peer()] = true
		var o struct {
			Host string `json:"host"`
		}
		json.Unmarshal(c.Session.Options, &o)
		now, _ := e.hellosOn(network, c.Peer())
		one := CDNNow{Host: o.Host, Now: now, Stops: known.Stops()}
		if names := known.Order(now.Names); len(names) > 0 {
			one.Shown = names[0]
		}
		out = append(out, one)
	}
	return out
}

// cdnWays is how the way c, if through a CDN, reaches it on the network the
// device is on (transport.Env.CDN).
func (e *Engine) cdnWays(c config.Chain) func() transport.CDNWays {
	peer := c.Peer()
	return func() transport.CDNWays {
		network := e.networkNow()
		now, _ := e.hellosOn(network, peer)
		e.hellos.mu.Lock()
		own := e.hellos.user.Clean
		e.hellos.mu.Unlock()
		return transport.CDNWays{Network: network, Own: own, Clean: now.Clean, Names: now.Names, TTL: now.TTL, Split: now.Split, Record: now.Record, Known: e.knownOn(network), Fared: func(name string, stopped bool) {
			fate := relay.NameSilent
			if stopped {
				fate = relay.NameStopped
			}
			e.untold.nameFared(network, c, relay.NameTry{Name: name, Fate: fate})
		}}
	}
}

// helloPlaces is, of each of chains through a CDN, by its index, the place of
// its form among those used on network: -1 for one in a form that is not, or that
// this system cannot send, or behind a decoy where none gets through. sorts are those
// whose places are the order they are tried in: not where the user put the
// profile's ways in an order of their own, unless the forms' is theirs too.
func (e *Engine) helloPlaces(network string, chains []config.Chain) (places map[int]int, sorts map[int]bool) {
	type holds struct {
		forms []string
		sorts bool
		// rests: no decoy goes, those of the distance measured not getting
		// through; one that was set is another matter.
		rests bool
	}
	peers := map[string]holds{}
	for i, c := range chains {
		if !throughCDN(c) {
			continue
		}
		if places == nil {
			places, sorts = map[int]int{}, map[int]bool{}
		}
		h, ok := peers[c.Peer()]
		if !ok {
			now, ordered := e.hellosOn(network, c.Peer())
			h = holds{now.Forms, !ordered || now.FormsFrom == hellos.User, now.TTL == 0 && e.knownOn(network).Rests()}
			peers[c.Peer()] = h
		}
		form := formOf(c)
		places[i], sorts[i] = slices.Index(h.forms, form), h.sorts
		if !sendsForm(form) || form == config.FormDecoy && h.rests {
			places[i] = -1
		}
	}
	return places, sorts
}

// byForms is order, chains' indexes, without the ways through a CDN in a form
// that is not used on network, and with the others in the order of their forms,
// in the places they have among the rest. All there is, where nothing would be
// left.
func (e *Engine) byForms(network string, chains []config.Chain, order []int) []int {
	places, sorts := e.helloPlaces(network, chains)
	out := slices.DeleteFunc(slices.Clone(order), func(i int) bool { return throughCDN(chains[i]) && places[i] < 0 })
	if len(out) == 0 {
		return order
	}
	var cdn []int
	for _, i := range out {
		if sorts[i] {
			cdn = append(cdn, i)
		}
	}
	slices.SortStableFunc(cdn, func(a, b int) int { return cmp.Compare(places[a], places[b]) })
	for k, i := range out {
		if sorts[i] {
			out[k], cdn = cdn[0], cdn[1:]
		}
	}
	return out
}

// helloWaits reports whether c is in a form that is not to be tried on network
// yet: one that hides its name, where no way was stopped for the name it showed.
func (e *Engine) helloWaits(network string, c config.Chain) bool {
	return throughCDN(c) && !showsItself(c) && !e.knownOn(network).Stops()
}

// turns says of each of tries, the ways of a round in their order, whether it may be
// started now, by how those before it fared: of is a way by its index, and inTurn
// those that keep their place whatever their form.
func (e *Engine) turns(network string, now *round, of func(i int) config.Chain, tries []int, inTurn func(i int) bool) func(i int) chain.Turn {
	late := func(i int) bool { return now.late(of(i)) }
	behind := func(i int) bool { return throughCDN(of(i)) && !late(i) && now.stoppedBeside(of(i)) }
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
		case !throughCDN(c) || inTurn(i):
			return chain.InTurn
		case e.helloWaits(network, c) && !now.suspected():
			return chain.NotYet
		case formOf(c) != config.FormDecoy && now.decoyWithin(e.raceAfter):
			// One behind a decoy has its head start alone: another through the CDN
			// may come up beside it and be stopped, and it would wait on that.
			return chain.NotYet
		case late(i) && slices.ContainsFunc(tries, func(o int) bool { return !late(o) && waits(o) }):
			return chain.NotYet
		case behind(i) || late(i):
			return chain.Behind
		}
		return chain.InTurn
	}
}

// notUsed are chains' ways through a CDN that are not to be tried on network
// now, for their form (helloPlaces, helloWaits).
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

// helloStopped notes that the network stopped a way of c, through a CDN, after
// its first packets, which showed shown, or, where that is "", its own name. It
// reports whether it is the name's doing, of which there are others to show: it
// says nothing then of the way.
func (e *Engine) helloStopped(network string, c config.Chain, shown string) bool {
	if !throughCDN(c) {
		return false
	}
	if shown == "" {
		if showsItself(c) {
			e.knownOn(network).Stopped()
		}
		return false
	}
	e.knownOn(network).Failed(shown)
	return e.nameLeft(network, c, shown)
}

// nameLeft reports whether a way of c, behind a decoy that showed shown, may
// have been stopped for that name, there being others that were not.
func (e *Engine) nameLeft(network string, c config.Chain, shown string) bool {
	if shown == "" {
		return false
	}
	now, _ := e.hellosOn(network, c.Peer())
	return e.knownOn(network).Left(now.Names)
}

// helloNews takes the news n of a way of c, and reports whether it says nothing
// of the way itself (helloStopped). network is where the session's chain was
// made: news of one that is being connected come before that is known.
func (e *Engine) helloNews(network string, c config.Chain, n transport.WayNews) bool {
	network = cmp.Or(e.networkNow(), network)
	switch {
	case n.Lost && n.Counted && (n.Choked || n.Shown != "" && n.Received < transport.ProofSize && n.Lived < transport.YoungFor):
		return e.helloStopped(network, c, n.Shown)
	case n.Held && n.Received >= transport.ProofSize && throughCDN(c):
		known := e.knownOn(network)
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
	if !throughCDN(c) || !cutOrSilent(err, steps) {
		return false
	}
	_, answered := steps[phase.Answer]
	if showsItself(c) && (!answered || carrier.NotTLS(err)) && (why(err) == "reset" || besides) {
		e.knownOn(network).Stopped()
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

// stillFor is how long a way through a CDN gets no further, TCP being made, for
// it to be one the network may have stopped: longer on a line that is slow to
// make TCP.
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
