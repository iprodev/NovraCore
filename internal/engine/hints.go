// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// Once connected to a Novra server, the engine asks it how its ways did
// for the clients that told it (hints), by network, and keeps the answer.
// The next time it connects to that server, its ways are tried in the
// order they did on the network the device is on: the chain that
// connected last on that network still goes first, then the ways that
// worked there for others, then those nothing is known of, in the link's
// order, then those that failed there. The network is named by its mobile
// codes on a mobile network; else by the provider and the country a
// server last saw it in.

// HintMemory keeps what servers said of how their ways did, and where
// each network is. The store is one.
type HintMemory interface {
	RememberHints(peer string, h relay.Hints) error
	RecallHints(peer string) (relay.Hints, bool)
	RememberPlace(network string, p relay.Place) error
	RecallPlace(network string) (relay.Place, bool)
}

// hinter is a stage that can ask its server for hints: the relay exit.
type hinter interface {
	Hints(context.Context) (relay.Hints, error)
}

// hintsTimeout bounds asking for hints.
const hintsTimeout = 30 * time.Second

// minTries is how many tries of a way on a network make what they say
// worth taking.
const minTries = 3

// askHints asks the server of ch for hints, and keeps them for peer, with
// where the network the device is on is.
func (e *Engine) askHints(ctx context.Context, ch *chain.Chain, peer, network string) {
	m, ok := e.cfg.Memory.(HintMemory)
	if !ok || peer == "" {
		return
	}
	for _, st := range ch.Stages() {
		h, ok := st.(hinter)
		if !ok {
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, hintsTimeout)
		hints, err := h.Hints(hctx)
		cancel()
		switch {
		case err == nil:
		case ctx.Err() != nil, errors.Is(err, errors.ErrUnsupported), transport.CodeOf(err) == transport.DialCommandNotSupported:
			return
		default:
			e.log.Debug("the server could not be asked how its ways did", "err", err)
			return
		}
		e.ownerSays(peer, hints.Learn)
		e.mu.Lock()
		off := e.ownerHasOff(peer)
		changed := e.status.State == StateConnected && e.status.LearnOff != off
		if changed {
			e.status.LearnOff = off
		}
		e.mu.Unlock()
		if changed {
			e.publishStatus()
		}
		if err := m.RememberHints(peer, hints); err != nil {
			e.log.Debug("how the server's ways did could not be kept", "err", err)
		}
		if hints.You != (relay.Place{}) {
			m.RememberPlace(network, hints.You)
		}
		e.tellWritten(network, peer)
		return
	}
}

// hint is what is known of how a chain's way did on the network.
type hint struct {
	score float64 // relay.WayDid's share that connected, drawn to ½
	ms    int
}

// placeKeys are the names network goes by in what servers say of networks, the
// one that names it most nearly first: its mobile codes, its provider's number,
// its country. Where a server has not seen the device on it, a mobile network's
// codes tell its country; else that is where the server whose names these are
// last saw the device, you.
func (e *Engine) placeKeys(network string, you relay.Place) []string {
	var keys []string
	op := operatorOf(network)
	if op != "" {
		keys = append(keys, op)
	}
	var at relay.Place
	if m, ok := e.cfg.Memory.(HintMemory); ok {
		at, _ = m.RecallPlace(network)
	}
	if at.ASN != 0 {
		keys = append(keys, fmt.Sprintf("AS%d", at.ASN))
	}
	if country := cmp.Or(at.Country, countryOf(op), you.Country); country != "" {
		keys = append(keys, country)
	}
	return keys
}

// hintsFor returns what the servers' hints say of each chain, on the
// network.
func (e *Engine) hintsFor(chains []config.Chain, network string) map[int]hint {
	m, ok := e.cfg.Memory.(HintMemory)
	if !ok {
		return nil
	}
	out := map[int]hint{}
	hints := map[string]relay.Hints{}
	for i, c := range chains {
		if c.Off {
			continue
		}
		peer := c.Peer()
		if peer == "" {
			continue
		}
		h, ok := hints[peer]
		if !ok {
			h, _ = m.RecallHints(peer)
			hints[peer] = h
		}
		if len(h.Networks) == 0 {
			continue
		}
		way, form, port, ok := wayOf(c)
		if !ok {
			continue
		}
		for _, k := range e.placeKeys(network, h.You) {
			i2 := slices.IndexFunc(h.Networks[k], func(d relay.WayDid) bool {
				return d.Way == way && d.Form == form && d.Port == port
			})
			if i2 < 0 {
				continue
			}
			d := h.Networks[k][i2]
			if d.OK+d.Failed < minTries {
				continue
			}
			// The last hours' first, where there are enough of them.
			ok, failed := d.OK, d.Failed
			if d.RecentOK+d.RecentFailed >= minTries {
				ok, failed = d.RecentOK, d.RecentFailed
			}
			out[i] = hint{score: float64(ok+1) / float64(ok+failed+2), ms: d.MS}
			break
		}
	}
	return out
}

// orderWith returns the order a profile's chains are tried in: the one
// remembered first, then by what the hints say of them, those nothing is
// known of as if half their tries connected, in the link's order among
// themselves.
func orderWith(chains []config.Chain, remembered string, hints map[int]hint) []int {
	first := order(chains, remembered)
	if len(hints) == 0 || len(first) < 2 {
		return first
	}
	head, rest := first[:0:0], first
	if remembered != "" && chains[first[0]].Digest() == remembered {
		head, rest = first[:1], first[1:]
	}
	rest = slices.Clone(rest)
	slices.SortStableFunc(rest, func(a, b int) int {
		ha, okA := hints[a]
		hb, okB := hints[b]
		sa, sb := 0.5, 0.5
		if okA {
			sa = ha.score
		}
		if okB {
			sb = hb.score
		}
		if c := cmp.Compare(sb, sa); c != 0 {
			return c
		}
		if okA && okB {
			return cmp.Compare(ha.ms, hb.ms)
		}
		return 0
	})
	return append(slices.Clone(head), rest...)
}
