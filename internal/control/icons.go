// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	neturl "net/url"
	"strings"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
)

// A subscription's page may have a picture, as a panel lets its owner and each reseller
// choose one, which an app shows beside the name. The page says of it no more than its name
// (Novra-Icon: the first 32 digits of its SHA-256), so that its answer stays small; the
// picture itself is at the page's address with /icon at the end, before a pin. It is fetched
// once the page was fetched and taken up, as the page was and beside all else, and only
// where the one named is not kept yet. Nothing waits for it. One that does not come, is
// broken or too large is left out, and nothing is said of it but in the log.

const (
	// iconMost is how many bytes a picture may have, and iconSide how many pixels a side
	// of it: a few bytes can say that a picture is as large as fills a phone's memory.
	iconMost = 100 << 10
	iconSide = 512
)

// IconParams name a subscription's picture, as profiles.list does.
type IconParams struct {
	Icon string `json:"icon"`
}

// IconResult is a subscription's picture: a PNG.
type IconResult struct {
	PNG []byte `json:"png"`
}

// iconOf reads a Novra-Icon.
func iconOf(v string) string {
	if v = strings.ToLower(strings.TrimSpace(v)); store.IconName(v) {
		return v
	}
	return ""
}

// iconAddress is where the picture of the page at url is.
func iconAddress(url string) (string, error) {
	u, err := neturl.Parse(url)
	if err != nil {
		return "", err
	}
	return u.JoinPath("icon").String(), nil
}

// iconFits says why b is not the picture called name; nil, it is.
func iconFits(b []byte, name string) error {
	const head = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:16]) != name {
		return fmt.Errorf("it is not the one named: %d bytes", len(b))
	}
	if len(b) > iconMost {
		return fmt.Errorf("it is too large: %d bytes", len(b))
	}
	if !bytes.HasPrefix(b, []byte(head)) || len(b) < len(head)+8 {
		return errors.New("it is not a PNG")
	}
	w, h := binary.BigEndian.Uint32(b[len(head):]), binary.BigEndian.Uint32(b[len(head)+4:])
	if w == 0 || h == 0 || w > iconSide || h > iconSide {
		return fmt.Errorf("it is %d by %d pixels", w, h)
	}
	return nil
}

// iconsNow is what wakes keepIcons: a page was taken up.
func (s *Server) iconsNow() chan struct{} {
	s.iconsOnce.Do(func() { s.icons = make(chan struct{}, 1) })
	return s.icons
}

func (s *Server) lookForIcons() {
	select {
	case s.iconsNow() <- struct{}{}:
	default:
	}
}

// iconsWanted are the pages whose picture is not kept, each with its name.
func (s *Server) iconsWanted() map[string]string {
	wanted := map[string]string{}
	for _, sub := range s.Store.Subscriptions() {
		if sub.Icon != "" && !s.Store.HasIcon(sub.Icon) {
			wanted[sub.URL] = sub.Icon
		}
	}
	return wanted
}

// keepIcons fetches the pictures of the pages that were taken up, and takes away those no
// page has any more, until ctx is done. One that could not be fetched is asked for again
// once a page was taken up again; and, where there was no connection, as soon as there is.
func (s *Server) keepIcons(ctx context.Context) {
	broken := map[string]bool{} // by the page and the picture's name: what came is not it
	for {
		s.Store.DropIcons()
		offline := false
		for url, name := range s.iconsWanted() {
			if broken[url+" "+name] || s.Store.HasIcon(name) { // of another page, just now
				continue
			}
			connected := s.connected()
			b, err := s.fetchIcon(ctx, url)
			if ctx.Err() != nil {
				return
			}
			if err != nil && !errors.Is(err, engine.ErrLarge) {
				s.logger().Debug("a subscription's icon could not be fetched", "err", err)
				offline = offline || !connected
				continue
			}
			if err == nil {
				err = iconFits(b, name)
			}
			if err == nil {
				err = s.Store.PutIcon(name, b)
			}
			if err != nil {
				s.logger().Debug("a subscription's icon is left out", "err", err)
				broken[url+" "+name] = true
				continue
			}
			for id, sub := range s.Store.Subscriptions() {
				if sub.Icon == name && s.Engine != nil {
					s.Engine.TellProfile(id)
				}
			}
		}
		wctx, stop := context.WithCancel(ctx)
		var connects <-chan struct{}
		if offline {
			connects = s.whenConnected(wctx)
		}
		select {
		case <-ctx.Done():
		case <-s.iconsNow():
		case <-connects:
		}
		if stop(); ctx.Err() != nil {
			return
		}
	}
}

// fetchIcon gets the picture of the page at url, as the page itself is got.
func (s *Server) fetchIcon(ctx context.Context, url string) ([]byte, error) {
	at, err := iconAddress(url)
	if err != nil {
		return nil, err
	}
	eng, of := s.fetcher(url)
	return eng.FetchPicture(ctx, at, s.agent(), of, iconMost)
}

func (s *Server) connected() bool {
	return s.Engine != nil && s.Engine.Status().State == engine.StateConnected
}

// whenConnected returns what is closed as soon as the engine is connected, if ctx is not
// done before; nil where there is no engine.
func (s *Server) whenConnected(ctx context.Context) <-chan struct{} {
	if s.Engine == nil {
		return nil
	}
	connects := make(chan struct{})
	updates := s.Engine.Subscribe()
	go func() {
		defer updates.Cancel()
		for !s.connected() {
			select {
			case u, ok := <-updates.C:
				if !ok {
					return
				}
				if u.Status != nil && u.Status.State == engine.StateConnected {
					close(connects)
					return
				}
			case <-ctx.Done():
				return
			}
		}
		close(connects)
	}()
	return connects
}

// icon is a subscription's picture, for an app to show.
func (s *Server) icon(p IconParams) (IconResult, error) {
	b, err := s.Store.Icon(iconOf(p.Icon))
	if err != nil {
		return IconResult{}, &Error{Code: CodeNotFound, Message: "no such icon"}
	}
	return IconResult{PNG: b}, nil
}

// fetcher is what the page at url is fetched through: the engine, or, where there is none,
// one that knows what the store does; and the ways the page gave before, which say how those
// through a CDN begin.
func (s *Server) fetcher(url string) (*engine.Engine, []config.Chain) {
	eng := s.Engine
	if eng == nil {
		eng = engine.New(engine.Config{Memory: s.Store, Logger: s.logger()})
		if settings, err := s.Store.Settings(); err == nil {
			eng.ApplyCDN(settings.CDN)
		}
	}
	var of []config.Chain
	for id, sub := range s.Store.Subscriptions() {
		if sub.URL != url {
			continue
		}
		if p, err := s.Store.Profile(id); err == nil {
			of = append(of, p.Chains...)
		}
	}
	return eng, of
}
