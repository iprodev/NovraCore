// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/asn"
)

// The provider of a client's network is told in its reports (and in the
// hints its client is given) by a list of networks the server downloads
// and keeps up to date beside its state file: IPtoASN's, unless the file
// names another or says "off". The address it is told by is not kept.

// ISPListOff in the file's isp_list keeps the server from downloading it.
const ISPListOff = "off"

// ISPsFile is the name of the list beside the state file.
const ISPsFile = "isps.tsv.gz"

const (
	// ispsEvery is how old the list may grow before it is downloaded
	// again; ispsRetry, how soon a download that failed is tried again.
	ispsEvery = 7 * 24 * time.Hour
	ispsRetry = 6 * time.Hour
)

// ispsFirst is how long after it starts the server first looks at the
// list: not at once, which a server started for a moment (a test, a
// check) has no need of. A variable for tests.
var ispsFirst = 2 * time.Minute

// isps holds the list, read when first needed.
type isps struct {
	mu   sync.Mutex
	db   *asn.DB
	read bool // the file was read, or there was none
	// first is ispsFirst as it was when the server was opened.
	first time.Duration
}

func (s *Server) ispsPath() string {
	return filepath.Join(filepath.Dir(s.started.statePath(s.dir)), ISPsFile)
}

// networkOf returns the network addr is in, where the list says.
func (s *Server) networkOf(addr netip.Addr) (asn.Network, bool) {
	if s.File().ISPList == ISPListOff || !addr.IsValid() {
		return asn.Network{}, false
	}
	s.isps.mu.Lock()
	if !s.isps.read {
		s.isps.read = true
		if db, err := asn.Open(s.ispsPath()); err == nil {
			s.isps.db = db
		} else if !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("the list of networks cannot be read", "err", err)
		}
	}
	db := s.isps.db
	s.isps.mu.Unlock()
	return db.Lookup(addr)
}

// keepISPs downloads the list when there is none or it is old, and again
// each time it grows old, until ctx ends.
func (s *Server) keepISPs(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(s.isps.first):
	}
	for {
		wait := ispsRetry
		if url := s.File().ISPList; url != ISPListOff {
			if url == "" {
				url = asn.DefaultURL
			}
			path := s.ispsPath()
			fi, err := os.Stat(path)
			age := time.Duration(0)
			if err == nil {
				age = s.now().Sub(fi.ModTime())
			}
			if err != nil || age >= ispsEvery {
				fctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				db, err := asn.Fetch(fctx, nil, url, path)
				cancel()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					s.log.Info("the list of networks could not be downloaded; reports name no provider until it is", "err", err)
				} else {
					s.isps.mu.Lock()
					s.isps.db, s.isps.read = db, true
					s.isps.mu.Unlock()
					s.log.Info("the list of networks was downloaded", "blocks", db.Blocks())
					wait = ispsEvery
				}
			} else {
				wait = ispsEvery - age
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// isLoopbackHost reports whether host names this machine.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
