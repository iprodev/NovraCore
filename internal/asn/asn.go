// SPDX-License-Identifier: AGPL-3.0-or-later

// Package asn tells which network (autonomous system) an address belongs
// to, and its name: an internet provider, for a home's or an office's
// connection. It reads IPtoASN's list (https://iptoasn.com, public domain
// under the PDDL), which a server downloads and keeps up to date; nothing
// of it is built in.
package asn

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultURL is where the list is downloaded from when nothing else is
// said: IPv4 and IPv6 together, gzipped.
const DefaultURL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"

// maxList bounds the list as downloaded, and as read.
const (
	maxDownload = 64 << 20
	maxRead     = 512 << 20
)

// Network is an autonomous system: its number and its name.
type Network struct {
	ASN  uint32
	Name string
}

// DB holds the list, small: blocks of addresses by their first address,
// and the names by number.
type DB struct {
	v4    []span4
	v6    []span6 // by the first 64 bits: networks are announced no finer
	asns  []uint32
	names []string // names[i] is asns[i]'s
}

type span4 struct{ from, to, asn uint32 }

type span6 struct {
	from, to uint64
	asn      uint32
}

// Parse reads the list, as IPtoASN writes it: a line for each block,
// "first last number country name" with tabs between, gzipped or not.
// Blocks of no network (number 0) are left out.
func Parse(r io.Reader) (*DB, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("asn: %w", err)
		}
		defer z.Close()
		br = bufio.NewReaderSize(z, 64<<10)
	}
	db := &DB{}
	names := map[uint32]string{}
	sc := bufio.NewScanner(io.LimitReader(br, maxRead))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		f := bytes.Split(sc.Bytes(), []byte{'\t'})
		if len(f) < 3 {
			continue
		}
		n, err := strconv.ParseUint(string(f[2]), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("asn: line %d: the network's number: %w", line, err)
		}
		if n == 0 {
			continue
		}
		from, err1 := netip.ParseAddr(string(f[0]))
		to, err2 := netip.ParseAddr(string(f[1]))
		if err1 != nil || err2 != nil || from.Is4() != to.Is4() || to.Less(from) {
			return nil, fmt.Errorf("asn: line %d: not a block of addresses", line)
		}
		asn := uint32(n)
		if from.Is4() {
			db.v4 = append(db.v4, span4{four(from), four(to), asn})
		} else {
			db.v6 = append(db.v6, span6{upper(from), upper(to), asn})
		}
		if _, ok := names[asn]; !ok && len(f) >= 5 {
			names[asn] = cleanName(string(f[4]))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("asn: %w", err)
	}
	if len(db.v4)+len(db.v6) == 0 {
		return nil, errors.New("asn: the list is empty")
	}
	slices.SortFunc(db.v4, func(x, y span4) int { return cmp.Compare(x.from, y.from) })
	slices.SortFunc(db.v6, func(x, y span6) int { return cmp.Compare(x.from, y.from) })
	db.v4, db.v6 = merge4(db.v4), merge6(db.v6)
	db.asns = make([]uint32, 0, len(names))
	for n := range names {
		db.asns = append(db.asns, n)
	}
	slices.Sort(db.asns)
	db.names = make([]string, len(db.asns))
	for i, n := range db.asns {
		db.names[i] = names[n]
	}
	return db, nil
}

// cleanName is a network's name as shown: the list's, without what says
// nothing ("Not routed"), at most 64 letters.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	if s == "Not routed" || s == "None" {
		return ""
	}
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return s
}

// merge4 joins blocks that follow one another with the same network.
func merge4(in []span4) []span4 {
	out := in[:0]
	for _, s := range in {
		if n := len(out); n > 0 && out[n-1].asn == s.asn && out[n-1].to != ^uint32(0) && out[n-1].to+1 == s.from {
			out[n-1].to = s.to
			continue
		}
		out = append(out, s)
	}
	return slices.Clip(out)
}

func merge6(in []span6) []span6 {
	out := in[:0]
	for _, s := range in {
		if n := len(out); n > 0 && out[n-1].asn == s.asn && out[n-1].to != ^uint64(0) && out[n-1].to+1 >= s.from {
			out[n-1].to = max(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return slices.Clip(out)
}

func four(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func upper(a netip.Addr) uint64 {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8])
}

// Lookup returns the network addr belongs to; false where the list does
// not say.
func (db *DB) Lookup(addr netip.Addr) (Network, bool) {
	if db == nil || !addr.IsValid() {
		return Network{}, false
	}
	addr = addr.Unmap()
	var asn uint32
	if addr.Is4() {
		a := four(addr)
		i, _ := slices.BinarySearchFunc(db.v4, a, func(s span4, a uint32) int {
			if s.from <= a {
				return -1
			}
			return 1
		})
		if i == 0 || a > db.v4[i-1].to {
			return Network{}, false
		}
		asn = db.v4[i-1].asn
	} else {
		a := upper(addr)
		i, _ := slices.BinarySearchFunc(db.v6, a, func(s span6, a uint64) int {
			if s.from <= a {
				return -1
			}
			return 1
		})
		if i == 0 || a > db.v6[i-1].to {
			return Network{}, false
		}
		asn = db.v6[i-1].asn
	}
	return Network{ASN: asn, Name: db.Name(asn)}, true
}

// Name returns a network's name, "" if the list names it not.
func (db *DB) Name(asn uint32) string {
	if db == nil {
		return ""
	}
	if i, ok := slices.BinarySearch(db.asns, asn); ok {
		return db.names[i]
	}
	return ""
}

// Blocks says how many blocks the list holds, for the log.
func (db *DB) Blocks() int { return len(db.v4) + len(db.v6) }

// Fetch downloads the list at url to path, read whole before it takes the
// place of what was there.
func Fetch(ctx context.Context, client *http.Client, url, path string) (*DB, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("asn: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asn: %s answered %s", url, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, fmt.Errorf("asn: %w", err)
	}
	if len(raw) > maxDownload {
		return nil, fmt.Errorf("asn: the list is larger than %d MB", maxDownload>>20)
	}
	db, err := Parse(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return db, nil
}

// Open reads the list kept at path.
func Open(path string) (*DB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}
