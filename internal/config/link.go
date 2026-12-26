// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
)

// LinkScheme prefixes every share link.
const LinkScheme = "novra://"

// MaxLinkProfileSize caps the decompressed size of a profile read from a
// link, so a hostile link cannot exhaust memory.
const MaxLinkProfileSize = 64 << 10

// ErrBadLink is wrapped by every error DecodeLink returns.
var ErrBadLink = errors.New("config: invalid share link")

// EncodeLink validates p and returns its share link: the scheme followed by
// unpadded base64url of the DEFLATE-compressed profile JSON.
func EncodeLink(p Profile) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	p.Chains = slices.Clone(p.Chains)
	for i := range p.Chains {
		p.Chains[i].Old = false // what this device knows, not whoever it is for
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("config: encode profile: %w", err)
	}

	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(raw); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return LinkScheme + base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// trimLink takes away what a link picks up on its way from one program to
// another without being part of it: white space around it, and quotation
// marks, which a keyboard may also have turned into typographic ones that
// a shell does not take for quotation marks.
func trimLink(link string) string {
	return strings.Trim(link, " \t\r\n\"'`\u2018\u2019\u201a\u201c\u201d\u201e\u00ab\u00bb")
}

// IsLink reports whether s is meant as a share link: it begins the way
// links do, whatever comes after.
func IsLink(s string) bool {
	s = trimLink(s)
	return len(s) >= len(LinkScheme) && strings.EqualFold(s[:len(LinkScheme)], LinkScheme)
}

// A PageLink is a link that says too where its profiles are fetched from
// again, for a page to offer: opened, it gives them at once, whether or not
// the page can be reached then, and they are kept fresh from there. It is
// the links the page gives, a dot between two, then the page's address as
// the parameter sub, and as name what the page calls them, if anything:
// novra://A.B?sub=https%3A%2F%2F…&name=….
type PageLink struct {
	Profiles []Profile
	// Page is the address they are fetched from, "" for a plain link.
	Page string
	Name string
}

// maxLinkProfiles is the most profiles a link may hold, and maxPage how
// long a page's address may be.
const (
	maxLinkProfiles = 64
	maxPage         = 2048
)

// EncodePageLink makes a PageLink of the links a page gives.
func EncodePageLink(page, name string, links []string) (string, error) {
	var b strings.Builder
	b.WriteString(LinkScheme)
	for i, l := range links {
		if _, err := DecodeLink(l); err != nil {
			return "", err
		}
		if i > 0 {
			b.WriteByte('.')
		}
		payload, _, _ := strings.Cut(trimLink(l)[len(LinkScheme):], "?")
		b.WriteString(payload)
	}
	v := url.Values{"sub": {page}}
	if name != "" {
		v.Set("name", name)
	}
	b.WriteString("?" + v.Encode())
	if _, err := DecodePageLink(b.String()); err != nil {
		return "", err
	}
	return b.String(), nil
}

// DecodePageLink reads a link of either kind.
func DecodePageLink(link string) (PageLink, error) {
	link = trimLink(link)
	if !IsLink(link) {
		return PageLink{}, fmt.Errorf("%w: missing %s prefix", ErrBadLink, LinkScheme)
	}
	payloads, query, _ := strings.Cut(link[len(LinkScheme):], "?")
	// A program that takes the link for an address with a host may end the
	// host with a slash.
	payloads = strings.TrimSuffix(payloads, "/")
	v, err := url.ParseQuery(query)
	if err != nil {
		return PageLink{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}
	l := PageLink{Page: v.Get("sub"), Name: v.Get("name")}
	if l.Page != "" {
		u, err := url.Parse(l.Page)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(l.Page) > maxPage {
			return PageLink{}, fmt.Errorf("%w: what it says its page is, is no page's address", ErrBadLink)
		}
	}
	all := strings.Split(payloads, ".")
	if len(all) > maxLinkProfiles {
		return PageLink{}, fmt.Errorf("%w: it holds %d profiles, more than %d", ErrBadLink, len(all), maxLinkProfiles)
	}
	for _, payload := range all {
		p, err := decodePayload(payload)
		if err != nil {
			return PageLink{}, err
		}
		l.Profiles = append(l.Profiles, p)
	}
	return l, nil
}

// DecodeLink parses and validates a share link, a short one too. Surrounding
// whitespace is ignored and the scheme is matched case-insensitively. Of a
// PageLink it gives the first profile.
func DecodeLink(link string) (Profile, error) {
	l, err := DecodePageLink(link)
	if err != nil {
		return Profile{}, err
	}
	return l.Profiles[0], nil
}

// errTooLarge is why a profile that is too large is not read.
var errTooLarge = fmt.Errorf("profile larger than %d bytes", MaxLinkProfileSize)

// inflate gives the JSON of the profile in what a link of EncodeLink holds.
func inflate(compressed []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(compressed))
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, MaxLinkProfileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxLinkProfileSize {
		return nil, errTooLarge
	}
	return raw, nil
}

func decodePayload(payload string) (Profile, error) {
	compressed, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Profile{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}

	unpack := inflate
	if isShort(compressed) {
		unpack = unpackShort
	}
	raw, err := unpack(compressed)
	if err != nil {
		return Profile{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}

	var p Profile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}
	if err := p.Validate(); err != nil {
		return Profile{}, fmt.Errorf("%w: %w", ErrBadLink, err)
	}
	return p, nil
}
