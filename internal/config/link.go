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

// DecodeLink parses and validates a share link. Surrounding whitespace is
// ignored and the scheme is matched case-insensitively.
func DecodeLink(link string) (Profile, error) {
	link = trimLink(link)
	if !IsLink(link) {
		return Profile{}, fmt.Errorf("%w: missing %s prefix", ErrBadLink, LinkScheme)
	}

	compressed, err := base64.RawURLEncoding.DecodeString(link[len(LinkScheme):])
	if err != nil {
		return Profile{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}

	r := flate.NewReader(bytes.NewReader(compressed))
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, MaxLinkProfileSize+1))
	if err != nil {
		return Profile{}, fmt.Errorf("%w: %v", ErrBadLink, err)
	}
	if len(raw) > MaxLinkProfileSize {
		return Profile{}, fmt.Errorf("%w: profile larger than %d bytes", ErrBadLink, MaxLinkProfileSize)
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
