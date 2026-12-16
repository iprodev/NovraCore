// SPDX-License-Identifier: AGPL-3.0-or-later

package geo

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed data/site.dat.gz
var builtinSite []byte

//go:embed data/ip.dat.gz
var builtinIP []byte

//go:embed data/SOURCES
var builtinSources string

// Sources says where the lists that come with Novra were taken from.
func Sources() string { return builtinSources }

// A Kind is one of the two kinds of list file.
type Kind string

// The kinds, and the names of their files in a Files directory.
const (
	KindSite Kind = "geosite" // names
	KindIP   Kind = "geoip"   // addresses
)

func (k Kind) file() string { return string(k) + ".dat" }

// Files are where lists are read from: a file of each kind in Dir, where
// one was put there (by Update, or by hand), and else the lists that come
// with Novra. The zero value reads those alone.
type Files struct {
	Dir string
}

// BuiltIn is where a list that comes with Novra is said to come from.
const BuiltIn = "built in"

// Read returns the file of a kind, and where it came from: BuiltIn, or
// its path.
func (f Files) Read(k Kind) ([]byte, string, error) {
	if f.Dir != "" {
		path := filepath.Join(f.Dir, k.file())
		b, err := os.ReadFile(path)
		if err == nil {
			return b, path, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, "", err
		}
	}
	packed := builtinSite
	if k == KindIP {
		packed = builtinIP
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, "", err
	}
	b, err := io.ReadAll(z)
	return b, BuiltIn, err
}

// ReadExt returns a file a rule names as ext:FILE:TAG, which is in Dir.
// Only a name is taken, not a path: an engine that runs as root reads it
// with root's rights, for whoever wrote the rule.
func (f Files) ReadExt(name string) ([]byte, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("geo: %q: name a file in the directory of lists, without a path", name)
	}
	if f.Dir == "" {
		return nil, fmt.Errorf("geo: %q: there is no directory of lists", name)
	}
	b, err := os.ReadFile(filepath.Join(f.Dir, name))
	if len(b) > maxFile {
		return nil, fmt.Errorf("geo: %s is larger than %d MB", name, maxFile>>20)
	}
	return b, err
}

// Where lists are downloaded from when nothing else is said: v2fly's.
const (
	DefaultSiteURL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	DefaultIPURL   = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
)

// DefaultURL is where a kind of list is downloaded from when nothing else
// is said.
func DefaultURL(k Kind) string {
	if k == KindIP {
		return DefaultIPURL
	}
	return DefaultSiteURL
}

// About is what is known of the list file of a kind.
type About struct {
	Kind Kind `json:"kind"`
	// Origin is BuiltIn, or the path of the file that took its place.
	Origin   string    `json:"origin"`
	Size     int       `json:"size"`
	Tags     int       `json:"tags"`
	Modified time.Time `json:"modified,omitzero"`
}

// About says which list files are read, of both kinds.
func (f Files) About() ([]About, error) {
	var out []About
	for _, k := range []Kind{KindSite, KindIP} {
		data, origin, err := f.Read(k)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		t, err := tags(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", origin, err)
		}
		a := About{Kind: k, Origin: origin, Size: len(data), Tags: len(t)}
		if origin != BuiltIn {
			if info, err := os.Stat(origin); err == nil {
				a.Modified = info.ModTime().UTC()
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// maxFile bounds a list that is downloaded.
const maxFile = 64 << 20

// Info is what Update says of a file it put in place.
type Info struct {
	Kind  Kind      `json:"kind"`
	URL   string    `json:"url"`
	Size  int       `json:"size"`
	Tags  int       `json:"tags"`
	Taken time.Time `json:"taken"`
}

// Update downloads a file of a kind from url with client, sees that it
// reads as one and has tags, and puts it in f.Dir in one step, where it
// takes the place of the list that comes with Novra.
func (f Files) Update(ctx context.Context, client *http.Client, k Kind, url string) (Info, error) {
	if k != KindSite && k != KindIP {
		return Info{}, fmt.Errorf("geo: no kind %q", k)
	}
	info, err := f.put(ctx, client, url, k.file(), k)
	info.Kind = k
	return info, err
}

// UpdateExt downloads a list file that rules name as ext:NAME:TAG, of
// either kind, and puts it in f.Dir as name.
func (f Files) UpdateExt(ctx context.Context, client *http.Client, name, url string) (Info, error) {
	if err := CheckExtName(name); err != nil {
		return Info{}, err
	}
	return f.put(ctx, client, url, name, "")
}

// CheckExtName checks the name of a list file rules name as ext:NAME:TAG:
// a file name ending in .dat, not one of the two the lists of each kind
// are read from.
func CheckExtName(name string) error {
	if len(name) > 64 || !strings.HasSuffix(name, ".dat") || name == KindSite.file() || name == KindIP.file() ||
		strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_.") != "" || strings.HasPrefix(name, ".") {
		return fmt.Errorf("geo: %q: a file name of letters, digits, - _ and ., ending in .dat, not geosite.dat or geoip.dat", name)
	}
	return nil
}

// RemoveExt removes a list file put there by UpdateExt.
func (f Files) RemoveExt(name string) error {
	if err := CheckExtName(name); err != nil || f.Dir == "" {
		return err
	}
	err := os.Remove(filepath.Join(f.Dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// put downloads url, sees that it reads as a list file of kind k (either,
// if ""), and puts it in f.Dir as name in one step.
func (f Files) put(ctx context.Context, client *http.Client, url, name string, k Kind) (Info, error) {
	if f.Dir == "" {
		return Info{}, errors.New("geo: there is no directory to put lists in")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Info{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("geo: %s answered %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFile+1))
	if err != nil {
		return Info{}, err
	}
	if len(b) > maxFile {
		return Info{}, fmt.Errorf("geo: %s is larger than %d MB", url, maxFile>>20)
	}
	if len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err == nil {
			if unpacked, err := io.ReadAll(io.LimitReader(z, maxFile+1)); err == nil && len(unpacked) <= maxFile {
				b = unpacked
			}
		}
	}
	tags, err := tags(b)
	kind := k
	if err == nil && len(tags) > 0 {
		// Every list is read, as the routing rules would read it.
		switch k {
		case KindSite:
			_, err = Sites(b, tags)
		case KindIP:
			_, err = IPs(b, tags)
		default:
			if _, err = Sites(b, tags); err == nil {
				kind = KindSite
			} else if _, err = IPs(b, tags); err == nil {
				kind = KindIP
			}
		}
	}
	if err != nil || len(tags) == 0 {
		if k != "" {
			return Info{}, fmt.Errorf("geo: what %s gave is not a %s file", url, k.file())
		}
		return Info{}, fmt.Errorf("geo: what %s gave is not a list file (geosite or geoip)", url)
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return Info{}, err
	}
	tmp, err := os.CreateTemp(f.Dir, "."+name+".*")
	if err != nil {
		return Info{}, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return Info{}, err
	}
	if err := tmp.Close(); err != nil {
		return Info{}, err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return Info{}, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(f.Dir, name)); err != nil {
		return Info{}, err
	}
	return Info{Kind: kind, URL: url, Size: len(b), Tags: len(tags), Taken: time.Now().UTC()}, nil
}

// AboutFile is what is known of a list file in f.Dir: its kind, size,
// tags and when it was put there; an error if it is not there or does not
// read.
func (f Files) AboutFile(name string) (About, error) {
	b, err := os.ReadFile(filepath.Join(f.Dir, name))
	if err != nil {
		return About{}, err
	}
	t, err := tags(b)
	if err != nil {
		return About{}, err
	}
	a := About{Origin: filepath.Join(f.Dir, name), Size: len(b), Tags: len(t)}
	if _, err := Sites(b, t[:1]); err == nil {
		a.Kind = KindSite
	} else {
		a.Kind = KindIP
	}
	if info, err := os.Stat(a.Origin); err == nil {
		a.Modified = info.ModTime().UTC()
	}
	return a, nil
}

// Forget removes a downloaded file of a kind, so that the list that comes
// with Novra is read again.
func (f Files) Forget(k Kind) error {
	if f.Dir == "" {
		return nil
	}
	err := os.Remove(filepath.Join(f.Dir, k.file()))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
