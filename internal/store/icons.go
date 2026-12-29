// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// iconsDir has the pictures of subscriptions' pages, each under its name.
const iconsDir = "icons"

// IconName reports whether name is one that a page gives its picture (Subscription.Icon): the
// first 32 digits of its SHA-256, in small letters. A picture is kept in a file of that name.
func IconName(name string) bool {
	return len(name) == 32 && strings.Trim(name, "0123456789abcdef") == ""
}

func (s *Store) iconPath(name string) string {
	return filepath.Join(s.dir, iconsDir, name+".png")
}

// PutIcon keeps the picture called name.
func (s *Store) PutIcon(name string, png []byte) error {
	if !IconName(name) {
		return fmt.Errorf("store: %q is not the name of a picture", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Join(s.dir, iconsDir), dirMode); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return s.writeAs(s.iconPath(name), png)
}

// Icon returns the picture called name; ErrNotFound where it is not there.
func (s *Store) Icon(name string) ([]byte, error) {
	if !IconName(name) {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.iconPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return raw, err
}

// HasIcon reports whether the picture called name is there.
func (s *Store) HasIcon(name string) bool {
	if !IconName(name) {
		return false
	}
	_, err := os.Stat(s.iconPath(name))
	return err == nil
}

// DropIcons takes away the pictures that no subscription's page gives any more.
func (s *Store) DropIcons() {
	s.mu.Lock()
	defer s.mu.Unlock()
	there, err := os.ReadDir(filepath.Join(s.dir, iconsDir))
	if err != nil || len(there) == 0 {
		return
	}
	given := map[string]bool{}
	for _, sub := range s.readSubscriptions() {
		given[sub.Icon+".png"] = true
	}
	for _, e := range there {
		if strings.HasSuffix(e.Name(), ".png") && !given[e.Name()] {
			os.Remove(filepath.Join(s.dir, iconsDir, e.Name()))
		}
	}
}
