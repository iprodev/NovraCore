// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/store"
)

// BackupVersion is the version of the backups this engine makes, and the
// newest it takes.
const BackupVersion = 1

// Backup is what backup.export gives and backup.import takes: the profiles
// with the pages they came from, and the settings. Profiles carry their
// keys: a backup is as secret as the links it holds.
type Backup struct {
	Version  int              `json:"novra_backup"`
	Made     time.Time        `json:"made,omitzero"`
	Profiles []BackupProfile  `json:"profiles"`
	Settings *config.Settings `json:"settings,omitempty"`
}

// BackupProfile is a profile in a backup, and the page it came from.
type BackupProfile struct {
	Profile      config.Profile      `json:"profile"`
	Subscription *store.Subscription `json:"subscription,omitempty"`
}

// BackupImportParams are the parameters of backup.import.
type BackupImportParams struct {
	Backup Backup `json:"backup"`
	// Replace takes away the profiles the backup does not hold; without
	// it they stay. Profiles of the same ID are replaced either way.
	Replace bool `json:"replace,omitempty"`
	// NoSettings leaves the settings as they are.
	NoSettings bool `json:"no_settings,omitempty"`
}

// BackupImportResult is what backup.import did.
type BackupImportResult struct {
	Profiles int  `json:"profiles"`
	Settings bool `json:"settings"`
}

func (s *Server) exportBackup() (Backup, error) {
	profiles, err := s.Store.Profiles()
	if err != nil {
		return Backup{}, err
	}
	settings, err := s.Store.Settings()
	if err != nil {
		return Backup{}, err
	}
	subs := s.Store.Subscriptions()
	b := Backup{Version: BackupVersion, Made: time.Now().UTC().Truncate(time.Second), Settings: &settings, Profiles: []BackupProfile{}}
	for _, p := range profiles {
		bp := BackupProfile{Profile: p}
		if sub, ok := subs[p.ID]; ok {
			bp.Subscription = &sub
		}
		b.Profiles = append(b.Profiles, bp)
	}
	return b, nil
}

// importBackup checks the whole backup before it changes anything.
func (s *Server) importBackup(access Access, p BackupImportParams) (BackupImportResult, error) {
	b := p.Backup
	if b.Version < 1 || b.Version > BackupVersion {
		return BackupImportResult{}, &Error{Code: CodeInvalid, Message: fmt.Sprintf("not a Novra backup this version can read (version %d)", b.Version)}
	}
	ids := map[string]bool{}
	for i, bp := range b.Profiles {
		if err := bp.Profile.Validate(); err != nil {
			return BackupImportResult{}, &Error{Code: CodeInvalid, Message: fmt.Sprintf("profile %d: %v", i+1, err)}
		}
		if ids[bp.Profile.ID] {
			return BackupImportResult{}, &Error{Code: CodeInvalid, Message: fmt.Sprintf("profile %q is in the backup twice", bp.Profile.ID)}
		}
		ids[bp.Profile.ID] = true
	}
	settings := !p.NoSettings && b.Settings != nil
	if settings {
		if err := b.Settings.Validate(); err != nil {
			return BackupImportResult{}, &Error{Code: CodeInvalid, Message: "settings: " + err.Error()}
		}
		if access != AccessAll {
			current, err := s.Store.Settings()
			if err != nil {
				return BackupImportResult{}, err
			}
			if !maps.Equal(current.Routing.Lists, b.Settings.Routing.Lists) {
				return BackupImportResult{}, &Error{Code: CodeNotAllowed, Message: "routing.lists: the engine reads these files with its own rights, so only its own user or root may name them"}
			}
		}
	}

	defer s.lookForIcons()
	if p.Replace {
		kept, err := s.Store.Profiles()
		if err != nil {
			return BackupImportResult{}, err
		}
		for _, k := range kept {
			if !ids[k.ID] {
				if err := s.Store.DeleteProfile(k.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
					return BackupImportResult{}, err
				}
			}
		}
	}
	for _, bp := range b.Profiles {
		if err := s.Store.PutProfile(bp.Profile, true); err != nil {
			return BackupImportResult{}, err
		}
		sub := store.Subscription{}
		if bp.Subscription != nil {
			sub = *bp.Subscription
		}
		if err := s.Store.PutSubscription(bp.Profile.ID, sub); err != nil {
			return BackupImportResult{}, err
		}
	}
	if settings {
		if err := s.Store.PutSettings(*b.Settings); err != nil {
			return BackupImportResult{}, err
		}
		if s.Engine != nil {
			s.Engine.ApplyDNSTunnel(b.Settings.DNSTunnel)
			s.Engine.ApplyBrowser(b.Settings.Ways)
			s.Engine.ApplyCDN(b.Settings.CDN)
			s.Engine.ApplyWARP(b.Settings.WARP)
			s.Engine.ApplyWays(b.Settings.Ways)
		}
	}
	return BackupImportResult{Profiles: len(b.Profiles), Settings: settings}, nil
}
