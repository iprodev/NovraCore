// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
)

// A backup made on one engine and taken by another gives it the same
// profiles, pages and settings; one that is not right changes nothing.
func TestBackup(t *testing.T) {
	ctx := context.Background()
	from := start(t)
	c := from.client(t)
	for _, p := range []config.Profile{testpeer.ExitsProfile("home", "a"), testpeer.ExitsProfile("sub-1", "b", "c")} {
		if err := from.store.PutProfile(p, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := from.store.PutSubscription("sub-1", store.Subscription{URL: "https://example.test/sub", Name: "Mine", Hours: 5}); err != nil {
		t.Fatal(err)
	}
	settings, err := from.store.Settings()
	if err != nil {
		t.Fatal(err)
	}
	settings.TUN.IPv4Only = true
	settings.Subscriptions.UserAgent = "v2rayNG/1.9"
	if err := from.store.PutSettings(settings); err != nil {
		t.Fatal(err)
	}

	var b Backup
	if err := c.Call(ctx, MethodBackupExport, nil, &b); err != nil {
		t.Fatal(err)
	}
	if b.Version != BackupVersion || len(b.Profiles) != 2 || b.Settings == nil || b.Made.IsZero() {
		t.Fatalf("the backup: %+v", b)
	}
	// As a file would carry it.
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var read Backup
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}

	to := start(t)
	tc := to.client(t)
	if err := to.store.PutProfile(testpeer.ExitsProfile("other", "d"), false); err != nil {
		t.Fatal(err)
	}

	// Not right: a profile twice; a version not known. Nothing changes.
	twice := read
	twice.Profiles = append(append([]BackupProfile{}, read.Profiles...), read.Profiles[0])
	if err := tc.Call(ctx, MethodBackupImport, BackupImportParams{Backup: twice, Replace: true}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("a profile twice: %v", err)
	}
	later := read
	later.Version = BackupVersion + 1
	if err := tc.Call(ctx, MethodBackupImport, BackupImportParams{Backup: later}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("a later version: %v", err)
	}
	if ps, _ := to.store.Profiles(); len(ps) != 1 {
		t.Fatalf("a backup refused changed the profiles: %d", len(ps))
	}

	// Taken beside what there is.
	var got BackupImportResult
	if err := tc.Call(ctx, MethodBackupImport, BackupImportParams{Backup: read}, &got); err != nil || got.Profiles != 2 || !got.Settings {
		t.Fatalf("imported: %+v, %v", got, err)
	}
	if ps, _ := to.store.Profiles(); len(ps) != 3 {
		t.Errorf("profiles: %d, want 3", len(ps))
	}
	if sub := to.store.Subscriptions()["sub-1"]; sub.URL != "https://example.test/sub" || sub.Name != "Mine" || sub.Hours != 5 {
		t.Errorf("the page: %+v", sub)
	}
	if s, _ := to.store.Settings(); !s.TUN.IPv4Only || s.Subscriptions.UserAgent != "v2rayNG/1.9" {
		t.Errorf("the settings: %+v", s)
	}

	// In the place of what there is, the settings left alone.
	s, _ := to.store.Settings()
	s.TUN.IPv4Only = false
	if err := to.store.PutSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := tc.Call(ctx, MethodBackupImport, BackupImportParams{Backup: read, Replace: true, NoSettings: true}, &got); err != nil || got.Settings {
		t.Fatalf("replaced: %+v, %v", got, err)
	}
	if ps, _ := to.store.Profiles(); len(ps) != 2 {
		t.Errorf("profiles after replacing: %d, want 2", len(ps))
	}
	if s, _ := to.store.Settings(); s.TUN.IPv4Only {
		t.Errorf("the settings were taken though they were not to be")
	}
}

// A user who is not the engine's own may not name the files it reads.
func TestBackupNamesNoFiles(t *testing.T) {
	ctx := context.Background()
	s := startWith(t, func(net.Conn) (Access, error) { return AccessUser, nil })
	c := s.client(t)
	var b Backup
	if err := c.Call(ctx, MethodBackupExport, nil, &b); err != nil {
		t.Fatal(err)
	}
	b.Settings.Routing.Lists = map[string]string{"mine": "/etc/shadow"}
	if err := c.Call(ctx, MethodBackupImport, BackupImportParams{Backup: b}, nil); codeOf(err) != CodeNotAllowed {
		t.Errorf("naming a file: %v", err)
	}
}

// geo.reset takes away a list downloaded, so the one built in is read.
func TestGeoReset(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)
	dir := filepath.Join(s.store.Dir(), "geo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// What is built in, put where a download goes.
	for _, k := range []geo.Kind{geo.KindSite, geo.KindIP} {
		data, _, err := geo.Files{}.Read(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, string(k)+".dat"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	origins := func() map[geo.Kind]string {
		t.Helper()
		var info GeoInfoResult
		if err := c.Call(ctx, MethodGeoInfo, nil, &info); err != nil {
			t.Fatal(err)
		}
		out := map[geo.Kind]string{}
		for _, f := range info.Files {
			out[f.Kind] = f.Origin
		}
		return out
	}
	if o := origins(); o[geo.KindSite] == geo.BuiltIn || o[geo.KindIP] == geo.BuiltIn {
		t.Fatalf("the files put there are not read: %v", o)
	}
	if err := c.Call(ctx, MethodGeoReset, GeoResetParams{Kind: "nothing"}, nil); codeOf(err) != CodeInvalidParams {
		t.Errorf("a kind not known: %v", err)
	}
	if err := c.Call(ctx, MethodGeoReset, GeoResetParams{Kind: "geoip"}, nil); err != nil {
		t.Fatal(err)
	}
	if o := origins(); o[geo.KindSite] == geo.BuiltIn || o[geo.KindIP] != geo.BuiltIn {
		t.Errorf("after geoip: %v", o)
	}
	if err := c.Call(ctx, MethodGeoReset, nil, nil); err != nil {
		t.Fatal(err)
	}
	if o := origins(); o[geo.KindSite] != geo.BuiltIn || o[geo.KindIP] != geo.BuiltIn {
		t.Errorf("after both: %v", o)
	}
	if err := c.Call(ctx, MethodGeoReset, nil, nil); err != nil {
		t.Errorf("nothing left to take away: %v", err)
	}
}
