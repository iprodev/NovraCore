// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exampleFile is the configuration the architecture document shows, with
// real keys.
func exampleFile(t *testing.T) *File {
	t.Helper()
	u, err := NewUser("hemn")
	if err != nil {
		t.Fatal(err)
	}
	u.Quota, u.Expires = 50e9, "2027-01-31"
	return &File{
		Exit: Exit{Mode: ModeRelay},
		Inbounds: []Inbound{
			{Type: InboundTLS, Listen: ":443", Address: "203.0.113.7:443", Name: "example.com", Certificate: CertSelf},
			{Type: InboundDNS, Listen: ":53", Zone: "t.example.com", Resolvers: []string{"8.8.8.8", "1.1.1.1"}},
		},
		Users: []User{u},
		API:   &API{Listen: "127.0.0.1:8090", Token: NewToken()},
	}
}

func TestTheFileGoesAndComesBack(t *testing.T) {
	f := exampleFile(t)
	if err := f.Validate(); err != nil {
		t.Fatalf("the example is refused: %v", err)
	}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"quota": "50GB"`) || !strings.Contains(string(b), `"expires": "2027-01-31"`) {
		t.Errorf("written as\n%s", b)
	}
	back, err := ParseFile(b)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	again, _ := back.Marshal()
	if string(again) != string(b) {
		t.Errorf("read back differently:\n%s\nwant\n%s", again, b)
	}
	if _, err := ParseFile([]byte(`{"inbounds":[{"type":"dns","zone":"t.example.com"}],"users":[],"unknown":1}`)); !errors.Is(err, ErrConfig) {
		t.Errorf("an unknown field: %v", err)
	}
	// What answers kept for twin queries may take, and names plain.
	with, err := ParseFile([]byte(`{"exit":{"plain_names":true},"inbounds":[{"type":"dns","zone":"t.example.com","twin_memory_mb":128,"twin_memory_client_mb":8}],"users":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if all, client := with.Inbounds[0].twinMemory(); all != 128<<20 || client != 8<<20 || !with.Exit.PlainNames {
		t.Errorf("read as %d and %d bytes, plain names %v", all, client, with.Exit.PlainNames)
	}
}

func TestWhatTheFileMayNotSay(t *testing.T) {
	other, _ := NewUser("other")
	bad := map[string]func(f *File){
		"no inbound, no api": func(f *File) { f.Inbounds, f.API = nil, nil },
		"all off, no api":    func(f *File) { f.Inbounds[0].Disabled, f.Inbounds[1].Disabled, f.API = true, true, nil },
		"unknown inbound":    func(f *File) { f.Inbounds[0].Type = "vless" },
		"two on one port": func(f *File) {
			f.Inbounds[1].Type, f.Inbounds[1].Zone, f.Inbounds[1].Resolvers, f.Inbounds[1].Listen, f.Inbounds[1].Name = InboundTLS, "", nil, ":443", "b.example.com"
		},
		"tls without a name":    func(f *File) { f.Inbounds[0].Name, f.Inbounds[0].Address = "", "" },
		"tls name an address":   func(f *File) { f.Inbounds[0].Name = "203.0.113.7" },
		"acme without a name":   func(f *File) { f.Inbounds[0].Name, f.Inbounds[0].Certificate = "", CertACME },
		"cert without its key":  func(f *File) { f.Inbounds[0].Certificate = "/etc/cert.pem" },
		"bad decoy":             func(f *File) { f.Inbounds[0].Decoy = "nowhere" },
		"zone on tls":           func(f *File) { f.Inbounds[0].Zone = "t.example.com" },
		"name on dns":           func(f *File) { f.Inbounds[1].Name = "example.com" },
		"bad zone":              func(f *File) { f.Inbounds[1].Zone = "bad..zone" },
		"bad resolver":          func(f *File) { f.Inbounds[1].Resolvers = []string{"ftp://x"} },
		"bad name":              func(f *File) { f.Users[0].Name = "a b" },
		"keyless name":          func(f *File) { f.Users[0].Name = KeylessName },
		"same name twice":       func(f *File) { other.Name = f.Users[0].Name; f.Users = append(f.Users, other) },
		"same key twice":        func(f *File) { other.Key = f.Users[0].Key; f.Users = append(f.Users, other) },
		"bad key":               func(f *File) { f.Users[0].Key = "00" },
		"bad expiry":            func(f *File) { f.Users[0].Expires = "next week" },
		"hiding the name":       func(f *File) { f.Users[0].Hide = []string{"name"} },
		"short token":           func(f *File) { f.API.Token = "short" },
		"api without a port":    func(f *File) { f.API.Listen = "127.0.0.1" },
		"pipe without upstream": func(f *File) { f.Exit.Mode = ModePipe },
		"relay with upstream":   func(f *File) { f.Exit.Upstream = "1.2.3.4:1080" },
		"bad log":               func(f *File) { f.Log = "loud" },
		"twin memory on tls":    func(f *File) { f.Inbounds[0].TwinMemoryMB = 64 },
		"twin memory below 0":   func(f *File) { f.Inbounds[1].TwinMemoryMB = -1 },
		"twin memory too much":  func(f *File) { f.Inbounds[1].TwinMemoryMB = maxTwinMemoryMB + 1 },
		"a client over all": func(f *File) {
			f.Inbounds[1].TwinMemoryMB, f.Inbounds[1].TwinMemoryClientMB = 16, 32
		},
	}
	for name, mutate := range bad {
		f := exampleFile(t)
		mutate(f)
		if err := f.Validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v, want ErrConfig", name, err)
		}
	}
}

func TestBytes(t *testing.T) {
	for in, want := range map[string]Bytes{
		"50GB": 50e9, "50 gb": 50e9, "1.5TB": 1.5e12, "500MB": 500e6, "2GiB": 2 << 30, "1024": 1024, "0": 0, "10KB": 10e3,
	} {
		if got, err := ParseBytes(in); err != nil || got != want {
			t.Errorf("ParseBytes(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "GB", "-1GB", "lots", "1e30TB"} {
		if _, err := ParseBytes(bad); err == nil {
			t.Errorf("ParseBytes(%q) took it", bad)
		}
	}
	var b Bytes
	if err := json.Unmarshal([]byte(`123`), &b); err != nil || b != 123 {
		t.Errorf("a number: %d, %v", b, err)
	}
	for v, want := range map[Bytes]string{50e9: `"50GB"`, 1234: `1234`, 0: `0`, 2e6: `"2MB"`} {
		if got, _ := json.Marshal(v); string(got) != want {
			t.Errorf("%d is written %s, want %s", v, got, want)
		}
	}
}

func TestExpires(t *testing.T) {
	end, err := ParseExpires("2027-01-31")
	if err != nil || !end.Equal(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("a date runs to the end of that day: %v, %v", end, err)
	}
	if at, err := ParseExpires("2027-01-31T12:00:00+03:30"); err != nil || !at.Equal(time.Date(2027, 1, 31, 8, 30, 0, 0, time.UTC)) {
		t.Errorf("a time: %v, %v", at, err)
	}
	if never, err := ParseExpires(""); err != nil || !never.IsZero() {
		t.Errorf("empty is never: %v, %v", never, err)
	}
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	if got := expiresAfter(time.Time{}, now, 30); got != "2027-01-09T15:00:00Z" {
		t.Errorf("30 days from now: %s", got)
	}
	if got := expiresAfter(now.AddDate(0, 0, 5), now, 30); got != "2027-01-14T15:00:00Z" {
		t.Errorf("30 days after a time not yet run out: %s", got)
	}
}

func TestWrittenInOneStep(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	f := exampleFile(t)
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("a new file: %v, %v", fi.Mode(), err)
	}
	os.Chmod(path, 0o640)
	f.Users[0].Note = "changed"
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("the mode was not kept: %v", fi.Mode())
	}
	back, err := ReadFile(path)
	if err != nil || back.Users[0].Note != "changed" {
		t.Errorf("read back: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
	f.Users[0].Name = "a b"
	if err := f.WriteFile(path); !errors.Is(err, ErrConfig) {
		t.Errorf("an invalid file was written: %v", err)
	}
}
