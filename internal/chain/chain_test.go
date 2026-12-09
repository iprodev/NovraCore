// SPDX-License-Identifier: AGPL-3.0-or-later

package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// fake is a stage that records its lifecycle in a shared log.
type fake struct {
	name    string
	caps    transport.Capability
	log     *[]string
	warmErr error
}

func (f *fake) Name() string                       { return f.name }
func (f *fake) Capabilities() transport.Capability { return f.caps }
func (f *fake) Close() error                       { *f.log = append(*f.log, "close "+f.name); return nil }
func (f *fake) Warm(context.Context) error         { *f.log = append(*f.log, "warm "+f.name); return f.warmErr }
func (f *fake) DialStream(context.Context, transport.Address) (net.Conn, error) {
	return nil, nil
}

type fakes struct {
	log      []string
	failNew  string
	failWarm string
}

func (fs *fakes) spec(kind transport.Kind, name string, req, prov transport.Capability) transport.Spec {
	return transport.Spec{Kind: kind, Name: name, Requires: req, Provides: prov,
		New: func(_ context.Context, _ transport.Env, below transport.Stage, _ json.RawMessage) (transport.Stage, error) {
			if name == fs.failNew {
				return nil, errors.New("boom")
			}
			fs.log = append(fs.log, "new "+name)
			f := &fake{name: name, caps: prov, log: &fs.log}
			if name == fs.failWarm {
				f.warmErr = errors.New("cold")
			}
			return f, nil
		}}
}

func (fs *fakes) registry(t *testing.T) *transport.Registry {
	t.Helper()
	r := transport.NewRegistry()
	for _, s := range []transport.Spec{
		fs.spec(transport.KindCarrier, "c", 0, transport.CapLink),
		fs.spec(transport.KindWire, "w", transport.CapLink, transport.CapLink),
		fs.spec(transport.KindSession, "s", transport.CapLink, transport.CapTunnel),
		fs.spec(transport.KindExit, "e", transport.CapTunnel, transport.CapStream),
	} {
		if err := r.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func fullChain() config.Chain {
	return config.Chain{
		Exit:    config.Stage{Type: "e"},
		Session: &config.Stage{Type: "s"},
		Wire:    &config.Stage{Type: "w"},
		Carrier: config.Stage{Type: "c"},
	}
}

func TestBuildOrder(t *testing.T) {
	fs := &fakes{}
	ch, err := Build(context.Background(), fs.registry(t), transport.Env{}, fullChain())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Dialer(); err != nil {
		t.Error(err)
	}
	if ch.String() != "e > s > w > c" {
		t.Errorf("String() = %q", ch.String())
	}
	ch.Close()
	want := []string{
		"new c", "new w", "new s", "new e",
		"warm c", "warm w", "warm s", "warm e",
		"close e", "close s", "close w", "close c",
	}
	if !reflect.DeepEqual(fs.log, want) {
		t.Errorf("lifecycle:\n got %v\nwant %v", fs.log, want)
	}
}

func TestBuildFailuresCloseWhatWasBuilt(t *testing.T) {
	fs := &fakes{failNew: "s"}
	if _, err := Build(context.Background(), fs.registry(t), transport.Env{}, fullChain()); err == nil {
		t.Fatal("Build succeeded with a failing factory")
	}
	if want := []string{"new c", "new w", "close w", "close c"}; !reflect.DeepEqual(fs.log, want) {
		t.Errorf("after factory failure: %v, want %v", fs.log, want)
	}

	fs = &fakes{failWarm: "s"}
	if _, err := Build(context.Background(), fs.registry(t), transport.Env{}, fullChain()); err == nil {
		t.Fatal("Build succeeded with a failing warm-up")
	}
	if last := fs.log[len(fs.log)-4:]; !reflect.DeepEqual(last, []string{"close e", "close s", "close w", "close c"}) {
		t.Errorf("after warm failure: %v", fs.log)
	}
}

func TestBuildRejectsUnknownAndInvalid(t *testing.T) {
	fs := &fakes{}
	c := fullChain()
	c.Exit.Type = "nope"
	if _, err := Build(context.Background(), fs.registry(t), transport.Env{}, c); !errors.Is(err, transport.ErrUnknown) {
		t.Errorf("unknown stage: %v", err)
	}
	c = fullChain()
	c.Session = nil // exit needs a tunnel, the wire offers a link
	c.Wire = nil
	if _, err := Build(context.Background(), fs.registry(t), transport.Env{}, c); !errors.Is(err, transport.ErrBadChain) {
		t.Errorf("invalid chain: %v", err)
	}
	if len(fs.log) != 0 {
		t.Errorf("stages were built for an invalid chain: %v", fs.log)
	}
}

func TestBuiltinRegistry(t *testing.T) {
	r := builtin.Registry()
	for _, kind := range []transport.Kind{transport.KindCarrier, transport.KindWire, transport.KindSession, transport.KindExit} {
		if len(r.Names(kind)) == 0 {
			t.Errorf("no built-in %s", kind)
		}
	}
	if got := strings.Join(r.Names(transport.KindExit), ","); got != "relay,socks5,warp-masque,warp-masque-h2,warp-wg" {
		t.Errorf("built-in exits = %s", got)
	}
	if got := strings.Join(r.Names(transport.KindCarrier), ","); got != "direct,dns" {
		t.Errorf("built-in carriers = %s", got)
	}
}
