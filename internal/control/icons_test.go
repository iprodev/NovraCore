// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/testpeer"
)

// iconPage is a panel's page of one customer, with a picture.
type iconPage struct {
	*httptest.Server
	mu    sync.Mutex
	name  string // what Novra-Icon says
	icon  func(w http.ResponseWriter)
	asked int // for the picture
}

func (p *iconPage) set(name string, icon func(w http.ResponseWriter)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.name, p.icon, p.asked = name, icon, 0
}

func (p *iconPage) times() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// url is the page's address, with the pin of its certificate.
func (p *iconPage) url() string {
	sum := sha256.Sum256(p.Certificate().Raw)
	return p.URL + "/s/token#pin=" + hex.EncodeToString(sum[:])
}

func newIconPage(t *testing.T, profile config.Profile) *iconPage {
	t.Helper()
	link, err := config.EncodeLink(profile)
	if err != nil {
		t.Fatal(err)
	}
	p := &iconPage{}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		name, icon := p.name, p.icon
		if r.URL.Path == "/s/token/icon" {
			p.asked++
		}
		p.mu.Unlock()
		switch r.URL.Path {
		case "/s/token":
			if name != "" {
				w.Header().Set("Novra-Icon", name)
			}
			fmt.Fprintln(w, link)
		case "/s/token/icon":
			if got := r.Header.Get("Accept"); got != "image/png" {
				t.Errorf("the picture was asked for with Accept %q", got)
			}
			icon(w)
		default:
			t.Errorf("asked for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

// picture is a PNG of side pixels a side, and its name.
func picture(t *testing.T, side int, c color.Color) (b []byte, name string) {
	t.Helper()
	m := image.NewNRGBA(image.Rect(0, 0, side, side))
	for y := range side {
		for x := range side {
			m.Set(x, y, c)
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, m); err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), nameOf(out.Bytes())
}

func nameOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:32]
}

func gives(b []byte) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.Write(b) }
}

// keeping has s keep its subscriptions until the test is over.
func keeping(t *testing.T, s *service) {
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.srv.KeepSubscriptions(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
}

// shown is the icon the list says the profile has.
func shown(t *testing.T, c *Client, id string) string {
	t.Helper()
	var list []ProfileSummary
	if err := c.Call(context.Background(), MethodProfilesList, nil, &list); err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID == id && p.Subscription != nil {
			return p.Subscription.Icon
		}
	}
	t.Fatalf("%s is not there: %+v", id, list)
	return ""
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for until := time.Now().Add(20 * time.Second); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("not so: %s", what)
		}
	}
}

// A page's picture is fetched after the page, which does not wait for it, and once: not
// again while the page names the same. The app is told, and has it from the engine. Another
// takes its place, and one the page no longer names is gone.
func TestASubscriptionsIcon(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)
	keeping(t, s)
	page := newIconPage(t, testpeer.ExitsProfile("novra-c1", "a"))
	teal, name := picture(t, 192, color.NRGBA{R: 20, G: 180, B: 170, A: 255})
	come := make(chan struct{})
	page.set(name, func(w http.ResponseWriter) { <-come; w.Write(teal) })

	watcher := s.client(t)
	if _, err := watcher.Subscribe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: page.url()}, nil); err != nil {
		t.Fatalf("a page whose picture does not come: %v", err)
	}
	eventually(t, "the picture is asked for", func() bool { return page.times() == 1 })
	if got := shown(t, c, "novra-c1"); got != "" {
		t.Errorf("before it came the icon is %q", got)
	}
	close(come)
	for told := false; !told; {
		select {
		case u := <-watcher.Events():
			told = u.Profile == "novra-c1"
		case <-time.After(20 * time.Second):
			t.Fatal("the app is not told of the picture")
		}
	}
	if got := shown(t, c, "novra-c1"); got != name {
		t.Fatalf("the icon is %q, not %q", got, name)
	}
	var got IconResult
	if err := c.Call(ctx, MethodSubscriptionsIcon, IconParams{Icon: name}, &got); err != nil || !bytes.Equal(got.PNG, teal) {
		t.Fatalf("the picture: %d bytes, %v", len(got.PNG), err)
	}
	for _, other := range []string{"", "../subscriptions", nameOf([]byte("another"))} {
		if err := c.Call(ctx, MethodSubscriptionsIcon, IconParams{Icon: other}, nil); codeOf(err) != CodeNotFound {
			t.Errorf("the icon %q: %v", other, err)
		}
	}

	// Fetched again, and the same: it is not asked for again.
	refresh := func() {
		t.Helper()
		if err := c.Call(ctx, MethodProfilesRefresh, IDParams{ID: "novra-c1"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	refresh()
	time.Sleep(200 * time.Millisecond)
	if n := page.times(); n != 1 {
		t.Errorf("the same picture was asked for %d times", n)
	}

	// Another, and none.
	files := func() []string {
		var names []string
		there, _ := os.ReadDir(filepath.Join(s.store.Dir(), "icons"))
		for _, e := range there {
			names = append(names, e.Name())
		}
		return names
	}
	red, second := picture(t, 192, color.NRGBA{R: 200, A: 255})
	page.set(second, gives(red))
	refresh()
	eventually(t, "the new one is shown", func() bool { return shown(t, c, "novra-c1") == second })
	eventually(t, "the one before is gone", func() bool { return strings.Join(files(), " ") == second+".png" })
	page.set("", nil)
	refresh()
	if got := shown(t, c, "novra-c1"); got != "" {
		t.Errorf("the page names no picture, and the icon is %q", got)
	}
	eventually(t, "nothing of it is kept", func() bool { return len(files()) == 0 })
}

// A picture that does not come, or is not what the page named, is left out, and nothing is
// wrong with the subscription. One that did not come is asked for with the page the next
// time; one that is no picture is not.
func TestAnIconThatIsNone(t *testing.T) {
	good, name := picture(t, 192, color.NRGBA{B: 255, A: 255})
	large := append(bytes.Clone(good), make([]byte, iconMost)...)
	wide, wideName := picture(t, iconSide+1, color.Black)
	text := []byte("<svg/>")
	for _, c := range []struct {
		what  string
		name  string
		icon  func(http.ResponseWriter)
		again bool
	}{
		{"not there", name, func(w http.ResponseWriter) { http.Error(w, "no", http.StatusNotFound) }, true},
		{"cut off", name, func(w http.ResponseWriter) { w.Write(good[:len(good)-1]) }, false},
		{"larger than may be", nameOf(large), gives(large), false},
		{"larger, and not said", nameOf(large), func(w http.ResponseWriter) { w.(http.Flusher).Flush(); w.Write(large) }, false},
		{"too many pixels", wideName, gives(wide), false},
		{"no PNG", nameOf(text), gives(text), false},
		{"no name of one", "../../settings", gives(good), false},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := start(t)
			cl := s.client(t)
			keeping(t, s)
			page := newIconPage(t, testpeer.ExitsProfile("novra-c1", "a"))
			page.set(c.name, c.icon)
			if err := cl.Call(ctx, MethodProfilesImport, ImportParams{URL: page.url()}, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(c.name, "..") {
				eventually(t, "it is asked for", func() bool { return page.times() > 0 })
			}
			time.Sleep(200 * time.Millisecond)
			if got := shown(t, cl, "novra-c1"); got != "" {
				t.Errorf("the icon is %q", got)
			}
			n := page.times()
			if err := cl.Call(ctx, MethodProfilesRefresh, IDParams{ID: "novra-c1"}, nil); err != nil {
				t.Fatal(err)
			}
			if c.again {
				eventually(t, "it is asked for again", func() bool { return page.times() > n })
			} else if time.Sleep(200 * time.Millisecond); page.times() != n {
				t.Errorf("asked for again, %d times", page.times()-n)
			}
		})
	}
}

// A picture that could not be fetched while nothing was connected is asked for again as soon
// as something is.
func TestAnIconOnceConnected(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)
	keeping(t, s)
	page := newIconPage(t, testpeer.ExitsProfile("novra-c1", "a"))
	b, name := picture(t, 192, color.White)
	page.set(name, func(w http.ResponseWriter) { http.Error(w, "stopped on the way", http.StatusBadGateway) })
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: page.url()}, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it is asked for", func() bool { return page.times() == 1 })
	page.set(name, gives(b))
	time.Sleep(200 * time.Millisecond)
	if n := page.times(); n != 0 {
		t.Errorf("asked for again before anything was connected, %d times", n)
	}
	if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "novra-c1"}, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it is shown once connected", func() bool { return shown(t, c, "novra-c1") == name })
	if status, err := c.Status(ctx); err != nil || status.State != engine.StateConnected {
		t.Errorf("%+v, %v", status, err)
	}
}
