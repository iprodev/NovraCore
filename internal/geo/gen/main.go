// SPDX-License-Identifier: AGPL-3.0-or-later

// Command gen makes the lists that come with Novra, in internal/geo/data:
//
//   - site.dat.gz: the names of v2fly's domain-list-community (MIT), its
//     latest release's dlc.dat as it is;
//   - ip.dat.gz: the addresses of every country, from ipverse's
//     country-ip-blocks (CC0), made into a geoip file with a tag for each
//     country's code.
//
// Run from internal/geo: go run ./gen. It writes SOURCES with what it took
// and when. Nothing fetches these at run time.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/geo"
)

const (
	siteURL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	ipBase  = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/"
)

// countries are the codes of ISO 3166-1 alpha-2.
const countries = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw"

func main() {
	log.SetFlags(0)
	// The release's name is in the address the latest one redirects to.
	var release string
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if i := strings.Index(req.URL.Path, "/releases/download/"); i >= 0 && release == "" {
			release = strings.SplitN(req.URL.Path[i+len("/releases/download/"):], "/", 2)[0]
		}
		return nil
	}}
	get := func(url string) ([]byte, string, error) {
		resp, err := client.Get(url)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, "", os.ErrNotExist
		}
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("%s: %s", url, resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return b, resp.Request.URL.String(), err
	}

	site, _, err := get(siteURL)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := geo.SiteTags(site); err != nil {
		log.Fatalf("dlc.dat does not read: %v", err)
	}
	if release == "" {
		release = "(not known)"
	}

	lists := map[string][]netip.Prefix{}
	var tags []string
	for _, cc := range strings.Fields(countries) {
		for _, file := range []string{"ipv4-aggregated.txt", "ipv6-aggregated.txt"} {
			b, _, err := get(ipBase + cc + "/" + file)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				log.Fatal(err)
			}
			s := bufio.NewScanner(bytes.NewReader(b))
			for s.Scan() {
				line := strings.TrimSpace(s.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				p, err := netip.ParsePrefix(line)
				if err != nil {
					log.Fatalf("%s/%s: %q: %v", cc, file, line, err)
				}
				lists[cc] = append(lists[cc], p.Masked())
			}
		}
		if len(lists[cc]) > 0 {
			tags = append(tags, cc)
		}
	}
	if len(tags) < 200 || len(lists["cn"]) < 1000 || len(lists["ir"]) < 500 {
		log.Fatalf("too little came: %d countries, cn %d, ir %d", len(tags), len(lists["cn"]), len(lists["ir"]))
	}
	slices.Sort(tags)
	ip := geo.WriteIPs(tags, lists)

	write := func(name string, b []byte) {
		var buf bytes.Buffer
		z, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		z.Write(b)
		z.Close()
		if err := os.WriteFile(filepath.Join("data", name), buf.Bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
		log.Printf("%s: %d bytes (%d unpacked)", name, buf.Len(), len(b))
	}
	write("site.dat.gz", site)
	write("ip.dat.gz", ip)
	sources := fmt.Sprintf(`site.dat.gz: v2fly/domain-list-community, release %s (dlc.dat as it is, sha256 %x), MIT licence (LICENSE-v2fly)
ip.dat.gz: ipverse/country-ip-blocks, master as of %s, %d countries, CC0 1.0 (sha256 of the file unpacked %x)
made by: go run ./gen (in internal/geo)
`, release, sha256.Sum256(site), time.Now().UTC().Format(time.DateOnly), len(tags), sha256.Sum256(ip))
	if err := os.WriteFile(filepath.Join("data", "SOURCES"), []byte(sources), 0o644); err != nil {
		log.Fatal(err)
	}
}
