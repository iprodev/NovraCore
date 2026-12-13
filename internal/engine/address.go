// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// What the internet sees of the user while connected is the address the
// server goes out from: the engine asks for it, through the tunnel, of
// public pages that answer with the address they are asked from and what
// is known of it (its network, where it is). The pages see the server's
// address and nothing of the user's. IPv6 is asked for of a page that
// answers over IPv6 alone, so it is the server's IPv6 address, where it
// has one.

// Address is the address the internet sees while connected, and what is
// known of it.
type Address struct {
	IPv4        string  `json:"ipv4,omitempty"`
	IPv6        string  `json:"ipv6,omitempty"`
	ASN         int     `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	Country     string  `json:"country,omitempty"`
	CountryCode string  `json:"country_code,omitempty"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	Lat         float64 `json:"lat,omitempty"`
	Lon         float64 `json:"lon,omitempty"`
	// Source names the page that said it.
	Source string `json:"source,omitempty"`
}

// addressPages are asked in turn, until one answers.
var addressPages = []struct {
	name, url string
	read      func([]byte, *Address) error
}{
	{"ipinfo.io", "https://ipinfo.io/json", readIPInfo},
	{"ip-api.com", "http://ip-api.com/json/?fields=status,message,query,country,countryCode,regionName,city,lat,lon,as,org", readIPAPI},
	{"ifconfig.co", "https://ifconfig.co/json", readIfconfig},
}

// addressV6 answers with the address it is asked from, over IPv6 alone.
var addressV6 = "https://api6.ipify.org"

// addressKept is how long an address is kept before it is asked again.
const addressKept = time.Minute

var addressCache struct {
	sync.Mutex
	at    time.Time
	chain string
	addr  Address
}

// Address asks, through the tunnel, what address the internet sees.
func (e *Engine) Address(ctx context.Context) (Address, error) {
	st := e.Status()
	if st.State != StateConnected {
		return Address{}, ErrNotConnected
	}
	addressCache.Lock()
	if addressCache.chain == st.Profile+" "+st.Chain && time.Since(addressCache.at) < addressKept {
		a := addressCache.addr
		addressCache.Unlock()
		return a, nil
	}
	addressCache.Unlock()

	dial := func(ctx context.Context, address string) (net.Conn, error) {
		dst, err := transport.ParseAddress(address)
		if err != nil {
			return nil, err
		}
		return e.out.DialStream(ctx, dst)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var a Address
	var v6 string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if b, err := getPage(ctx, addressV6, dial); err == nil {
			if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil && ip.To4() == nil {
				v6 = ip.String()
			}
		}
	}()
	var last error
	for _, p := range addressPages {
		b, err := getPage(ctx, p.url, dial)
		if err == nil {
			var got Address
			if err = p.read(b, &got); err == nil {
				got.Source = p.name
				a = got
				break
			}
		}
		last = fmt.Errorf("%s: %w", p.name, err)
		if ctx.Err() != nil {
			break
		}
	}
	wg.Wait()
	if a.IPv4 == "" && a.IPv6 == "" {
		if last == nil {
			last = errors.New("no page answered")
		}
		if v6 == "" {
			return Address{}, fmt.Errorf("engine: the address could not be asked: %w", last)
		}
	}
	if ip := net.ParseIP(a.IPv4); ip != nil && ip.To4() == nil {
		// The page was asked over IPv6.
		a.IPv6, a.IPv4 = a.IPv4, ""
	}
	if v6 != "" {
		a.IPv6 = v6
	}
	addressCache.Lock()
	addressCache.at, addressCache.chain, addressCache.addr = time.Now(), st.Profile+" "+st.Chain, a
	addressCache.Unlock()
	return a, nil
}

// getPage gets a small page over connections dial makes.
func getPage(ctx context.Context, raw string, dial func(context.Context, string) (net.Conn, error)) ([]byte, error) {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         func(ctx context.Context, _, address string) (net.Conn, error) { return dial(ctx, address) },
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "curl/8.5.0")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

// asNumber reads "AS35790 Some Name" into 35790 and "Some Name".
func asNumber(s string) (int, string) {
	s = strings.TrimSpace(s)
	num, rest, _ := strings.Cut(s, " ")
	if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(num), "AS")); err == nil && strings.HasPrefix(strings.ToUpper(num), "AS") {
		return n, strings.TrimSpace(rest)
	}
	return 0, s
}

func readIPInfo(b []byte, a *Address) error {
	var v struct {
		IP, City, Region, Country, Loc, Org string
	}
	if err := json.Unmarshal(b, &v); err != nil || net.ParseIP(v.IP) == nil {
		return fmt.Errorf("not an answer: %v", err)
	}
	a.IPv4, a.City, a.Region, a.CountryCode = v.IP, v.City, v.Region, v.Country
	a.ASN, a.Org = asNumber(v.Org)
	if lat, lon, ok := strings.Cut(v.Loc, ","); ok {
		a.Lat, _ = strconv.ParseFloat(lat, 64)
		a.Lon, _ = strconv.ParseFloat(lon, 64)
	}
	return nil
}

func readIPAPI(b []byte, a *Address) error {
	var v struct {
		Status, Message, Query, Country, CountryCode, RegionName, City, AS, Org string
		Lat, Lon                                                                float64
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Status != "success" || net.ParseIP(v.Query) == nil {
		return fmt.Errorf("not an answer: %v %s", err, v.Message)
	}
	a.IPv4, a.Country, a.CountryCode, a.Region, a.City, a.Lat, a.Lon = v.Query, v.Country, v.CountryCode, v.RegionName, v.City, v.Lat, v.Lon
	a.ASN, a.Org = asNumber(v.AS)
	if a.Org == "" {
		a.Org = v.Org
	}
	return nil
}

func readIfconfig(b []byte, a *Address) error {
	var v struct {
		IP         string  `json:"ip"`
		Country    string  `json:"country"`
		CountryISO string  `json:"country_iso"`
		Region     string  `json:"region_name"`
		City       string  `json:"city"`
		ASN        string  `json:"asn"`
		ASNOrg     string  `json:"asn_org"`
		Lat        float64 `json:"latitude"`
		Lon        float64 `json:"longitude"`
	}
	if err := json.Unmarshal(b, &v); err != nil || net.ParseIP(v.IP) == nil {
		return fmt.Errorf("not an answer: %v", err)
	}
	a.IPv4, a.Country, a.CountryCode, a.Region, a.City, a.Lat, a.Lon, a.Org = v.IP, v.Country, v.CountryISO, v.Region, v.City, v.Lat, v.Lon, v.ASNOrg
	a.ASN, _ = asNumber(v.ASN)
	return nil
}
