// SPDX-License-Identifier: AGPL-3.0-or-later

// Netlab runs Novra's client and server over a network of its own, as a
// filter has it: two network namespaces, joined by a line with a rule
// (line.go). A user sends a message every half second and opens a page of
// 211 KB in 15 pieces again and again; it says how they fared.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iprodev/novracore/sharelink"
)

const (
	clientAddr = "192.0.2.2"
	serverAddr = "203.0.113.1"
	siteAddr   = "203.0.113.2"
	// webAddr is another of the server's own, for a second way over TLS at port 443.
	webAddr = "203.0.113.9"
)

var serverIP, webIP = net.ParseIP(serverAddr).To4(), net.ParseIP(webAddr).To4()

// probed are what the client asks through a way to know that it carries.
var probed = []string{"1.1.1.1", "8.8.8.8"}

type options struct {
	client, server, work, home, way string
	ports, first                    string
	rtt                             time.Duration
	down, up, loss                  float64
	lasts                           time.Duration
	rule                            rule
	stands                          string
	openAt, spareAt, darkFor        time.Duration
	ruleAt                          time.Duration
	sleep                           string
	clockGoesOn                     bool
	quietFrom                       time.Duration
	dozes                           bool
	idle                            bool
	ran                             *exec.Cmd // the server
	verbose                         bool
	name, results                   string
	hops, serverHops, filterAt      int
	says                            bool
	forms, given, settings          string
	serverDir                       string
	kept, keptServer                string
	over3                           bool
	h3First                         string
	upload, download                float64
	streams                         int
	uploadAt                        time.Duration
	kinds                           string
	shown, h3Till, pool, darkAt     string
	events, cpu                     bool
	subs                            int
	wait                            time.Duration
	capture                         string
	dns, cdnRanges                  string
	resolverRules                   resolverRules
	resolvers                       []*resolver
	port53                          port53
	shut53, shut53At, direct        string
	cdns, cdnList, synRate, always  int
	filled, swaps                   float64
	beside, besideDown, phones      int
	halfLoss                        float64
	links                           []string // of the clients there are many of
	natAt                           string
	natEach                         bool
	standsAnswers                   bool
	upLoss                          float64
	scanned                         *scanned
	seconds                         bool
	most                            int
	learn, firsts                   string
	tun                             bool
	nameEvery, tlsEvery             time.Duration
	askEvery                        time.Duration
	namesAtOnce, lanes              int
	silentFor, switchAt             time.Duration
	alone, iran, others, net, net2  string
	silence                         *silence
	aloneThen                       string
	chat, dnsLine, dnsSilences      string
	dnsLoss                         float64
	noNewAt                         time.Duration
}

func main() {
	var o options
	var count, till, names, resets, dark, spare, bytesTo, beginsWith string
	flag.StringVar(&o.client, "client", "", "the client `program`")
	flag.StringVar(&o.server, "server", "", "the server `program`")
	flag.StringVar(&o.home, "home", "", "the client's home, kept between runs; one of its own if not given")
	flag.StringVar(&o.way, "way", "quic", "quic, or plain-quic: not scrambled; or cdn, or xhttp, through the CDN too, or both, cdn and quic; or all, those three; or every, one of each kind in all its forms, or every-cdn-first; or real, in the order the project's own servers have them; or real-tls and tls-real, with a way over TLS after them or before, and real-web and web-real, with one over XHTTP straight to the server; real3 in the place of real: REALITY in its three forms, and real3r, that ahead of the others")
	flag.StringVar(&o.h3First, "h3-first", "", "what goes first over HTTP/3, as the server's file has it: of stun, dns, whole, with commas; as it has it, if not given")
	flag.BoolVar(&o.over3, "over3", false, "with -way xhttp: over HTTP/3 alone")
	flag.StringVar(&o.kinds, "kinds", "", "the ways, with commas, in place of -way: "+strings.Join(kindsKnown, ", "))
	flag.Float64Var(&o.upload, "upload", 0, "so many MB are uploaded over one connection, beside the messages and in place of the page; the run ends some seconds after")
	flag.Float64Var(&o.download, "download", 0, "the same, down")
	flag.IntVar(&o.streams, "streams", 1, "over how many connections at once it is uploaded, or, with -download too, downloaded, the upload over one")
	flag.BoolVar(&o.tun, "tun", false, "the client has its tunnel device on")
	flag.DurationVar(&o.nameEvery, "names-every", 0, "a name is asked for so often by the client's tunnel device (-tun), each another")
	flag.IntVar(&o.namesAtOnce, "names-at-once", 0, "so many names are asked for at once, as soon as it is connected")
	flag.DurationVar(&o.tlsEvery, "tls-every", 0, "a connection over TLS is opened so often, and asked for something, to its first byte")
	flag.IntVar(&o.lanes, "lanes", 0, "how many connections to the server the client has at once (ways.lanes); as it has it, if not given")
	flag.DurationVar(&o.uploadAt, "upload-at", 3*time.Second, "when they begin")
	flag.DurationVar(&backlog, "backlog", backlog, "how much the line holds back before it drops")
	flag.IntVar(&o.hops, "hops", 12, "how many routers there are on the way")
	flag.IntVar(&o.serverHops, "server-hops", 0, "how many to the server itself, where that is another place than the CDN's")
	flag.IntVar(&o.filterAt, "filter-at", 4, "at which the filter is")
	flag.BoolVar(&o.says, "says", true, "a router tells of a packet that ended there")
	flag.StringVar(&names, "names", "chatgpt.com", "the names, with commas, that the filter lets through whole, with -rule name")
	flag.StringVar(&resets, "resets", "", "those it cuts at once")
	flag.StringVar(&o.rule.reads, "reads", "", "how much it puts together to read a name: all if not given; first, record or packet (names.go)")
	flag.StringVar(&o.rule.answers, "answers", "reset", "what a client that is cut gets: reset, or page, ahead of that")
	flag.Float64Var(&o.rule.unheard, "unheard", 0, "how many per cent of those that are cut get no word of it: it was lost; or, 100, the filter says nothing")
	flag.StringVar(&o.serverDir, "server-dir", "", "the server's own directory, kept between runs; one of the run's own if not given")
	flag.StringVar(&o.forms, "forms", "", "the forms the server gives its ways through the CDN in, with commas; with -kinds, of all that are over TLS, or all for those that it gives by itself")
	flag.StringVar(&o.given, "given", "", "what the server gives for how it begins, as JSON")
	flag.StringVar(&o.settings, "settings", "", "the client's settings, as JSON")
	flag.StringVar(&o.kept, "keep", "", "a `file` to keep the client's log in")
	flag.StringVar(&o.keptServer, "keep-server", "", "a `file` to keep the server's log in, which then says more")
	flag.DurationVar(&o.wait, "wait", 90*time.Second, "how long it is waited for a connection")
	flag.StringVar(&o.capture, "capture", "", "a `file` to keep what comes to the filter in, for tcpdump -r")
	flag.DurationVar(&o.resolverRules.delay, "resolver-delay", 30*time.Millisecond, "with a way of kind true-dns: how long a resolver is from the server, there and back")
	flag.IntVar(&o.resolverRules.limit, "resolver-limit", 0, "how many queries a second one lets through; 0, any number")
	flag.StringVar(&o.resolverRules.only, "resolver-only", "", "the one type of record a resolver answers for the tunnel's names: txt, aaaa or a; all, if not given")
	flag.StringVar(&o.dnsLine, "dns-line", "", "how many queries a second get to all resolvers together: `65`; 20-100/6s, its place between them another each 6 s; 20,10s, and nothing gets through for 10 s once more were asked; soft:43,0.55, of more than 43 a second 0.55 per cent more is lost for each")
	flag.StringVar(&o.dnsSilences, "dns-silences", "", "`at/for`, when after the user is there nothing gets to a resolver, or from one; several with commas")
	flag.Float64Var(&o.dnsLoss, "dns-loss", 0, "per cent of the queries lost, and of the answers, beside -loss")
	flag.StringVar(&o.chat, "chat", "", "in place of the messages and the page: a user who chats as the app Telegram does, with other programs that connect, beside `downloads`, photo, or nothing (alone)")
	flag.BoolVar(&o.port53.operator, "operator", false, "the operator takes every query to port 53 to a resolver of its own")
	flag.StringVar(&o.shut53, "shut", "", "what of port 53 is closed, with + between: resolvers, resolvers-tcp, itself-udp, itself-tcp")
	flag.StringVar(&o.port53.letters.by, "letters", "", "a filter that goes by the letters of the names asked for over UDP, and stops what asks for more than 16 that look like base32 of its last 32: socket, each socket of the client's; phone, all of them together")
	flag.StringVar(&o.shut53At, "shut-at", "", "`what@when`, of the same, once the user is there; and what@when-till, till then; with commas")
	flag.StringVar(&o.direct, "direct", "", "whether the server's DNS way says where it is: true or false; as it has it, if not given")
	flag.StringVar(&control, "control", "cubic", "how TCP keeps to the line at both ends; nothing for how this machine has it")
	flag.StringVar(&o.ports, "ports", "20000-20099", "the server's ports")
	flag.StringVar(&o.first, "first", "", "what goes first: stun or dns")
	flag.DurationVar(&o.rtt, "rtt", 140*time.Millisecond, "")
	flag.Float64Var(&o.down, "down", 12, "Mbit/s to the client")
	flag.Float64Var(&o.up, "up", 3, "Mbit/s from it")
	flag.Float64Var(&o.loss, "loss", 0.2, "per cent of the packets lost, each way")
	flag.DurationVar(&o.lasts, "for", 100*time.Second, "how long the user is there")
	flag.StringVar(&o.rule.kind, "rule", "", "what the filter goes by: count, stun, dns, begins, time, name, cut, bytes, or nothing")
	flag.StringVar(&beginsWith, "begins", "", "with -rule begins: the packets a flow over UDP begins with that is let through, as Xray writes them, with | between")
	flag.StringVar(&o.firsts, "firsts", "", "what the server gives to go first over UDP on each network, as JSON")
	flag.DurationVar(&o.rule.cutAt, "cut-at", 0, "with -rule cut: when, after the user is there, every connection there is is stopped for good")
	flag.DurationVar(&o.rule.cutEvery, "cut-every", 0, "with -rule cut: and again after so long, each time")
	flag.DurationVar(&o.rule.cutDark, "cut-dark", 0, "with -rule cut: for how long nothing gets through at all then")
	flag.StringVar(&bytesTo, "bytes", "75000", "with -rule bytes: how many a connection over TCP to the CDN brings before it is stopped; or from-to")
	flag.BoolVar(&o.rule.both, "both", false, "with -rule bytes: what it takes to the CDN counts too")
	flag.StringVar(&o.rule.of, "of", "", "with -rule count: what is counted: everything if not given, or tcp, or cdn-tcp, TCP to the CDN, or server-tcp, to the server itself")
	flag.StringVar(&dark, "dark", "", "what is never answered, with commas: cdn-tcp, cdn-udp, server, all of it but port 53 (-shut); udp, all of it but DNS; or an address")
	flag.DurationVar(&o.darkFor, "dark-for", 0, "till when, after the user is there, with -dark; to the end, if not given")
	flag.StringVar(&o.darkAt, "dark-at", "", "`what@when`, of the same, never answered from then on, after the user is there; with commas")
	flag.StringVar(&o.shown, "shown", "", "`first/lo-hi`: of the connections to the CDN over TCP of which one packet shows its name whole, those after so many are stopped after lo to hi packets, whatever the rule")
	flag.StringVar(&o.h3Till, "h3-till", "", "`from-to`: for how long a flow of HTTP/3 to the CDN is let be, whatever the rule")
	flag.Float64Var(&o.rule.h3Moved, "h3-moved", 0, "with -h3-till: how often, of 1, a flow that goes on with a connection begun over another gets no answer")
	flag.StringVar(&o.pool, "pool", "", "`size/rate/least`: all connections over TCP have so many packets together, and so many more a second; one that finds nothing left is stopped for good once least went on it")
	flag.StringVar(&spare, "spare", "", "the server's own ways over TCP, by their kinds, with commas, that the filter leaves alone: ssh, reality, scrambled or tls")
	flag.DurationVar(&o.spareAt, "spare-at", 0, "from when, after the user is there, with -spare; from the beginning, if not given")
	flag.BoolVar(&o.events, "events", false, "say when the client connected, lost the connection, moved")
	flag.BoolVar(&o.cpu, "cpu", false, "say how much of the processor's time each end took once connected; with -idle, what each end takes, and how often it wakes")
	flag.IntVar(&o.subs, "subs", 0, "in place of connecting, a subscription's page behind the CDN is fetched so often, each time by a client that knows nothing yet")
	flag.StringVar(&o.dns, "dns", "true", "with -subs, what the network answers for the page's name: true, false or none")
	flag.StringVar(&o.cdnRanges, "cdn-ranges", "", "with -subs, the CDN's addresses, prefixes with commas")
	flag.StringVar(&count, "count", "40-56", "how many packets it lets through, both ways together")
	flag.StringVar(&till, "till", "1.6s-2.6s", "for how long, with -rule time")
	flag.IntVar(&ports, "client-ports", 0, "how many ports the client's system has to connect from; 0: as many as usual")
	flag.DurationVar(&o.rule.forget, "forget", 0, "after how long without a packet it forgets a connection")
	flag.BoolVar(&o.rule.any, "any", false, "a packet to the client keeps it from forgetting too")
	flag.StringVar(&o.rule.inbound, "inbound", "pass", "what a packet to the client does on a connection the filter has forgotten: pass, drop, or begin one that is no call")
	flag.BoolVar(&o.rule.plain, "plain", false, "a STUN request with nothing in it is a call to it as well")
	flag.IntVar(&o.phones, "phones", 0, "instead of the rest: so many clients, each behind a line of its own, that all download from the one server at once")
	flag.Float64Var(&o.halfLoss, "half-loss", 1, "with -phones, how many per cent the lines of every other one lose")
	flag.StringVar(&o.natAt, "nat", "", "`when`, with commas, since the client connected: from then on its flows over UDP go out from another address and another port, as a NAT that forgot them lets them")
	flag.BoolVar(&o.natEach, "nat-each", false, "each flow over UDP goes out from a port of its own of another address, as where a NAT gives one for each place that a socket sends to")
	flag.DurationVar(&o.noNewAt, "no-new", 0, "from when, after the user is there, nothing gets through of a connection, or a flow over UDP, that was not there before, but for port 53")
	flag.Float64Var(&o.rule.dead, "dead", 0, "how often, of 1, a flow over UDP that is not DNS's is never answered, from its first packet on, whatever the rule")
	flag.BoolVar(&o.rule.deadBack, "dead-back", false, "with -dead: what goes up on such a flow gets to the server, and only the answers do not come")
	flag.Float64Var(&o.rule.large, "large", 0, "how often, of 1, a flow over UDP that is not DNS's loses what the client sends on it in large packets (-large-over)")
	flag.IntVar(&o.rule.largeOver, "large-over", 1280, "with -large: of more bytes than this, as they are on the line")
	flag.BoolVar(&o.rule.largeEach, "large-each", false, "with -large: each such packet is lost as often, whatever its flow")
	flag.DurationVar(&o.askEvery, "ask-every", 0, "in place of the messages and the page: the user asks for something small so often, each time over another connection")
	flag.Float64Var(&o.upLoss, "up-loss", 0, "per cent of the packets lost on the way up, if not as -loss")
	flag.BoolVar(&o.seconds, "seconds", false, "with -upload or -download, say how many KB came in each second")
	flag.IntVar(&o.besideDown, "beside-down", 0, "how many plain downloads over TCP, not through the client, there are beside, from as soon as it is connected")
	flag.BoolVar(&o.standsAnswers, "stands-answers", false, "with -stands: only what the far end says does not come through then, and that it had something does")
	flag.StringVar(&o.stands, "stands", "", "`every/for`: how often the line stands still, and how long")
	flag.DurationVar(&o.openAt, "open-at", 0, "when the rule ends")
	flag.DurationVar(&o.ruleAt, "rule-at", 0, "when, after the user is there, the rule begins, counting from then on; from the beginning, if not given")
	flag.StringVar(&o.sleep, "sleep", "", "`at/for`: when the client's machine sleeps, and how long; several with commas")
	flag.BoolVar(&o.clockGoesOn, "clock-goes-on", false, "with -sleep: the client's own clock goes on meanwhile, as of a program that is stopped on a machine that is not; or it is not built with the lab's overlay")
	flag.DurationVar(&o.quietFrom, "quiet-from", 0, "the user is silent from then on till the client's machine woke, with -sleep")
	flag.BoolVar(&o.dozes, "dozes", false, "with several sleeps: the user comes back after the last of them alone, and between them the machine wakes by itself")
	flag.BoolVar(&o.idle, "idle", false, "the user does nothing, but for a message a second in the last ten")
	flag.BoolVar(&o.verbose, "v", false, "")
	flag.StringVar(&o.name, "name", "", "what the run is called")
	flag.StringVar(&o.results, "results", "", "a `file` to add the run's numbers to, a line of JSON")
	flag.IntVar(&o.cdns, "cdns", 1, "how many addresses the CDN has, each in a network of its own; with more than one the client has them as the user's own")
	flag.IntVar(&o.cdnList, "cdn-list", 0, "how many addresses there are in that list, those after the CDN's answering nothing: they begin 6 s apart, divided by as many")
	flag.StringVar(&cdnName, "cdn-name", cdnName, "the name the CDN serves the server under")
	flag.DurationVar(&pagePause, "page-pause", pagePause, "how long the user looks at a page before the next")
	flag.BoolVar(&pageWhole, "page-whole", false, "the page is one piece, over one connection")
	flag.IntVar(&chainBytes, "chain", 0, "how many bytes the CDN's certificates are together at the least")
	flag.IntVar(&ownChain, "own-chain", 0, "those of the server's way over TLS, signed by an authority; 0: one that the server makes itself")
	flag.IntVar(&o.synRate, "syn-rate", 0, "how many connections over TCP may be begun in a second; the first packets of more are dropped")
	flag.IntVar(&o.always, "always", 0, "at which of the CDN's addresses, from 1, a packet with something in it arrives however few routers it is to go through")
	flag.Float64Var(&o.filled, "filled", 0, "the share of the line up that something else uses")
	flag.IntVar(&o.beside, "beside", 0, "how many connections over TCP upload beside the client, as much as the line takes, from two seconds before it begins")
	flag.Float64Var(&o.swaps, "swaps", 0, "how often, of 1, the filter sees two packets of one connection less than 10 ms apart the other way about")
	flag.IntVar(&o.most, "most", 0, "how many connections a device may have over each way at once (device_connections); 0, any number")
	flag.StringVar(&o.learn, "learn", "", "whether the client learns how much a connection carries: auto or off, as its user has it; as it is by itself, if not given")
	flag.DurationVar(&o.silentFor, "silent", 0, "nothing at all is answered for so long from the client's beginning")
	flag.StringVar(&o.alone, "alone", "", "after that, what alone is let through, with commas: stun, UDP to the server that begins as a call; quic, other UDP; ssh, reality, scrambled, tls; cdn, over TCP; h3; webrtc; dns, all of port 53; or nothing; all, if not given")
	flag.StringVar(&o.aloneThen, "alone-then", "", "`what+what@when`, from when on what is let through instead, from the client's beginning")
	flag.StringVar(&o.iran, "inside", "", "a `file` with the addresses of resolvers inside the country, which answer all the while")
	flag.StringVar(&o.others, "inside-others", "mute", "what they do with a name that is not the country's: mute or servfail")
	flag.DurationVar(&o.switchAt, "switch-at", 0, "when, from the client's beginning, its machine is on another network; with a client that is the lab's phone")
	flag.StringVar(&o.net, "net", "", "the network's name, as a phone gives it: mobile 432-35")
	flag.StringVar(&o.net2, "net2", "", "that of the other")
	flag.BoolVar(&o.rule.inOrder, "in-order", false, "the filter cuts a connection whose first packet with something in it is not the first")
	scans := flag.String("scan", "", "`all/open`: in place of connecting, the client searches for clean addresses in so many networks, of which the CDN has so many")
	has := flag.String("cdn-has", "", "names of others', with commas, that the CDN has too")
	flag.IntVar(&cdnRefuses, "cdn-refuses", 0, "at how many of its addresses, after the first, the CDN does not have the server's name")
	flag.Parse()
	cdnHas = split(*has)
	if *scans != "" {
		o.scanned = &scanned{asked: map[uint32]byte{}}
		if _, err := fmt.Sscanf(*scans, "%d/%d", &o.scanned.all, &o.scanned.open); err != nil {
			fatal(err)
		}
		o.cdns = o.scanned.open + 1
	}
	moreCDNs(o.cdns)
	if _, err := fmt.Sscanf(count, "%d-%d", &o.rule.lo, &o.rule.hi); err != nil {
		if _, err := fmt.Sscanf(count, "%d", &o.rule.lo); err != nil {
			fatal(err)
		}
		o.rule.hi = o.rule.lo
	}
	var err error
	if o.rule.begins, err = newBegins(beginsWith); err != nil || (o.rule.kind == "begins") != (len(o.rule.begins) > 0) {
		fatal(fmt.Errorf("-rule begins takes -begins: %v", err))
	}
	if _, err := fmt.Sscanf(bytesTo, "%d-%d", &o.rule.brings, &o.rule.bringsTo); err != nil {
		if _, err := fmt.Sscanf(bytesTo, "%d", &o.rule.brings); err != nil {
			fatal(err)
		}
	}
	o.rule.allowed, o.rule.resets, o.rule.own, o.rule.dark = split(names), split(resets), map[string]string{serverAddr: "lab.test", webAddr: "web.lab.test"}, split(dark)
	for _, a := range cdns {
		o.rule.own[a] = cdnName
	}
	for _, k := range split(spare) {
		listen := inboundOf(k)["listen"].(string)
		port, err := strconv.ParseUint(listen[strings.LastIndex(listen, ":")+1:], 10, 16)
		if err != nil {
			fatal(err)
		}
		o.rule.spared = append(o.rule.spared, uint16(port))
	}
	if never := time.Now().Add(24 * time.Hour); o.spareAt > 0 {
		o.rule.spareFrom = never // till the user is there
	}
	if o.cdns > 1 && o.settings == "" && o.scanned == nil {
		list := slices.Clone(cdns)
		for i := 1; len(list) < o.cdnList; i++ {
			list = append(list, fmt.Sprintf("198.19.%d.3", i))
		}
		b, _ := json.Marshal(map[string]any{"cdn": map[string]any{"addresses": list}})
		o.settings = string(b)
	}
	if o.tun || o.lanes > 0 {
		all := map[string]any{}
		json.Unmarshal([]byte(o.settings), &all)
		of := func(name string) map[string]any {
			m, _ := all[name].(map[string]any)
			if m == nil {
				m = map[string]any{}
				all[name] = m
			}
			return m
		}
		if o.tun {
			of("tun")["enabled"] = true
		}
		if o.lanes > 0 {
			of("ways")["lanes"] = o.lanes
		}
		b, _ := json.Marshal(all)
		o.settings = string(b)
	}
	if o.learn != "" {
		all := map[string]any{}
		json.Unmarshal([]byte(o.settings), &all)
		ways, _ := all["ways"].(map[string]any)
		if ways == nil {
			ways = map[string]any{}
		}
		ways["learn"], all["ways"] = o.learn, ways
		b, _ := json.Marshal(all)
		o.settings = string(b)
	}
	if o.shown != "" {
		if _, err := fmt.Sscanf(o.shown, "%d/%d-%d", &o.rule.shownFirst, &o.rule.shownLo, &o.rule.shownHi); err != nil {
			fatal(fmt.Errorf("-shown: %w", err))
		}
	}
	if o.h3Till != "" {
		o.rule.h3From, o.rule.h3To = span(o.h3Till, "-")
	}
	if o.pool != "" {
		if _, err := fmt.Sscanf(o.pool, "%f/%f/%d", &o.rule.poolMost, &o.rule.poolRate, &o.rule.poolLeast); err != nil {
			fatal(fmt.Errorf("-pool: %w", err))
		}
		o.rule.pool = o.rule.poolMost
	}
	if o.rule.kind == "time" {
		o.rule.from, o.rule.to = span(till, "-")
	}
	runs := run
	if o.phones > 0 {
		runs = phones
	}
	if err := runs(&o); err != nil {
		fatal(err)
	}
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func span(s, by string) (a, b time.Duration) {
	x, y, _ := strings.Cut(s, by)
	a, err := time.ParseDuration(x)
	if err != nil {
		fatal(err)
	}
	if b, err = time.ParseDuration(y); err != nil {
		fatal(err)
	}
	return a, b
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "netlab:", err)
	os.Exit(1)
}

func run(o *options) error {
	runtime.LockOSThread()
	work, err := os.MkdirTemp("", "netlab")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	o.work = work
	if o.home == "" {
		o.home = filepath.Join(work, "home")
	}
	os.MkdirAll(o.home, 0o700)
	cl, err := newSpace("192.0.2.1", clientAddr+"/24")
	if err != nil {
		return fmt.Errorf("the client's network: %w", err)
	}
	more := []string{}
	var inside []string
	if o.iran != "" {
		if inside, err = insideOf(o.iran); err != nil {
			return err
		}
		for _, a := range inside {
			more = append(more, a+"/32")
		}
	}
	for _, a := range cdns[1:] {
		more = append(more, a+"/32")
	}
	sv, err := newSpace("203.0.113.254", append(more, serverAddr+"/24", siteAddr+"/24", webAddr+"/24", cdnAddr+"/24", pageAddr+"/24", dnsAddr+"/24", probed[0]+"/32", probed[1]+"/32", operatorAddr+"/32", chatAddr+"/24", otherAddr+"/24")...)
	if err != nil {
		return fmt.Errorf("the server's network: %w", err)
	}
	if len(inside) > 0 {
		if err := sv.in(func() error { return answerInside(inside, o.others) }); err != nil {
			return fmt.Errorf("the resolvers inside: %w", err)
		}
	}
	if o.silentFor > 0 || o.alone != "" || len(inside) > 0 {
		o.silence = &silence{inside: map[netip.Addr]bool{}, calls: map[flowKey]bool{}, till: time.Now().Add(time.Hour)}
		for _, a := range inside {
			o.silence.inside[netip.MustParseAddr(a)] = true
		}
		if o.alone != "" {
			o.silence.alone = split(o.alone)
		}
	}
	os.MkdirAll(filepath.Join(o.home, "phone"), 0o700)
	if err := os.WriteFile(filepath.Join(o.home, "phone", "net"), []byte(o.net), 0o600); err != nil {
		return err
	}
	o.rule.flows = map[flowKey]*flowSeen{}
	if o.shut53 != "" {
		o.port53.set(o.shut53, true)
	}
	o.port53.line.loss = o.dnsLoss / 100
	if err := o.port53.line.set(o.dnsLine, o.dnsSilences); err != nil {
		return fmt.Errorf("-dns-line, -dns-silences: %w", err)
	}
	if o.resolvers, err = startResolvers(o, sv); err != nil {
		return fmt.Errorf("the resolvers: %w", err)
	}
	mbit := func(v float64) float64 { return v * 1e6 / 8 }
	l := &line{rule: &o.rule, port53: &o.port53, began: time.Now(), hops: o.hops, serverHops: o.serverHops, filterAt: o.filterAt, says: o.says,
		up:   pipe{out: sv.tun, q: make(chan item, 4096), delay: o.rtt / 2, rate: mbit(o.up), loss: o.loss / 100},
		down: pipe{out: cl.tun, q: make(chan item, 4096), delay: o.rtt / 2, rate: mbit(o.down), loss: o.loss / 100}}
	l.open.Store(o.ruleAt > 0)
	if o.upLoss > 0 {
		l.up.loss = o.upLoss / 100
	}
	if o.scanned != nil {
		l.scanned, l.down.last = o.scanned, o.scanned.in
	}
	if o.natEach {
		l.nat = &nat{each: true, back: map[natFlow]natFlow{}}
	}
	if o.stands != "" {
		l.standsEvery, l.standsFor = span(o.stands, "/")
		l.standsAnswers = o.standsAnswers
	}
	if o.capture != "" {
		if l.taken, err = newCapture(o.capture); err != nil {
			return err
		}
	}
	l.synRate, l.swaps = o.synRate, o.swaps
	if o.always > 0 {
		l.always = cdns[o.always-1]
	}
	go l.up.run()
	go l.down.run()
	if o.filled > 0 {
		go l.up.fill(o.filled)
	}
	go l.read(cl.tun, true)
	go l.read(sv.tun, false)

	if err := sv.in(func() error { return site(!o.tun) }); err != nil {
		return fmt.Errorf("the site: %w", err)
	}
	if err := sv.in(chatSites); err != nil {
		return fmt.Errorf("the chat: %w", err)
	}
	var cdn front
	var ca string
	ways := splitKinds(o.kinds)
	requests := o.way == "xhttp"
	if oneOfEach(o.way) {
		requests = true
	} else if len(ways) > 0 {
		requests = slices.Contains(ways, "xhttp") || slices.ContainsFunc(ways, func(k string) bool { return strings.HasPrefix(k, "h3") })
		if requests && slices.Contains(ways, "cdn") {
			return errors.New("the lab's CDN passes on a WebSocket or requests, not both")
		}
	}
	if err := sv.in(func() (err error) { ca, err = cdn.serve(work, sv, requests); return err }); err != nil {
		return fmt.Errorf("the CDN: %w", err)
	}
	if o.tun {
		if err := sv.in(cdn.overHTTPS); err != nil {
			return fmt.Errorf("the resolvers over HTTPS: %w", err)
		}
	}
	link, err := startServer(o, sv)
	if err != nil {
		return err
	}
	if o.subs > 0 {
		return fetchPages(o, cl, sv, l, &cdn, ca, link)
	}
	if o.settings != "" {
		dir := filepath.Join(o.home, "novra")
		os.MkdirAll(dir, 0o700)
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(o.settings), 0o600); err != nil {
			return err
		}
	}
	if o.beside > 0 {
		for range o.beside {
			go cl.in(uploadBeside)
		}
		time.Sleep(2 * time.Second)
	}
	log := filepath.Join(work, "client.log")
	if o.scanned != nil {
		return scan(o, cl, l, ca, link, log)
	}
	began := time.Now()
	if o.silence != nil {
		o.silence.mu.Lock()
		o.silence.till = began.Add(o.silentFor)
		o.silence.mu.Unlock()
	}
	l.silence = o.silence
	if o.aloneThen != "" {
		what, when, _ := strings.Cut(o.aloneThen, "@")
		at, err := time.ParseDuration(when)
		if err != nil {
			return err
		}
		time.AfterFunc(at, func() {
			o.silence.mu.Lock()
			o.silence.alone = strings.Split(what, "+")
			o.silence.mu.Unlock()
		})
	}
	naps, held, err := newSleeps(o)
	if err != nil {
		return err
	}
	l.down.asleep = &l.asleep
	c, err := cl.start(log, append([]string{"SSL_CERT_FILE=" + ca, "HOME=" + o.home, "XDG_CONFIG_HOME=" + o.home, "XDG_STATE_HOME=" + o.home, "XDG_CACHE_HOME=" + o.home}, held...),
		o.client, "connect", "-v", "-listen", "127.0.0.1:1080", link)
	if err != nil {
		return err
	}
	var switched atomic.Pointer[time.Time]
	if o.switchAt > 0 {
		time.AfterFunc(o.switchAt, func() {
			at := time.Now()
			switched.Store(&at)
			if err := movesNetwork(o, cl, c, o.net2); err != nil {
				fatal(err)
			}
		})
	}
	saysSilence := func(b []byte) {
		if o.silence == nil && o.switchAt == 0 {
			return
		}
		at := time.Time{}
		if p := switched.Load(); p != nil {
			at = *p
		}
		toldSilence(o, b, began, at)
	}
	stopClient := func() {
		c.Process.Signal(syscall.SIGTERM)
		t := time.AfterFunc(5*time.Second, func() { c.Process.Kill() })
		c.Wait()
		t.Stop()
	}
	if err := waitSOCKS(cl, o.wait); err != nil {
		stopClient()
		b, _ := os.ReadFile(log)
		if o.kept != "" {
			os.WriteFile(o.kept, b, 0o644)
		}
		saysSilence(b)
		sb, _ := os.ReadFile(filepath.Join(work, "server.log"))
		o.rule.list()
		told, _, _, _ := o.rule.told(time.Time{})
		if !o.verbose {
			why := regexp.MustCompile(`(?m)level=ERROR.*$`).Find(b)
			fmt.Printf("%-34s not connected in %v: %s\n", o.name, o.wait, why)
			return nil
		}
		return fmt.Errorf("%w; the client says:\n%s\nthe server:\n%s\nthe filter: %s", err, tail(b, 40), tail(sb, 20), told)
	}
	connected := time.Since(began)
	l.before = l.packets.Load()
	if o.capture != "" {
		fmt.Printf("%s: the client began at %.3f, and carried at %.3f\n", o.name, float64(began.UnixMicro())/1e6, float64(began.Add(connected).UnixMicro())/1e6)
	}
	since := time.Now()
	o.rule.mu.Lock()
	if o.spareAt > 0 {
		o.rule.spareFrom = since.Add(o.spareAt)
	}
	if o.darkFor > 0 {
		o.rule.darkTill = since.Add(o.darkFor)
	}
	if o.noNewAt > 0 {
		o.rule.noNew = since.Add(o.noNewAt)
	}
	for _, s := range split(o.darkAt) {
		what, when, _ := strings.Cut(s, "@")
		at, err := time.ParseDuration(when)
		if err != nil {
			fatal(err)
		}
		if o.rule.darkAt == nil {
			o.rule.darkAt = map[string]time.Time{}
		}
		o.rule.darkAt[what] = since.Add(at)
	}
	o.rule.mu.Unlock()
	if o.openAt > 0 {
		time.AfterFunc(o.openAt, func() { l.open.Store(true) })
	}
	if o.ruleAt > 0 {
		time.AfterFunc(o.ruleAt, func() {
			o.rule.mu.Lock()
			o.rule.flows = map[flowKey]*flowSeen{}
			o.rule.mu.Unlock()
			l.open.Store(false)
		})
	}
	o.port53.line.mu.Lock()
	o.port53.line.began = since
	o.port53.line.mu.Unlock()
	u := &user{cl: cl, began: since, took: map[int]time.Duration{}, woken: make(chan struct{}, 1), quietFrom: o.quietFrom}
	ctx, cancel := context.WithTimeout(context.Background(), o.lasts)
	defer cancel()
	if o.natAt != "" {
		n := &nat{back: map[natFlow]natFlow{}}
		for _, s := range split(o.natAt) {
			at, err := time.ParseDuration(s)
			if err != nil {
				fatal(err)
			}
			n.at = append(n.at, since.Add(at))
		}
		l.mu.Lock()
		l.nat = n
		l.mu.Unlock()
	}
	for range o.besideDown {
		go cl.in(downloadBeside)
	}
	if o.rule.kind == "cut" {
		var again func()
		again = func() {
			o.rule.cutNow(time.Now())
			if o.rule.cutEvery > 0 {
				time.AfterFunc(o.rule.cutEvery, again)
			}
		}
		time.AfterFunc(o.rule.cutAt, again)
	}
	for _, s := range split(o.shut53At) {
		what, when, _ := strings.Cut(s, "@")
		from, till, again := strings.Cut(when, "-")
		at, err := time.ParseDuration(from)
		if err != nil {
			fatal(err)
		}
		time.AfterFunc(at, func() { o.port53.set(what, true); o.rule.cutNow(time.Now()) })
		if again {
			if at, err = time.ParseDuration(till); err != nil {
				fatal(err)
			}
			time.AfterFunc(at, func() { o.port53.set(what, false) })
		}
	}
	if o.upload > 0 || o.download > 0 {
		u.moves(ctx, cancel, o)
	}
	naps.begin(c, l, u)
	before, serverBefore := cpuOf(c.Process.Pid), cpuOf(o.ran.Process.Pid)
	if o.cpu && o.idle {
		// Once what comes with connecting is over, and before the last ten
		// seconds' messages.
		time.AfterFunc(settles, func() {
			ends := []struct {
				name string
				pid  int
			}{{"server", o.ran.Process.Pid}, {"client", c.Process.Pid}}
			was, at := make([]burden, len(ends)), time.Now()
			for i, e := range ends {
				was[i] = burdenOf(e.pid)
			}
			time.Sleep(o.lasts - settles - 11*time.Second)
			took := time.Since(at).Seconds()
			for i, e := range ends {
				now := burdenOf(e.pid)
				fmt.Printf("%-34s idle, the %s: %.2f %% of a processor, woke %.0f times a second, over %.0f s\n", o.name, e.name, (now.ran-was[i].ran).Seconds()/took*100, float64(now.woke-was[i].woke)/took, took)
			}
		})
	}
	last := u.asks(ctx, o)
	if o.chat != "" {
		u.chats(ctx, o)
	} else if o.askEvery > 0 {
		u.asksNowAndThen(ctx, o.askEvery)
	} else {
		u.live(ctx, o.idle, o.upload > 0 || o.download > 0)
	}
	if o.cpu {
		fmt.Printf("%-34s processor: the client %.2f s, the server %.2f s in %.1f s\n", o.name, cpuOf(c.Process.Pid)-before, cpuOf(o.ran.Process.Pid)-serverBefore, time.Since(since).Seconds())
	}
	last()
	b, _ := os.ReadFile(log)
	stopClient()
	if o.verbose {
		fmt.Println(string(b))
	}
	if o.kept != "" {
		os.WriteFile(o.kept, b, 0o644)
	}
	sb, _ := os.ReadFile(filepath.Join(work, "server.log"))
	if o.keptServer != "" {
		os.WriteFile(o.keptServer, sb, 0o644)
	}
	saysSilence(b)
	report(o, u, l, b, connected, since, naps.told(), turnedAway(sb))
	if len(o.resolvers) > 0 {
		fmt.Printf("%-34s %s\n", "", o.port53.told(o.resolvers))
	}
	o.chatTold(u)
	if o.events {
		events(o, u, b, began)
	}
	return nil
}

// settles is how long after connecting an idle client's cost is measured from.
const settles = 16 * time.Second

// burden is how long the threads of a process have run, and how often they have
// waited for something: each time, one woke.
type burden struct {
	ran  time.Duration
	woke int64
}

func burdenOf(pid int) (b burden) {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*", pid))
	for _, t := range tasks {
		if raw, err := os.ReadFile(t + "/schedstat"); err == nil {
			if f := strings.Fields(string(raw)); len(f) > 0 {
				ns, _ := strconv.ParseInt(f[0], 10, 64)
				b.ran += time.Duration(ns)
			}
		}
		raw, _ := os.ReadFile(t + "/status")
		for l := range strings.SplitSeq(string(raw), "\n") {
			if v, ok := strings.CutPrefix(l, "voluntary_ctxt_switches:"); ok {
				n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
				b.woke += n
			}
		}
	}
	return b
}

// cpuOf is how many seconds of the processor's time process pid has had.
func cpuOf(pid int) float64 {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	_, rest, _ := strings.Cut(string(b), ") ")
	f := strings.Fields(rest)
	if len(f) < 13 {
		return 0
	}
	user, _ := strconv.ParseFloat(f[11], 64)
	sys, _ := strconv.ParseFloat(f[12], 64)
	return (user + sys) / 100
}

func tail(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// runs is how the server is run with its file.
func (o *options) runs(config string) []string {
	args := []string{"run", "-config", config}
	if o.keptServer != "" {
		args = append(args, "-v")
	}
	return args
}

// startResolvers starts the resolvers there are, on the server's side.
func startResolvers(o *options, sv *space) ([]*resolver, error) {
	var all []*resolver
	for _, a := range append(slices.Clone(probed), operatorAddr) {
		r := &resolver{addr: a, rules: o.resolverRules, own: a == operatorAddr}
		if err := sv.in(r.serve); err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// startServer starts the server with one way, and returns its user's link.
func startServer(o *options, sv *space) (string, error) {
	dir := cmp.Or(o.serverDir, filepath.Join(o.work, "server"))
	os.MkdirAll(dir, 0o700)
	kept := filepath.Join(dir, "link")
	if b, err := os.ReadFile(kept); err == nil {
		if o.ran, err = sv.start(filepath.Join(o.work, "server.log"), nil, o.server, o.runs(filepath.Join(dir, "config.json"))...); err != nil {
			return "", err
		}
		time.Sleep(700 * time.Millisecond)
		return string(b), nil
	}
	in := map[string]any{"type": "quic", "listen": ":443", "address": serverAddr, "name": "lab.test"}
	if o.ports != "" {
		in["ports"] = o.ports
	}
	if o.way == "quic" || o.way == "both" {
		in["obfs"] = "the lab's own password"
	}
	switch o.first {
	case "stun", "dns":
		in["forms"] = []string{o.first}
	}
	ways := []any{in}
	if oneOfEach(o.way) {
		ways = everyWay(o.way)
		if o.forms != "" { // those of its ways through the CDN
			for _, w := range ways {
				if in := w.(map[string]any); in["host"] == cdnName {
					in["forms"] = split(o.forms)
				}
			}
		}
	}
	if o.kinds == "" && o.way == "xhttp" {
		x := map[string]any{"type": "xhttp", "listen": serverAddr + ":80", "address": cdnAddr, "host": cdnName, "path": "/a-path-of-the-labs", "http3": o.over3}
		if o.forms != "" {
			x["forms"] = split(o.forms)
		}
		ways = []any{x}
	}
	if kinds := splitKinds(o.kinds); len(kinds) > 0 {
		ways = nil
		for _, k := range kinds {
			in := inboundOf(k)
			if strings.HasPrefix(k, "hop") {
				in["ports"], in["obfs"] = o.ports, "the lab's own password"
			}
			if i := slices.IndexFunc(ways, func(w any) bool {
				return w.(map[string]any)["listen"] == in["listen"] && (in["type"] == "xhttp" || in["type"] == "quic")
			}); i >= 0 {
				if in["http3"] == true { // the same way in serves both
					ways[i].(map[string]any)["http3"] = true
				}
				continue
			}
			if in["forms"] != nil && o.forms != "" {
				if delete(in, "forms"); o.forms != "all" {
					in["forms"] = split(o.forms)
				}
			}
			ways = append(ways, in)
			if k == "webrtc-relay" {
				ways = append(ways, inboundOf("turn"))
			}
		}
	}
	if o.most > 0 {
		for _, w := range ways {
			w.(map[string]any)["device_connections"] = o.most
		}
	}
	if ownChain > 0 {
		for _, w := range ways {
			if in := w.(map[string]any); in["type"] == "tls" {
				in["certificate"], in["certificate_key"] = ownFiles(o.work)
			}
		}
	}
	if o.h3First != "" {
		for _, w := range ways {
			if in := w.(map[string]any); in["http3"] == true {
				in["http3_first"] = split(o.h3First)
			}
		}
	}
	if o.direct != "" {
		for _, w := range ways {
			if in := w.(map[string]any); in["type"] == "dns" {
				in["direct"] = o.direct == "true"
			}
		}
	}
	if o.kinds == "" && (o.way == "cdn" || o.way == "both") {
		cdn := map[string]any{"type": "cdn", "listen": serverAddr + ":80", "address": cdnAddr, "host": cdnName, "path": "/a-path-of-the-labs"}
		if o.forms != "" {
			cdn["forms"] = split(o.forms)
		}
		if ways = []any{cdn, in}; o.way == "cdn" {
			ways = ways[:1]
		}
	}
	file := map[string]any{"address": serverAddr, "key_file": filepath.Join(dir, "server.key"), "state": filepath.Join(dir, "state.json"),
		"isp_list": "off", "exit": map[string]any{"allow_private": true}, "inbounds": ways, "users": []any{}}
	if o.given != "" {
		file["cdn"] = json.RawMessage(o.given)
	}
	if o.firsts != "" {
		file["firsts"] = json.RawMessage(o.firsts)
	}
	b, _ := json.MarshalIndent(file, "", " ")
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(config, b, 0o600); err != nil {
		return "", err
	}
	key, err := sv.start(filepath.Join(o.work, "key.log"), nil, o.server, "keygen", "-key", filepath.Join(dir, "server.key"))
	if err != nil {
		return "", err
	}
	if err := key.Wait(); err != nil {
		b, _ := os.ReadFile(filepath.Join(o.work, "key.log"))
		return "", fmt.Errorf("the server's key: %w: %s", err, b)
	}
	link, err := addUser(o, sv, config, "lab")
	if err != nil {
		return "", err
	}
	for i := range o.phones {
		each, err := addUser(o, sv, config, fmt.Sprint("lab", i))
		if err != nil {
			return "", err
		}
		o.links = append(o.links, each)
	}
	if err := os.WriteFile(kept, []byte(link), 0o600); err != nil {
		return "", err
	}
	run := append([]string{o.server}, o.runs(config)...)
	if o.scanned != nil {
		if run, err = pinged(o, sv, run); err != nil {
			return "", err
		}
	}
	if o.ran, err = sv.start(filepath.Join(o.work, "server.log"), nil, run[0], run[1:]...); err != nil {
		return "", err
	}
	time.Sleep(700 * time.Millisecond)
	return link, nil
}

// addUser adds a user to the server's file, and returns its link with the ways asked for.
func addUser(o *options, sv *space, config, name string) (string, error) {
	out := filepath.Join(o.work, "add.log")
	add, err := sv.start(out, nil, o.server, "user", "add", name, "-config", config)
	if err != nil {
		return "", err
	}
	if err := add.Wait(); err != nil {
		b, _ := os.ReadFile(out)
		return "", fmt.Errorf("adding the user: %w: %s", err, b)
	}
	said, _ := os.ReadFile(out)
	link := regexp.MustCompile(`novra://\S+`).FindString(string(said))
	if link == "" {
		return "", fmt.Errorf("no link: %s", said)
	}
	if o.kinds != "" {
		kinds := splitKinds(o.kinds)
		if link, err = only(link, func(s map[string]any) bool {
			return slices.ContainsFunc(kinds, func(k string) bool { return isOf(k, s) })
		}); err != nil {
			return "", err
		}
	}
	if o.over3 {
		return only(link, func(o map[string]any) bool { return o["http3"] == true })
	}
	return link, nil
}

// only is link with the ways alone whose session's options keep is for.
func only(link string, keep func(map[string]any) bool) (string, error) {
	b, err := sharelink.Profile(link) // of either packing
	if err != nil {
		return "", err
	}
	var p map[string]any
	if err := json.Unmarshal(b, &p); err != nil {
		return "", err
	}
	chains, _ := p["chains"].([]any)
	p["chains"] = slices.DeleteFunc(chains, func(c any) bool {
		s, _ := c.(map[string]any)["session"].(map[string]any)
		return !keep(s)
	})
	if b, err = json.Marshal(p); err != nil {
		return "", err
	}
	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, flate.BestCompression)
	w.Write(b)
	w.Close()
	return "novra://" + base64.RawURLEncoding.EncodeToString(out.Bytes()), nil
}

// uploadBeside has something else on the client's machine upload over the line, and not
// through the client.
func uploadBeside() error {
	c, err := net.Dial("tcp4", siteAddr+":10")
	if err != nil {
		return err
	}
	b := make([]byte, 16<<10)
	for {
		n, err := c.Write(b)
		if err != nil {
			return err
		}
		besideBytes.Add(int64(n))
	}
}

var besideBytes, besideDownBytes atomic.Int64

func downloadBeside() error {
	c, err := net.Dial("tcp4", siteAddr+":80")
	if err != nil {
		return err
	}
	fmt.Fprintf(c, "GET /%d HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n", int64(1e12))
	b := make([]byte, 64<<10)
	for {
		n, err := c.Read(b)
		if err != nil {
			return err
		}
		besideDownBytes.Add(int64(n))
	}
}

// site is what the user talks to, beyond the server: an echo and a page.
// probes: what the client probes is an echo too.
func site(probes bool) error {
	echo, err := net.Listen("tcp4", siteAddr+":7")
	if err != nil {
		return err
	}
	web, err := net.Listen("tcp4", siteAddr+":80")
	if err != nil {
		return err
	}
	answer := func(l net.Listener) {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}
	go answer(echo)
	for _, a := range probed {
		if !probes {
			break
		}
		l, err := net.Listen("tcp4", a+":443")
		if err != nil {
			return err
		}
		go answer(l)
	}
	if err := sinks(); err != nil {
		return err
	}
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		fmt.Sscanf(r.URL.Path, "/%d", &n)
		w.Header().Set("Content-Length", fmt.Sprint(n))
		b := make([]byte, 16<<10)
		for i := range b {
			b[i] = byte(i * 7)
		}
		for n > 0 {
			k, err := w.Write(b[:min(n, len(b))])
			if err != nil {
				return
			}
			n -= k
		}
	}))
	return nil
}

// dial connects to the site through the client's SOCKS5.
func dial(cl *space, port uint16, within time.Duration) (net.Conn, error) {
	var c net.Conn
	err := cl.in(func() (err error) {
		c, err = net.DialTimeout("tcp4", "127.0.0.1:1080", time.Second)
		return err
	})
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(within))
	a := netip.MustParseAddr(siteAddr).As4()
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, a[:]...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var res [12]byte
	if _, err := io.ReadFull(c, res[:]); err != nil {
		c.Close()
		return nil, err
	}
	if res[3] != 0 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 says %d", res[3])
	}
	return c, nil
}

func waitSOCKS(cl *space, within time.Duration) error {
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		c, err := dial(cl, 7, 10*time.Second)
		if err != nil {
			continue
		}
		c.Write([]byte{1})
		_, err = io.ReadFull(c, make([]byte, 1))
		c.Close()
		if err == nil {
			return nil
		}
	}
	return errors.New("not connected in time")
}

// user is someone who chats, and opens a page again and again.
type user struct {
	cl    *space
	began time.Time

	mu    sync.Mutex
	sent  []time.Time
	took  map[int]time.Duration // the messages answered
	pages []time.Duration       // how long each took; 0, not whole in time
	bytes atomic.Int64
	// big is what is downloaded, or uploaded; upBeside, what is uploaded beside a download.
	big, upBeside  move
	names, overTLS asked
	chatted        *chatting
	// asleep: the phone is, and the user does nothing on it; woken is told once it woke.
	// quietFrom is from when, till then, the user does nothing either; awake, that it woke.
	asleep, awake atomic.Bool
	woken         chan struct{}
	quietFrom     time.Duration
}

// away reports whether the user leaves the phone alone.
func (u *user) away() bool {
	return u.asleep.Load() || u.quietFrom > 0 && !u.awake.Load() && time.Since(u.began) >= u.quietFrom
}

// pagePause is how long the user looks at a page before the next; pageWhole, that it is one
// piece.
var (
	pagePause = 2 * time.Second
	pageWhole bool
)

const (
	messageEvery = 500 * time.Millisecond
	inTime       = 3 * time.Second
	pageWithin   = 60 * time.Second
)

// sizes are the page's pieces, 211 KB together.
var sizes = []int{42000, 31000, 24000, 20000, 17000, 14000, 12000, 11000, 9000, 8000, 7000, 6000, 5000, 3000, 2000}

func (u *user) live(ctx context.Context, idle, moves bool) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); u.chat(ctx, idle) }()
	if !idle && !moves {
		wg.Add(1)
		go func() { defer wg.Done(); u.browse(ctx) }()
	}
	wg.Wait()
}

// chat sends a message every half second over one connection, opened again
// where it ended.
func (u *user) chat(ctx context.Context, idle bool) {
	type one struct {
		c     net.Conn
		first int // the first message on it
	}
	var conn atomic.Pointer[one]
	open := func() {
		c, err := dial(u.cl, 7, inTime)
		if err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		u.mu.Lock()
		o := &one{c, len(u.sent)}
		u.mu.Unlock()
		conn.Store(o)
		go func() {
			r := bufio.NewReader(c)
			for {
				var b [64]byte
				if _, err := io.ReadFull(r, b[:]); err != nil {
					conn.CompareAndSwap(o, nil)
					c.Close()
					return
				}
				i := int(binary.BigEndian.Uint64(b[:]))
				u.mu.Lock()
				u.took[i] = time.Since(u.sent[i])
				u.mu.Unlock()
			}
		}()
	}
	open()
	var opening atomic.Bool
	tick := time.NewTicker(messageEvery)
	defer tick.Stop()
	end, _ := ctx.Deadline()
	for {
		select {
		case <-ctx.Done():
			time.Sleep(inTime)
			if o := conn.Load(); o != nil {
				o.c.Close()
			}
			return
		case <-tick.C:
		case <-u.woken:
			u.awake.Store(true)
			tick.Reset(messageEvery)
		}
		if idle && !u.awake.Load() && time.Until(end) > 10*time.Second || u.away() {
			continue
		}
		o := conn.Load()
		u.mu.Lock()
		i := len(u.sent)
		u.sent = append(u.sent, time.Now())
		// A message without an answer for ten seconds: the connection is
		// opened again, as an application does.
		stuck := false
		for j := i - 1; o != nil && j >= o.first && !stuck; j-- {
			if _, ok := u.took[j]; ok {
				break
			}
			stuck = time.Since(u.sent[j]) > 10*time.Second
		}
		u.mu.Unlock()
		if o == nil || stuck {
			if !opening.Swap(true) {
				go func() {
					if o != nil {
						conn.CompareAndSwap(o, nil)
						o.c.Close()
					}
					open()
					opening.Store(false)
				}()
			}
			continue
		}
		var b [64]byte
		binary.BigEndian.PutUint64(b[:], uint64(i))
		o.c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		o.c.Write(b[:])
	}
}

func (u *user) browse(ctx context.Context) {
	for ctx.Err() == nil {
		if u.away() {
			select {
			case <-ctx.Done():
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		began := time.Now()
		ok := u.page(ctx)
		if ctx.Err() != nil && !ok {
			return
		}
		u.mu.Lock()
		if ok {
			u.pages = append(u.pages, time.Since(began))
		} else {
			u.pages = append(u.pages, 0)
		}
		u.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(pagePause):
		}
	}
}

// asksNowAndThen asks for a kilobyte every so often, and is otherwise quiet.
func (u *user) asksNowAndThen(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		u.mu.Lock()
		i := len(u.sent)
		u.sent = append(u.sent, time.Now())
		u.mu.Unlock()
		go func() {
			began := time.Now()
			c, err := dial(u.cl, 80, 10*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			fmt.Fprintf(c, "GET /1000 HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
			if res, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
				if n, _ := io.Copy(io.Discard, res.Body); n == 1000 {
					u.mu.Lock()
					u.took[i] = time.Since(began)
					u.mu.Unlock()
				}
			}
		}()
	}
}

// page opens the page: its first piece, then the others six at a time.
func (u *user) page(ctx context.Context) bool {
	end := time.Now().Add(pageWithin)
	piece := func(n int) bool {
		for ctx.Err() == nil && time.Now().Before(end) {
			c, err := dial(u.cl, 80, 10*time.Second)
			if err != nil {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			c.SetDeadline(end)
			stop := context.AfterFunc(ctx, func() { c.Close() })
			fmt.Fprintf(c, "GET /%d HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n", n)
			res, err := http.ReadResponse(bufio.NewReader(c), nil)
			var got int64
			if err == nil {
				got, err = io.Copy(io.Discard, res.Body)
			}
			stop()
			c.Close()
			u.bytes.Add(got)
			if err == nil && got == int64(n) {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}
	if pageWhole {
		n := 0
		for _, k := range sizes {
			n += k
		}
		return piece(n)
	}
	if !piece(sizes[0]) {
		return false
	}
	rest := make(chan int, len(sizes))
	for _, n := range sizes[1:] {
		rest <- n
	}
	close(rest)
	var wg sync.WaitGroup
	var failed atomic.Bool
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range rest {
				if !piece(n) {
					failed.Store(true)
				}
			}
		}()
	}
	wg.Wait()
	return !failed.Load()
}

func (u *user) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.sent) }

// turnedAway is how many connections the server says it turned away, for their device had as
// many as it may. It says so some time after the first of them (seatSays in the core; the
// lab's servers are built with one that is short).
func turnedAway(log []byte) (n int) {
	for l := range strings.SplitSeq(string(log), "\n") {
		if strings.Contains(l, "connections were turned away") {
			if _, v, ok := strings.Cut(l, " connections="); ok {
				k, _ := strconv.Atoi(strings.Fields(v)[0])
				n += k
			}
		}
	}
	return n
}

// result is a run's numbers, times in seconds.
type result struct {
	Name      string    `json:"name"`
	Messages  int       `json:"messages"`
	InTime    int       `json:"in_time"`
	Took      []float64 `json:"took"`
	Pages     []float64 `json:"pages"`
	NotWhole  int       `json:"not_whole"`
	KB        float64   `json:"kb"`
	Seconds   float64   `json:"seconds"`
	Connected float64   `json:"connected"`
	Conns     int       `json:"conns"`
	Stopped   int       `json:"stopped"`
	Calls     int       `json:"calls"`
	Slept     string    `json:"slept,omitempty"`
	Turned    int       `json:"turned"` // away by the server
	// Packets are all that went and came at the filter, both ways, while the user was there.
	Packets int64 `json:"packets"`
	// Waits are how long each message waited for its answer, -1 for one that got
	// none, and Sent when each went; Stops, when the filter stopped each connection
	// it did: all from when the user was there.
	Waits []float64 `json:"waits"`
	Sent  []float64 `json:"sent"`
	Stops []float64 `json:"stops"`
}

func secondsOf(d []time.Duration) []float64 {
	out := make([]float64, len(d))
	for i, v := range d {
		out[i] = v.Seconds()
	}
	return out
}

func report(o *options, u *user, l *line, log []byte, connected time.Duration, since time.Time, slept string, turned int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	ok := 0
	var took []time.Duration
	for i := range u.sent {
		if d, answered := u.took[i]; answered && d <= inTime {
			ok++
			took = append(took, d)
		}
	}
	slices.Sort(took)
	var pages []time.Duration
	unfinished := 0
	for _, p := range u.pages {
		if p == 0 {
			unfinished++
		} else {
			pages = append(pages, p)
		}
	}
	inOrder := slices.Clone(pages)
	slices.Sort(pages)
	mid := func(d []time.Duration, q float64) float64 {
		if len(d) == 0 {
			return -1
		}
		return d[int(q*float64(len(d)-1))].Seconds()
	}
	share := 0.0
	if len(u.sent) > 0 {
		share = 100 * float64(ok) / float64(len(u.sent))
	}
	fmt.Printf("%-34s messages %5.1f %% (mid %.2f s, 95 %% %.2f s)  pages %d, %d not whole, mid %.2f s, 90 %% %.2f s  %4.0f KB/s  connected in %.2f s  up %d KB, down %d KB\n",
		o.name, share, mid(took, 0.5), mid(took, 0.95), len(pages), unfinished, mid(pages, 0.5), mid(pages, 0.9), float64(u.bytes.Load())/1000/o.lasts.Seconds(), connected.Seconds(), l.up.bytes.Load()/1000, l.down.bytes.Load()/1000)
	o.rule.list()
	told, conns, stopped, calls := o.rule.told(since.Add(-time.Hour))
	told += fmt.Sprintf("; %d packets", l.packets.Load()-l.before)
	if o.results != "" {
		waits, sent := make([]float64, len(u.sent)), make([]float64, len(u.sent))
		for i, at := range u.sent {
			waits[i], sent[i] = -1, at.Sub(since).Seconds()
			if d, answered := u.took[i]; answered {
				waits[i] = d.Seconds()
			}
		}
		b, _ := json.Marshal(result{Waits: waits, Sent: sent, Stops: o.rule.stops(since), Name: o.name, Messages: len(u.sent), InTime: ok, Took: secondsOf(took), Pages: secondsOf(inOrder), NotWhole: unfinished, KB: float64(u.bytes.Load()) / 1000,
			Seconds: o.lasts.Seconds(), Connected: connected.Seconds(), Conns: conns, Stopped: stopped, Calls: calls, Slept: slept, Turned: turned, Packets: l.packets.Load() - l.before})
		if f, err := os.OpenFile(o.results, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.Write(append(b, '\n'))
			f.Close()
		}
	}
	if slept != "" {
		told += "; " + slept
	}
	if o.upload > 0 || o.download > 0 {
		u.big.report(o, u, l, log, o.download == 0)
	}
	if o.upload > 0 && o.download > 0 {
		u.upBeside.report(o, u, l, log, true)
	}
	if o.nameEvery > 0 || o.namesAtOnce > 0 || o.tlsEvery > 0 {
		u.mu.Unlock()
		u.tellAsked(o)
		u.mu.Lock()
	}
	learned := map[string]int{}
	for _, line := range strings.Split(string(log), "\n") {
		for _, w := range []string{"stops each of the server's ports", "ports no more", "when the server's ports are left has changed", "nothing came on the server's port", "begins as a call",
			"a decoy went ahead", "stopped a connection that showed its name", "made again behind another name", "no decoy goes on this network", "no decoy goes to one address", "went as it is", "a decoy arrived"} {
			if strings.Contains(line, w) {
				learned[w]++
			}
		}
	}
	fmt.Printf("%-34s filter: %s; log: %v\n", "", told, learned)
	if o.most > 0 {
		fmt.Printf("%-34s %d at the most: the server turned %d away\n", "", o.most, turned)
	}
	if o.beside > 0 {
		fmt.Printf("%-34s beside, %d KB were uploaded, %.0f %% of the line\n", "", besideBytes.Load()/1000, 100*float64(besideBytes.Load())/(l.up.rate*(time.Since(l.began).Seconds())))
	}
	fmt.Printf("%-34s measured by %d first packets, %d at the most in a second, %d dropped\n", "", l.begun.n, l.begun.most, l.begun.dropped)
}
