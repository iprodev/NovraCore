// SPDX-License-Identifier: AGPL-3.0-or-later

// Package control is the engine's control API: JSON-RPC 2.0 over a local
// socket, one JSON object to a line. It is the one way anything outside
// the engine's process drives the engine: the command line today, a user
// interface tomorrow. docs/ARCHITECTURE.md, section 11, has the methods.
//
// Who may use it is decided by who may open the socket, a file in a
// directory of its owner's; or, for an engine that serves the users of a
// system, by the server's Admit, which is told who is at the other end.
// There is no listener on the network.
package control

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/warp/places"
)

// The methods.
const (
	MethodStatus              = "engine.status"
	MethodConnect             = "engine.connect"
	MethodDisconnect          = "engine.disconnect"
	MethodProfilesList        = "profiles.list"
	MethodProfilesGet         = "profiles.get"
	MethodProfilesPut         = "profiles.put"
	MethodProfilesDelete      = "profiles.delete"
	MethodProfilesImport      = "profiles.import"
	MethodSettingsGet         = "settings.get"
	MethodSettingsPut         = "settings.put"
	MethodSubscribe           = "events.subscribe"
	MethodCheck               = "engine.check"
	MethodProfilesLink        = "profiles.link"
	MethodWARPRegister        = "warp.register"
	MethodScanStart           = "scan.start"
	MethodScanCancel          = "scan.cancel"
	MethodSpeed               = "engine.speed"
	MethodFaster              = "engine.faster"
	MethodResolvers           = "engine.resolvers"
	MethodRoutingImport       = "routing.import"
	MethodRoutingCheck        = "routing.check"
	MethodGeoInfo             = "geo.info"
	MethodGeoUpdate           = "geo.update"
	MethodProfilesRefresh     = "profiles.refresh"
	MethodSubscriptionsSet    = "subscriptions.set"
	MethodSubscriptionsDelete = "subscriptions.delete"
	MethodSubscriptionsIcon   = "subscriptions.icon"
	MethodProfilesPing        = "profiles.ping"
	MethodAddress             = "engine.address"
	MethodGeoReset            = "geo.reset"
	MethodBackupExport        = "backup.export"
	MethodBackupImport        = "backup.import"
	MethodCDNScan             = "cdn.scan"
	MethodCDNCancel           = "cdn.cancel"
	MethodCDNNow              = "cdn.now"
	MethodWARPNow             = "warp.now"
	MethodFirstsCheck         = "firsts.check"

	// NotificationEvent is the method of the notifications a
	// subscriber is sent.
	NotificationEvent = "event"
)

// Error codes: those of JSON-RPC 2.0, and Novra's own, which are small
// and positive.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeNoMethod       = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603

	CodeNotFound     = 1 // no such profile
	CodeExists       = 2 // a profile with this ID is there already
	CodeInvalidState = 3 // the engine is in no state for this
	CodeInvalid      = 4 // not a profile, a link or settings
	CodeStopped      = 5 // the engine is stopping
	CodeNotAllowed   = 6 // the peer may not do this, or may not use the API
)

// Error is an error the API answered with.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// errorOf turns an error of the engine or the store into the API's.
func errorOf(err error) *Error {
	var api *Error
	code := CodeInternal
	switch {
	case errors.As(err, &api):
		return api
	case errors.Is(err, store.ErrNotFound):
		code = CodeNotFound
	case errors.Is(err, store.ErrExists):
		code = CodeExists
	case errors.Is(err, engine.ErrInvalidTransition):
		code = CodeInvalidState
	case errors.Is(err, config.ErrInvalid):
		code = CodeInvalid
	case errors.Is(err, engine.ErrStopped):
		code = CodeStopped
	case errors.Is(err, engine.ErrNotConnected), errors.Is(err, engine.ErrBusy), errors.Is(err, engine.ErrChanged):
		code = CodeInvalidState
	case errors.Is(err, engine.ErrNoFaster):
		code = CodeInvalid
	}
	return &Error{Code: code, Message: err.Error()}
}

func invalidParams(format string, args ...any) *Error {
	return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf(format, args...)}
}

// request and response are the two messages of JSON-RPC 2.0. A request
// without an ID is a notification and gets no response.
type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// StatusResult is the answer to engine.status: the engine's status, the
// version of the program it runs in, and that of the kernel it runs on,
// where that is Linux.
type StatusResult struct {
	engine.Status
	Version string `json:"version"`
	Kernel  string `json:"kernel,omitempty"`
}

// ConnectParams are the parameters of engine.connect.
type ConnectParams struct {
	// Profile is the ID of the profile to connect.
	Profile string `json:"profile"`
	// KeepTrying has the chains tried round after round until one
	// connects, instead of failing after one round.
	KeepTrying bool `json:"keep_trying,omitempty"`
	// Way is the index of the profile's way tried first, alone for a
	// while, before the others: one a ping found soonest.
	Way *int `json:"way,omitempty"`
}

// DisconnectParams are the parameters of engine.disconnect.
type DisconnectParams struct {
	// By is who asked for it, one of askedBy, for the log to say; "" for
	// one that does not say.
	By string `json:"by,omitempty"`
}

// askedBy are those who may ask an app to disconnect, as the log names them.
var askedBy = map[string]string{
	"app":          "the app's button",
	"notification": "the notification",
	"tile":         "the quick settings tile",
	"phone":        "the phone, which took the VPN away (onRevoke)",
}

// FirstsParams are the parameters of firsts.check: packets to go ahead of the ways over
// UDP, as settings.ways.firsts has them.
type FirstsParams struct {
	Firsts []firsts.Beginning `json:"firsts"`
}

// FirstsResult is its answer: what is wrong with them and where, if anything, and in words.
type FirstsResult struct {
	Wrong *firsts.Error `json:"wrong,omitempty"`
	Error string        `json:"error,omitempty"`
}

// ProfileSummary is a profile as profiles.list gives it: what it is called
// and what it is made of, without its keys.
type ProfileSummary struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Chains []string `json:"chains"`
	// Off lists the chains turned off, by their place in Chains.
	Off []int `json:"off,omitempty"`
	// Unwritten lists those that begin with packets written for the network the device is
	// on, where none are: they are not tried there, and not to be shown.
	Unwritten []int `json:"unwritten,omitempty"`
	// Subscription is where the profile is fetched from again, if it is.
	Subscription *SubscriptionView `json:"subscription,omitempty"`
	// Servers are the servers its ways reach (hosts, CDN names, zones),
	// each once, in order.
	Servers []string `json:"servers,omitempty"`
}

// WARPView is what warp.now returns: what WARP is looked for with and where each
// list comes from, and the lists that come with Novra.
type WARPView struct {
	places.Now
	Initial places.Lists `json:"initial"`
}

// CDNView is what cdn.now returns.
type CDNView struct {
	// Servers are the profile's servers with ways through a CDN, and what holds
	// for them on the network the device is on.
	Servers []engine.CDNNow `json:"servers"`
	// Initial is what comes with Novra: what holds where neither the user nor
	// a server sets anything. Decoys, that this system sends them; Disorders, that
	// it sends a first message's second half ahead of its first.
	Initial   hellos.Settings `json:"initial"`
	Decoys    bool            `json:"decoys"`
	Disorders bool            `json:"disorders"`
}

// IDParams name a profile.
type IDParams struct {
	ID string `json:"id"`
}

// PutParams are the parameters of profiles.put.
type PutParams struct {
	Profile config.Profile `json:"profile"`
	// Replace lets the profile take the place of one with its ID.
	Replace bool `json:"replace,omitempty"`
}

// ImportParams are the parameters of profiles.import.
type ImportParams struct {
	// Link is a novra:// link.
	Link string `json:"link,omitempty"`
	// URL, in place of Link, is a page that gives the link: a
	// subscription, fetched again now and then.
	URL string `json:"url,omitempty"`
	// ID, if set, is the ID to store the profile under, in place of the
	// one in the link.
	ID string `json:"id,omitempty"`
	// Replace lets the profile take the place of one with its ID.
	// Without it a profile whose ID is taken is stored under the next
	// free one: warp-2 for warp.
	Replace bool `json:"replace,omitempty"`
}

// ImportResult says what a link was stored as.
type ImportResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// IDs are the profiles a subscription gave, ID's first: a page may
	// give several (a panel, one for each of a customer's servers beside
	// the one with all of them).
	IDs []string `json:"ids,omitempty"`
}

// PingParams are the parameters of profiles.ping.
type PingParams struct {
	// IDs are the profiles to ping; none, every profile.
	IDs []string `json:"ids,omitempty"`
	// URL is the page asked for through each; empty, a page that
	// answers 204 (engine.DefaultPingURL).
	URL string `json:"url,omitempty"`
	// TimeoutMS bounds each profile: 5000 if 0, at most 30000.
	TimeoutMS int `json:"timeout_ms,omitempty"`
	// Parallel is how many profiles at once: 4 if 0, at most 16.
	Parallel int `json:"parallel,omitempty"`
	// Ways times every way of each profile on its own and says which
	// answered soonest (engine.PingOptions.Ways): of each kind at each
	// address its best form, unless Forms.
	Ways bool `json:"ways,omitempty"`
	// Forms, with Ways, times every form of each kind too
	// (engine.PingOptions.Forms).
	Forms bool `json:"forms,omitempty"`
	// Only, with Ways and one profile, are the ways to time, by their
	// place in its order, whether on or off: as a screen where they are
	// being turned on and off has them before they are saved. None, every
	// way that is on.
	Only []int `json:"only,omitempty"`
}

// SubscriptionParams are the parameters of subscriptions.set: how often
// the page at URL is fetched again by itself.
type SubscriptionParams struct {
	URL string `json:"url"`
	// Hours: 0, as the page asks; -1, never by itself; 1 to 168, every
	// so many hours. Absent, unchanged.
	Hours *int `json:"hours,omitempty"`
	// Name is the user's name for the page's profiles; "" takes it
	// away, so that the page's own title shows. Absent, unchanged.
	Name *string `json:"name,omitempty"`
	// NewURL moves the subscription to another address: the page there
	// is fetched, and only if it gives profiles are they taken up in the
	// place of those the old one gave.
	NewURL string `json:"new_url,omitempty"`
}

// SubscriptionURLParams name a subscription by its page.
type SubscriptionURLParams struct {
	URL string `json:"url"`
}

// SettingsParams are the parameters of settings.put.
type SettingsParams struct {
	Settings config.Settings `json:"settings"`
}

// RoutingImportParams are those of routing.import.
type RoutingImportParams struct {
	// Xray is an Xray configuration, whole or its routing section alone:
	// as JSON, or as a string that holds it.
	Xray json.RawMessage `json:"xray"`
	// Outbounds maps Xray's outbound tags to the IDs of profiles whose
	// chains what their rules fit goes through.
	Outbounds map[string]string `json:"outbounds,omitempty"`
	// Apply puts the routing into the settings, in place of the one
	// there; without it the routing is only sent back.
	Apply bool `json:"apply,omitempty"`
}

// RoutingImportResult is the result of routing.import.
type RoutingImportResult struct {
	Routing  router.Config `json:"routing"`
	Warnings []string      `json:"warnings,omitempty"`
}

// RoutingCheckParams are those of routing.check.
type RoutingCheckParams struct {
	// Destinations are names or addresses, with a port or without one
	// (443 then).
	Destinations []string `json:"destinations"`
	// UDP asks about datagrams rather than streams.
	UDP bool `json:"udp,omitempty"`
	// Protocol, if set, is what the application is taken to speak.
	Protocol string `json:"protocol,omitempty"`
	// Routing, if set, is checked instead of that of the settings.
	Routing *router.Config `json:"routing,omitempty"`
}

// RoutingCheckResult is the result of routing.check.
type RoutingCheckResult struct {
	Decisions []RouteDecision `json:"decisions"`
}

// RouteDecision is what the routing rules make of one destination.
type RouteDecision struct {
	Destination string `json:"destination"`
	Network     string `json:"network"`
	Action      string `json:"action"`
	Outbound    string `json:"outbound,omitempty"`
	Why         string `json:"why"`
}

// GeoInfoResult is the result of geo.info.
type GeoInfoResult struct {
	Files []geo.About `json:"files"`
	// Countries are the codes of the countries Novra has a list for.
	Countries []string `json:"countries"`
	// Sources says where the lists that come with Novra were taken from.
	Sources string `json:"sources"`
}

// GeoResetParams are those of geo.reset.
type GeoResetParams struct {
	// Kind is "geosite" or "geoip"; empty for both.
	Kind string `json:"kind,omitempty"`
}

// GeoUpdateParams are the parameters of geo.update.
type GeoUpdateParams struct {
	// Kind is "geosite" or "geoip"; empty for both.
	Kind string `json:"kind,omitempty"`
	// URL, with a kind, is where it is downloaded from instead of where
	// the settings say.
	URL string `json:"url,omitempty"`
}

// GeoUpdateResult is the result of geo.update.
type GeoUpdateResult struct {
	Updated []geo.Info `json:"updated"`
}

// LinkResult is the result of profiles.link.
type LinkResult struct {
	// Link is the profile as a novra:// link. It holds the profile's
	// keys.
	Link string `json:"link"`
}

// ScanParams are the parameters of scan.start.
type ScanParams struct {
	// Profile is the ID of the profile to search resolvers for.
	Profile string `json:"profile"`
	// Chain is the index of its chain to search for; absent, the first
	// that runs over DNS.
	Chain *int `json:"chain,omitempty"`
	// Keep puts what is found into the profile, before its own
	// resolvers, once the search is over.
	Keep bool `json:"keep,omitempty"`
}

// CDNScanParams are the parameters of cdn.scan.
type CDNScanParams struct {
	// Profile is the ID of the profile to search addresses of its CDN
	// for.
	Profile string `json:"profile"`
	// Chain is the index of its way through a CDN; absent, its first.
	Chain *int `json:"chain,omitempty"`
	// Ranges are where to search, as prefixes (CIDR); Cloudflare's if
	// absent.
	Ranges []string `json:"ranges,omitempty"`
	// Tries is how many addresses are tried (400 if absent, at most
	// 4096); Want, how many of the soonest are checked whole (8).
	Tries int `json:"tries,omitempty"`
	Want  int `json:"want,omitempty"`
	// Keep puts the addresses that carried the way into the settings'
	// cdn.addresses, first, once the search is over.
	Keep bool `json:"keep,omitempty"`
}

// ResolversResult is the result of engine.resolvers: the resolvers of the
// chains over DNS that are connected, each chain's busiest first.
type ResolversResult struct {
	Resolvers []engine.ResolverStatus `json:"resolvers"`
}

// SpeedParams are the parameters of engine.speed.
type SpeedParams struct {
	// URL is the speed test's server; absent, Cloudflare's.
	URL string `json:"url,omitempty"`
}

// WARPParams are the parameters of warp.register.
type WARPParams struct {
	// MASQUEFirst puts MASQUE before WireGuard in what the profile
	// tries.
	MASQUEFirst bool `json:"masque_first,omitempty"`
	// Name is the profile's; empty means "WARP".
	Name string `json:"name,omitempty"`
}
