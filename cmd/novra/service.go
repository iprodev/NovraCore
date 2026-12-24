// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/service"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/version"
)

// api is how the commands reach the control API: over the socket of an
// engine that is running, or, for the store alone, in this process.
// Profiles and settings can be looked after either way; connecting needs
// the engine.
type api struct {
	dir    string
	client *control.Client // nil when no engine is running
	local  *control.Server
}

// dirFlag adds the option every command of the service has.
func dirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", "", "")
}

// openStore opens the store in dir, or where it is when dir is empty.
func openStore(dir string) (*store.Store, error) {
	if dir == "" {
		var err error
		if dir, err = store.DefaultDir(); err != nil {
			return nil, err
		}
	}
	return store.Open(dir)
}

// openAPI reaches the engine whose store is in dir if one is running, and
// the store itself if not.
func openAPI(ctx context.Context, dir string) (*api, error) {
	st, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	a := &api{dir: st.Dir(), local: &control.Server{Store: st, Version: version.String("novra")}}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	client, err := control.Dial(dctx, service.SocketIn(st.Dir()))
	if errors.Is(err, control.ErrNoEngine) && dir == "" && os.Getenv(store.DirVariable) == "" && service.SystemSocket != "" {
		// No engine of this user's: the system's, if it runs, as when
		// the app installed it.
		if system, serr := control.Dial(dctx, service.SystemSocket); serr == nil {
			client, err = system, nil
		}
	}
	if err == nil {
		a.client = client
	} else if !errors.Is(err, control.ErrNoEngine) {
		return nil, err
	}
	return a, nil
}

func (a *api) close() {
	if a.client != nil {
		a.client.Close()
	}
}

// errNotRunning is what a command that needs the engine says when there
// is none.
func (a *api) errNotRunning() error {
	where := a.dir
	if service.SystemSocket != "" {
		where += ", nor at " + service.SystemSocket
	}
	return fmt.Errorf("novrad is not running (nothing answers in %s). Start it with: novrad\n"+
		"or connect in this terminal instead: novra connect <profile>", where)
}

// call calls a method, on the engine if one runs.
func (a *api) call(ctx context.Context, method string, params, result any) error {
	if a.client != nil {
		return a.client.Call(ctx, method, params, result)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if params == nil {
		raw = nil
	}
	got, err := a.local.Call(ctx, method, raw)
	if err != nil {
		var apiErr *control.Error
		if errors.As(err, &apiErr) && apiErr.Code == control.CodeStopped {
			return a.errNotRunning()
		}
		return err
	}
	if result == nil {
		return nil
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, result)
}

// profileCmd looks after the stored profiles.
func profileCmd(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return cli.Bad("say add, list, show or remove")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("profile add", flag.ContinueOnError)
		dir := dirFlag(fs)
		id := fs.String("id", "", "")
		replace := fs.Bool("replace", false, "")
		if err := cli.Parse(fs, args[1:], 1, 1, "the link"); err != nil {
			return err
		}
		params := control.ImportParams{ID: *id, Replace: *replace}
		if arg := fs.Arg(0); strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://") {
			// A subscription: a page that gives the link, fetched
			// again now and then.
			params.URL = arg
		} else if config.IsLink(arg) {
			params.Link = arg // whole: it may say which page it is from
		} else {
			// A profile in a file goes the way a link goes: as a link.
			p, err := loadProfile(arg, stdin)
			if err != nil {
				return err
			}
			if params.Link, err = config.EncodeLink(p); err != nil {
				return err
			}
		}
		a, err := openAPI(ctx, *dir)
		if err != nil {
			return err
		}
		defer a.close()
		var added control.ImportResult
		if err := a.call(ctx, control.MethodProfilesImport, params, &added); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "%s\n", added.ID)
		return err

	case "list":
		fs := flag.NewFlagSet("profile list", flag.ContinueOnError)
		dir := dirFlag(fs)
		if err := cli.Parse(fs, args[1:], 0, 0, ""); err != nil {
			return err
		}
		a, err := openAPI(ctx, *dir)
		if err != nil {
			return err
		}
		defer a.close()
		var list []control.ProfileSummary
		if err := a.call(ctx, control.MethodProfilesList, nil, &list); err != nil {
			return err
		}
		for _, p := range list {
			fmt.Fprintf(stdout, "%s\t%s\n", p.ID, p.Name)
			for _, chain := range p.Chains {
				fmt.Fprintf(stdout, "\t%s\n", chain)
			}
		}
		return nil

	case "show":
		fs := flag.NewFlagSet("profile show", flag.ContinueOnError)
		dir := dirFlag(fs)
		asLink := fs.Bool("link", false, "")
		if err := cli.Parse(fs, args[1:], 1, 1, "the profile's ID"); err != nil {
			return err
		}
		a, err := openAPI(ctx, *dir)
		if err != nil {
			return err
		}
		defer a.close()
		var p config.Profile
		if err := a.call(ctx, control.MethodProfilesGet, control.IDParams{ID: fs.Arg(0)}, &p); err != nil {
			return err
		}
		if *asLink {
			link, err := config.EncodeLink(p)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(stdout, link)
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)

	case "remove":
		fs := flag.NewFlagSet("profile remove", flag.ContinueOnError)
		dir := dirFlag(fs)
		if err := cli.Parse(fs, args[1:], 1, 1, "the profile's ID"); err != nil {
			return err
		}
		a, err := openAPI(ctx, *dir)
		if err != nil {
			return err
		}
		defer a.close()
		return a.call(ctx, control.MethodProfilesDelete, control.IDParams{ID: fs.Arg(0)}, nil)

	case "refresh":
		fs := flag.NewFlagSet("profile refresh", flag.ContinueOnError)
		dir := dirFlag(fs)
		if err := cli.Parse(fs, args[1:], 1, 1, "the profile's ID"); err != nil {
			return err
		}
		a, err := openAPI(ctx, *dir)
		if err != nil {
			return err
		}
		defer a.close()
		var r control.RefreshResult
		if err := a.call(ctx, control.MethodProfilesRefresh, control.IDParams{ID: fs.Arg(0)}, &r); err != nil {
			return err
		}
		if r.Changed {
			_, err = fmt.Fprintf(stdout, "%s: a new link, taken the next time it connects\n", r.ID)
		} else {
			_, err = fmt.Fprintf(stdout, "%s: as it was\n", r.ID)
		}
		return err
	}
	return cli.Bad("there is no command %q", "profile "+args[0])
}

// upCmd has the engine connect a profile, and follows it until it is
// connected or has failed.
func upCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	dir := dirFlag(fs)
	keepTrying := fs.Bool("keep-trying", false, "")
	if err := cli.Parse(fs, args, 1, 1, "the profile's ID"); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	if a.client == nil {
		return a.errNotRunning()
	}
	// Watching from before the request, so that nothing is missed.
	status, err := a.client.Subscribe(ctx)
	if err != nil {
		return err
	}
	if status.State == engine.StateConnected && status.Profile == fs.Arg(0) {
		_, err := fmt.Fprintln(stdout, statusLine(status.Status))
		return err
	}
	if status.State != engine.StateIdle {
		// Something else is up, or was being brought up: it goes
		// down first.
		if err := a.client.Call(ctx, control.MethodDisconnect, nil, nil); err != nil {
			return err
		}
	}
	if err := a.client.Call(ctx, control.MethodConnect, control.ConnectParams{Profile: fs.Arg(0), KeepTrying: *keepTrying}, nil); err != nil {
		return err
	}
	asked := false
	for {
		select {
		case u, ok := <-a.client.Events():
			if !ok {
				return errors.New("novrad went away")
			}
			if u.Log != nil {
				// The engine's last word on a failure is the
				// failure itself, which this command ends with.
				if line := logLine(u.Log); !strings.HasPrefix(line, "ERROR not connected ") {
					fmt.Fprintln(stderr, line)
				}
				continue
			}
			if u.Status == nil {
				continue
			}
			// The states that came before the request are not
			// about it.
			if u.Status.State == engine.StateConnecting {
				asked = true
			}
			if !asked {
				continue
			}
			switch u.Status.State {
			case engine.StateConnected:
				_, err := fmt.Fprintln(stdout, statusLine(*u.Status))
				return err
			case engine.StateFailed:
				return errors.New(u.Status.Error)
			case engine.StateIdle:
				return errors.New("it was taken down again")
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// downCmd has the engine take the connection down.
func downCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	dir := dirFlag(fs)
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	return a.call(ctx, control.MethodDisconnect, nil, nil)
}

// speedCmd has the engine measure the connection.
func speedCmd(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("speed", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "")
	server := fs.String("url", "", "")
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var r engine.SpeedResult
	if err := a.call(ctx, control.MethodSpeed, control.SpeedParams{URL: *server}, &r); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	where := r.URL
	if r.Colo != "" {
		where += " (" + r.Colo + ")"
	}
	fmt.Fprintf(stdout, "over %s, to %s\n", r.Chain, where)
	fmt.Fprintf(stdout, "latency %d ms, jitter %d ms\n", r.LatencyMS, r.JitterMS)
	for _, way := range []struct {
		name       string
		bps, bytes int64
		err        string
	}{{"down", r.DownBPS, r.DownBytes, r.DownError}, {"up", r.UpBPS, r.UpBytes, r.UpError}} {
		if way.err != "" {
			fmt.Fprintf(stdout, "%-4s  failed: %s\n", way.name, way.err)
			continue
		}
		fmt.Fprintf(stdout, "%-4s  %.2f Mbit/s (%s)\n", way.name, float64(way.bps)/1e6, bytesText(uint64(way.bytes)))
	}
	return nil
}

// fasterCmd has the engine look for a faster way for the chain that is
// connected, and move to it.
func fasterCmd(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("faster", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "")
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var r engine.FasterResult
	if err := a.call(ctx, control.MethodFaster, nil, &r); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	fmt.Fprintf(stdout, "in use: %s, %s\n", r.Way, msText(r.WayMS))
	if r.Fastest != "" {
		fmt.Fprintf(stdout, "fastest of %d others (%d answered): %s, %s\n", r.Tried, r.Answered, r.Fastest, msText(r.FastestMS))
	} else {
		fmt.Fprintf(stdout, "none of %d others answered\n", r.Tried)
	}
	switch {
	case r.Moved:
		fmt.Fprintln(stdout, "moved to it")
	case r.Error != "":
		fmt.Fprintf(stdout, "not moved to it: %s\n", r.Error)
	default:
		fmt.Fprintln(stdout, "the way in use is fast enough: stayed")
	}
	return nil
}

// msText says a handshake's time, or that there was none.
func msText(ms int64) string {
	if ms == 0 {
		return "no answer"
	}
	return fmt.Sprintf("%d ms", ms)
}

// statusCmd prints the engine's status.
func statusCmd(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "")
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var status control.StatusResult
	if err := a.call(ctx, control.MethodStatus, nil, &status); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	fmt.Fprintln(stdout, statusLine(status.Status))
	if status.StateName != engine.StateIdle.String() && status.StateName != engine.StateFailed.String() {
		fmt.Fprintf(stdout, "streams: %d opened, %d failed; %s sent, %s received\n",
			status.StreamsOpened, status.StreamsFailed, bytesText(status.BytesSent), bytesText(status.BytesReceived))
		if status.Direct+status.Blocked > 0 {
			fmt.Fprintf(stdout, "routing: %d reached directly, %d refused\n", status.Direct, status.Blocked)
		}
	}
	if a := status.Account; a != nil {
		fmt.Fprintln(stdout, accountLine(*a))
	}
	return nil
}

// accountLine says what the server says of the user's account.
func accountLine(a engine.Account) string {
	used := a.Up + a.Down
	line := fmt.Sprintf("account: %s, %s used", a.Name, quotaText(used))
	if a.Quota > 0 {
		line += fmt.Sprintf(" of %s (%s left)", quotaText(a.Quota), quotaText(max(a.Quota-used, 0)))
	}
	if !a.Expires.IsZero() {
		line += ", until " + a.Expires.Local().Format("2006-01-02 15:04")
	}
	return line
}

// routeCmd says what the routing rules of the settings make of
// destinations, without connecting anything; or, with "import", reads an
// Xray routing.
func routeCmd(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "import" {
		return routeImport(ctx, args[1:], stdin, stdout)
	}
	fs := flag.NewFlagSet("route", flag.ContinueOnError)
	dir := dirFlag(fs)
	udp := fs.Bool("udp", false, "")
	protocol := fs.String("protocol", "", "")
	if err := cli.Parse(fs, args, 1, 64, ""); err != nil {
		return err
	}
	for _, arg := range fs.Args() {
		if _, err := control.ParseDestination(arg); err != nil {
			return cli.Bad("%s: %v", arg, err)
		}
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var result control.RoutingCheckResult
	if err := a.call(ctx, control.MethodRoutingCheck, control.RoutingCheckParams{Destinations: fs.Args(), UDP: *udp, Protocol: *protocol}, &result); err != nil {
		return err
	}
	for _, d := range result.Decisions {
		action := d.Action
		if d.Outbound != "" {
			action += " via " + d.Outbound
		}
		fmt.Fprintf(stdout, "%s %s: %s (%s)\n", d.Network, d.Destination, action, d.Why)
	}
	return nil
}

// outboundFlags gathers -outbound TAG=PROFILE options.
type outboundFlags map[string]string

func (o outboundFlags) String() string { return "" }

func (o outboundFlags) Set(v string) error {
	tag, id, ok := strings.Cut(v, "=")
	if !ok || tag == "" || id == "" {
		return fmt.Errorf("%q: write TAG=PROFILE", v)
	}
	o[tag] = id
	return nil
}

// routeImport reads an Xray configuration, whole or its routing section,
// and prints the routing Novra makes of it; with -apply it puts it into
// the settings.
func routeImport(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("route import", flag.ContinueOnError)
	dir := dirFlag(fs)
	apply := fs.Bool("apply", false, "")
	outbounds := outboundFlags{}
	fs.Var(outbounds, "outbound", "")
	if err := cli.Parse(fs, args, 1, 1, "the Xray configuration"); err != nil {
		return err
	}
	raw, err := readFileOrStdin(fs.Arg(0), stdin)
	if err != nil {
		return err
	}
	if !json.Valid(raw) {
		return cli.Bad("%s is not JSON", fs.Arg(0))
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var result control.RoutingImportResult
	if err := a.call(ctx, control.MethodRoutingImport, control.RoutingImportParams{Xray: raw, Outbounds: outbounds, Apply: *apply}, &result); err != nil {
		return err
	}
	for _, w := range result.Warnings {
		fmt.Fprintln(stdout, "warning:", w)
	}
	out, err := json.MarshalIndent(result.Routing, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\n", out)
	if *apply {
		fmt.Fprintln(stdout, "The routing is in the settings; it takes effect with the next connection.")
	}
	return nil
}

// readFileOrStdin reads a file, or what comes in when it is "-".
func readFileOrStdin(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(stdin, 8<<20))
	}
	return os.ReadFile(name)
}

// geoCmd tells of the lists the routing rules read, and downloads them.
func geoCmd(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return cli.Bad("say info or update")
	}
	fs := flag.NewFlagSet("geo "+args[0], flag.ContinueOnError)
	dir := dirFlag(fs)
	url := fs.String("url", "", "")
	switch args[0] {
	case "info":
		if err := cli.Parse(fs, args[1:], 0, 0, ""); err != nil {
			return err
		}
	case "update":
		if err := cli.Parse(fs, args[1:], 0, 1, ""); err != nil {
			return err
		}
	default:
		return cli.Bad("there is no command %q", "geo "+args[0])
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	if args[0] == "info" {
		var info control.GeoInfoResult
		if err := a.call(ctx, control.MethodGeoInfo, nil, &info); err != nil {
			return err
		}
		for _, f := range info.Files {
			line := fmt.Sprintf("%s: %s, %d tags, %d bytes", f.Kind, f.Origin, f.Tags, f.Size)
			if !f.Modified.IsZero() {
				line += ", " + f.Modified.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintln(stdout, line)
		}
		fmt.Fprintf(stdout, "countries: %d (%s)\n", len(info.Countries), strings.Join(info.Countries, " "))
		fmt.Fprintf(stdout, "built in: %s", info.Sources)
		return nil
	}
	params := control.GeoUpdateParams{Kind: fs.Arg(0), URL: *url}
	var result control.GeoUpdateResult
	err = a.call(ctx, control.MethodGeoUpdate, params, &result)
	for _, u := range result.Updated {
		fmt.Fprintf(stdout, "%s: %d tags, %d bytes, from %s\n", u.Kind, u.Tags, u.Size, u.URL)
	}
	if err == nil && len(result.Updated) > 0 {
		fmt.Fprintln(stdout, "The routing rules read them from the next connection on.")
	}
	return err
}

// logCmd follows the engine: its changes of state and its log.
func logCmd(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	dir := dirFlag(fs)
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	if a.client == nil {
		return a.errNotRunning()
	}
	status, err := a.client.Subscribe(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, statusLine(status.Status))
	for {
		select {
		case u, ok := <-a.client.Events():
			switch {
			case !ok:
				return errors.New("novrad went away")
			case u.Log != nil:
				fmt.Fprintln(stdout, logLine(u.Log))
			case u.Status != nil:
				fmt.Fprintln(stdout, statusLine(*u.Status))
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// settingsCmd prints the settings, or changes one of them.
func settingsCmd(ctx context.Context, args []string, stdout io.Writer) error {
	set := len(args) > 0 && args[0] == "set"
	if set {
		args = args[1:]
	}
	fs := flag.NewFlagSet("settings", flag.ContinueOnError)
	dir := dirFlag(fs)
	if !set {
		if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
			return err
		}
	} else {
		if err := cli.Parse(fs, args, 0, 2, ""); err != nil {
			return err
		}
		switch fs.NArg() {
		case 0:
			return cli.Bad("the setting's name is missing")
		case 1:
			return cli.Bad("the setting's value is missing")
		}
	}
	a, err := openAPI(ctx, *dir)
	if err != nil {
		return err
	}
	defer a.close()
	var settings config.Settings
	if err := a.call(ctx, control.MethodSettingsGet, nil, &settings); err != nil {
		return err
	}
	if !set {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(settings)
	}
	changed, err := withSetting(settings, fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	return a.call(ctx, control.MethodSettingsPut, control.SettingsParams{Settings: changed}, nil)
}

// withSetting returns settings with the one named by a path of field
// names, such as socks5.listen, set to value. The value is read as JSON
// where that fits the setting, and as the text itself where it does not,
// so that text needs no quotation marks, also when it is a number: a
// profile may be called 7. Where the setting is a list, of texts or of
// numbers, the value may name them with commas between, and nothing for
// none: routing.direct iran,private. Names are the ones novra settings
// prints.
func withSetting(settings config.Settings, path, value string) (config.Settings, error) {
	var parsed any
	if json.Unmarshal([]byte(value), &parsed) != nil {
		parsed = value
	}
	changed, err := setIn(settings, path, parsed)
	if err == nil {
		return changed, nil
	}
	if _, isText := parsed.(string); !isText {
		if as, textErr := setIn(settings, path, value); textErr == nil {
			return as, nil
		}
	}
	// As a list. What is wrong with the list is said when the setting
	// takes lists; otherwise the first complaint stands.
	texts, numbers := []any{}, []any{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		texts = append(texts, item)
		if n, err := strconv.Atoi(item); err == nil {
			numbers = append(numbers, n)
		}
	}
	lists := [][]any{texts}
	if len(numbers) == len(texts) {
		lists = append(lists, numbers)
	}
	for _, list := range lists {
		as, listErr := setIn(settings, path, list)
		if listErr == nil {
			return as, nil
		}
		if !strings.Contains(listErr.Error(), "cannot unmarshal") && !strings.Contains(listErr.Error(), "there is no setting") {
			return changed, listErr
		}
	}
	return changed, err
}

// setIn sets one field of the settings, by its path, and returns the
// settings if they are still valid.
func setIn(settings config.Settings, path string, value any) (config.Settings, error) {
	raw, err := json.Marshal(settings)
	if err != nil {
		return settings, err
	}
	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return settings, err
	}
	names := strings.Split(path, ".")
	at := tree
	for _, name := range names[:len(names)-1] {
		if at[name] == nil {
			// A group left out where all of it is as by default; one
			// that is none is told apart below.
			at[name] = map[string]any{}
		}
		next, ok := at[name].(map[string]any)
		if !ok {
			return settings, fmt.Errorf("there is no setting %q", path)
		}
		at = next
	}
	at[names[len(names)-1]] = value
	if raw, err = json.Marshal(tree); err != nil {
		return settings, err
	}
	changed, err := config.DecodeSettings(raw)
	if err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return settings, fmt.Errorf("there is no setting %q", path)
		}
		return settings, err
	}
	return changed, nil
}

// statusLine says a status in a line.
func statusLine(s engine.Status) string {
	what := s.Name
	if what != "" && s.Profile != "" {
		what += " (" + s.Profile + ")"
	}
	line := s.StateName
	switch s.StateName {
	case engine.StateIdle.String():
		return "idle: nothing is connected"
	case engine.StateConnected.String():
		line += ": " + what + " over " + s.Chain
		if s.SOCKS5 != "" {
			line += ", socks5 " + s.SOCKS5
		}
		if s.TUN != "" {
			line += ", tun " + s.TUN
		}
	case engine.StateFailed.String():
		line += ": " + what + ": " + s.Error
	default:
		if what != "" {
			line += ": " + what
		}
		if len(s.Trying) > 0 {
			line += ", trying " + strings.Join(s.Trying, " and ")
		}
		if s.Error != "" {
			line += " (" + s.Error + ")"
		}
	}
	return line
}

// logLine says a log record, as the engine publishes it, in a line.
func logLine(raw json.RawMessage) string {
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil {
		return string(raw)
	}
	level, _ := record["level"].(string)
	msg, _ := record["msg"].(string)
	delete(record, "time")
	delete(record, "level")
	delete(record, "msg")
	keys := make([]string, 0, len(record))
	for k := range record {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", level, msg)
	for _, k := range keys {
		text := fmt.Sprint(record[k])
		if strings.ContainsAny(text, " \t\"=") {
			text = strconv.Quote(text)
		}
		fmt.Fprintf(&b, " %s=%s", k, text)
	}
	return b.String()
}

// bytesText says a number of bytes the way people do.
// quotaText says an amount as servers give quotas: in powers of 1000, so
// that a quota of 50GB reads as 50 GB.
func quotaText(n int64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.2f TB", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func bytesText(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
