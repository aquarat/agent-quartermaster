package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// Multi-set env releases (docs/API.md "Multi-set env releases"): one request for several
// env sets of one organisation, one owner tap, then each approved set collected once.

// GroupOptions is one multi-set delivery: run (process), checkout (file) or checkout-shell.
type GroupOptions struct {
	Selectors envset.Selectors
	Mode      string
	Why       string
	TTL       int
	// FileDir: checkout's directory for the files (one per set, named after the set);
	// empty: the working directory, under the rules --file uses.
	FileDir string
	// Quote: checkout --quote (values that need quotes are written NAME='value').
	Quote   bool
	Command []string
	Run     func(exe string, argv, env []string) error
}

// IsGroup reports whether the selectors need a multi-set request: more than one path, a
// glob or a regex (one exact path is the classic single-set request).
func IsGroup(paths []string, regex string) bool {
	if regex != "" || len(paths) > 1 {
		return true
	}
	return len(paths) == 1 && strings.ContainsAny(paths[0], "*?")
}

// SplitSelectors sorts what the command line named into exact paths and globs.
func SplitSelectors(paths []string, regex string) envset.Selectors {
	s := envset.Selectors{Paths: []string{}, Globs: []string{}, Regex: regex}
	for _, p := range paths {
		if strings.ContainsAny(p, "*?") {
			s.Globs = append(s.Globs, p)
		} else {
			s.Paths = append(s.Paths, p)
		}
	}
	return s
}

// EnvGroup asks for one release of several sets and hands them over in o.Mode.
func (e *Env) EnvGroup(ctx context.Context, o GroupOptions) error {
	if _, err := o.Selectors.Valid(); err != nil {
		return &UsageError{Msg: err.Error()}
	}
	var exe string
	var err error
	switch o.Mode {
	case "process":
		if len(o.Command) == 0 {
			return &UsageError{Msg: "run needs -- COMMAND"}
		}
		if exe, err = exec.LookPath(o.Command[0]); err != nil {
			return err
		}
	case "shell":
		if e.StdoutIsTTY {
			return errors.New("refusing shell exports to terminal; use eval with command substitution")
		}
	case "file":
		if err = filePreflight(o.FileDir, ""); err != nil {
			return err
		}
	default:
		return &UsageError{Msg: "several sets go to run, checkout or checkout-shell (aqmas get prints one secret)"}
	}
	why, err := e.checkWhy(o.Why)
	if err != nil {
		return err
	}
	cfg, c, err := e.authedClient()
	if err != nil {
		return err
	}
	if o.Mode == "shell" {
		// Before the owner is asked, as for one set: a set named outright that is still
		// checked out to a shell (a glob's or the regex's matches are known only later).
		for _, p := range o.Selectors.Paths {
			if e.shellCheckedOut(cfg, p) {
				return shellCheckoutLeft(p)
			}
		}
	}
	got, err := e.groupRelease(ctx, cfg, c, o, why)
	if err != nil {
		return err
	}
	defer func() {
		for _, x := range got {
			wipe(x.out.Entries)
		}
	}()
	switch o.Mode {
	case "process":
		env := []string{}
		for _, n := range []string{"HOME", "PATH", "USER", "LANG", "TMPDIR", "TERM"} {
			if v, ok := os.LookupEnv(n); ok {
				env = append(env, n+"="+v)
			}
		}
		for _, x := range got {
			for _, v := range x.out.Entries {
				env = append(env, v.Name+"="+v.Value)
			}
		}
		if o.Run != nil {
			return o.Run(exe, o.Command, env)
		}
		return syscall.Exec(exe, o.Command, env)
	case "file":
		names, err := fileNames(got)
		if err != nil {
			return err
		}
		for i, x := range got {
			slot, err := e.envSlot(cfg, x.b.Path, "file")
			if err != nil {
				return err
			}
			r := checkoutRecord{Path: x.b.Path, Mode: "file", Grant: x.out.Release.Grant, Names: envset.Names(x.out.Entries), Until: x.out.Release.Until}
			if err := e.fileCheckout(slot, o.FileDir, names[i], r, x.out.Entries, o.Quote); err != nil {
				return fmt.Errorf("%s: %w (the sets before it are checked out; aqmas checkin each)", x.b.Path, err)
			}
		}
		return nil
	}
	var all []envset.Entry
	for _, x := range got {
		slot, err := e.envSlot(cfg, x.b.Path, "shell")
		if err != nil {
			return err
		}
		if err = e.saveShell(slot, checkoutRecord{Path: x.b.Path, Mode: "shell", Grant: x.out.Release.Grant, Names: envset.Names(x.out.Entries), Until: x.out.Release.Until}); err != nil {
			return err
		}
		all = append(all, x.out.Entries...)
	}
	if _, err = io.WriteString(e.Stdout, shellExports(all)); err == nil {
		e.logf("shell-mode release of %d sets: children inherit these values until checkin-shell (of each set); other processes of this user may read them", len(got))
	}
	return err
}

type collected struct {
	b   envset.Binding
	out envset.Collection
}

// shellCheckedOut reports whether path has a shell checkout that was never checked in: a new
// one could not save its record, which is found out only after the values were collected.
func (e *Env) shellCheckedOut(cfg *Config, path string) bool {
	slot, err := e.envSlot(cfg, path, "shell")
	if err != nil {
		return false
	}
	d, err := trustedDir(e.Paths.ConfigDir, true)
	if err != nil {
		return false
	}
	defer d.Close()
	_, err = readRecord(d, slot)
	return err == nil
}

func shellCheckoutLeft(path string) error {
	return fmt.Errorf("%s is already checked out to a shell: eval \"$(aqmas checkin-shell %s)\" first", path, path)
}

// fileNames: each set's file is SET.env; sets that share a name get SERVICE.SET.env. A slug
// holds no dot, so SERVICE.SET.env never meets another set's SET.env, and two sets of one
// organisation never share SERVICE and SET; fileNames still refuses a duplicate.
func fileNames(got []collected) ([]string, error) {
	out := make([]string, len(got))
	seen := map[string]bool{}
	for i, x := range got {
		parts := strings.Split(x.b.Path, "/")
		if len(parts) != 3 {
			return nil, errors.New("not an org/service/set path: " + x.b.Path)
		}
		out[i] = parts[2] + ".env"
		for j, y := range got {
			// A path of another shape is refused when its own turn comes.
			if p := strings.Split(y.b.Path, "/"); j != i && len(p) == 3 && p[2] == parts[2] {
				out[i] = parts[1] + "." + parts[2] + ".env"
			}
		}
		if seen[out[i]] {
			return nil, errors.New("two sets would get the same file name " + out[i])
		}
		seen[out[i]] = true
	}
	return out, nil
}

// groupRelease makes the request, waits for the owner, verifies what was approved against
// what was asked and collects each approved set once.
func (e *Env) groupRelease(ctx context.Context, cfg *Config, c *APIClient, o GroupOptions, why string) ([]collected, error) {
	sel := o.Selectors
	if sel.Paths == nil {
		sel.Paths = []string{}
	}
	if sel.Globs == nil {
		sel.Globs = []string{}
	}
	var g envset.Group
	if err := c.do(ctx, "POST", "/v2/env/groups", envset.GroupRequest{Selectors: sel, Mode: o.Mode, Reason: why, TTL: o.TTL, NameRules: 2, FileQuote: o.Quote && o.Mode == "file"}, &g); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.HTTPStatus == 404 && ae.Code == "http_404" {
			// The route itself is missing (a JSON not_found is about the organisation).
			return nil, errors.New("this broker does not take several sets in one request (it is older than aqmas 0.15.0): ask for one path at a time")
		}
		return nil, err
	}
	if !safeID(g.ID) || g.Mode != o.Mode || g.Status != "pending" && g.Status != "approved" || !sameSelectors(g.Selectors, sel) {
		return nil, errors.New("invalid env request response")
	}
	id := g.ID
	n := len(sel.Paths) + len(sel.Globs)
	if sel.Regex != "" {
		n++
	}
	if g.Listed {
		var paths []string
		for _, b := range g.Members {
			paths = append(paths, b.Path)
		}
		e.logf("matched %d set(s): %s", len(paths), strings.Join(paths, ", "))
	}
	e.logf("awaiting one %s release for %d selector(s); open the approval page · Ref %s", o.Mode, n, RefCode(id))
	end := time.Now().Add(min(time.Until(time.UnixMilli(g.Deadline))+2*time.Minute, 24*time.Hour))
	defer func() {
		if ctx.Err() != nil {
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.do(bg, "POST", "/v2/env/groups/"+id+"/cancel", nil, nil)
		}
	}()
	for g.Status == "pending" {
		if err := sleepCtx(ctx, time.Second); err != nil {
			return nil, err
		}
		g = envset.Group{}
		if err := c.do(ctx, "GET", "/v2/env/groups/"+id, nil, &g); err != nil {
			return nil, err
		}
		if g.ID != id || g.Mode != o.Mode {
			return nil, errors.New("env request changed")
		}
		if g.Status == "pending" && time.Now().After(end) {
			return nil, &DecisionError{Status: "expired", What: "env request"}
		}
	}
	if g.Status != "approved" {
		return nil, &DecisionError{Status: g.Status, What: "env request", OwnerNote: g.OwnerNote}
	}
	// Exactly what was asked for: sets the selectors name, of one organisation, in this mode,
	// each once; and run refuses key names that two sets share.
	m, err := sel.Matcher()
	if err != nil {
		return nil, &UsageError{Msg: err.Error()}
	}
	var out []collected
	seen := map[string]bool{}
	for _, v := range g.Releases {
		// A set's path (a regex selector may match text that is none), in the selectors'
		// organisation (written out in every selector), and matched by them.
		if !envset.ValidPath(v.Path) || !strings.HasPrefix(v.Path, m.Org+"/") || !m.Match(v.Path) || v.Mode != o.Mode || seen[v.Set] || !safeID(v.ID) || !safeID(v.Grant) || v.Status != "approved" || v.Consumed || v.Until <= e.now().UnixMilli() || len(out) > 0 && v.Org != out[0].b.Org {
			return nil, errors.New("the approved sets are not the ones asked for")
		}
		seen[v.Set] = true
		out = append(out, collected{b: v.Binding})
	}
	if len(out) == 0 {
		return nil, errors.New("nothing was approved")
	}
	if o.Mode != "file" {
		var bs []envset.Binding
		for _, x := range out {
			bs = append(bs, x.b)
		}
		if clash := envset.Clashes(bs); len(clash) > 0 {
			return nil, fmt.Errorf("refusing: these key names are in more than one approved set, and %s puts them into one environment: %s", map[string]string{"process": "aqmas run", "shell": "aqmas checkout-shell"}[o.Mode], clashWords(clash, bs))
		}
		for _, x := range out {
			for _, name := range x.b.Names {
				if _, ok := os.LookupEnv(name); ok && !slices.Contains(envset.Blocked(x.b.Names), name) {
					return nil, fmt.Errorf("refusing to replace inherited %s (from %s): unset it first", name, x.b.Path)
				}
			}
		}
	}
	if o.Mode == "file" {
		// Every file can be made before anything is collected (a collection is once only).
		names, err := fileNames(out)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if err := filePreflight(o.FileDir, name); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if o.Mode == "shell" {
		// Every record can be saved before anything is collected (a collection is once only).
		for _, x := range out {
			if e.shellCheckedOut(cfg, x.b.Path) {
				return nil, shellCheckoutLeft(x.b.Path)
			}
		}
	}
	paths := []string{}
	for _, x := range out {
		paths = append(paths, x.b.Path)
	}
	e.logf("approved %d set(s): %s", len(out), strings.Join(paths, ", "))
	for i, v := range g.Releases {
		col, err := e.collectOne(ctx, c, v)
		if err != nil {
			for _, x := range out[:i] {
				wipe(x.out.Entries)
			}
			return nil, fmt.Errorf("%s: %w", v.Path, err)
		}
		if len(col.Withheld) > 0 {
			e.logf("%s: withheld, not delivered: %s; the owner can rename or drop them in the Vault", v.Path, withheldWords(col.Withheld))
		}
		out[i].out = col
	}
	return out, nil
}

// collectOne collects one approved release, waiting while its bucket is closed.
func (e *Env) collectOne(ctx context.Context, c *APIClient, v envset.Release) (envset.Collection, error) {
	notice := false
	for {
		var out envset.Collection
		err := c.do(ctx, "POST", "/v2/grants/"+v.Grant+"/collect", nil, &out)
		var ae *APIError
		if errors.As(err, &ae) && ae.HTTPStatus == 423 && ae.Code == "locked" {
			if !notice {
				e.logf("%s", lockedNotice(ae))
				notice = true
			}
			if err = sleepCtx(ctx, time.Second); err != nil {
				return out, err
			}
			continue
		}
		if err != nil {
			return out, err
		}
		v.Consumed = true
		return checkCollected(v.Binding, v, out)
	}
}

func sameSelectors(a, b envset.Selectors) bool {
	return slices.Equal(a.Paths, b.Paths) && slices.Equal(a.Globs, b.Globs) && a.Regex == b.Regex
}

// clashWords names each clashing key with the sets that hold it.
func clashWords(clash []string, sets []envset.Binding) string {
	var out []string
	for _, n := range clash {
		var in []string
		for _, b := range sets {
			if slices.Contains(b.Names, n) {
				in = append(in, b.Path)
			}
		}
		out = append(out, n+" ("+strings.Join(in, ", ")+")")
	}
	return strings.Join(out, "; ")
}
