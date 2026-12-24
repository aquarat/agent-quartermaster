package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/release"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

type updateView struct {
	Current   string           `json:"current"`
	Commit    string           `json:"commit"`
	Candidate release.Metadata `json:"candidate"`
	// Sources names the published sources the candidate's hashes were compared across:
	// "GitHub", and "second source (HOST)" when one is configured. The bastion's own rebuild
	// is compared with them at install time.
	Sources []string `json:"sources"`
	Stat    string   `json:"stat"`
	Diff    string   `json:"diff"`
	// Binary lists the changed files git takes for binary on either side (releaseDiff).
	Binary []binaryChange `json:"binary"`
	Error  string         `json:"error"`
	Status string         `json:"status"`
	// checked is set once a discovery pass has finished (with or without an error): until
	// then nothing is known about newer releases, which is not the same as "up to date".
	checked bool
}
type updateState struct {
	sync.RWMutex
	view updateView
}

func (s *Server) pollUpdates(ctx context.Context) {
	for ctx.Err() == nil {
		v := updateView{}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Minute)
		err := s.discover(attempt, &v)
		cancel()
		if err != nil {
			v.Error = err.Error()
		}
		v.checked = true
		s.updates.Lock()
		s.updates.view = v
		s.updates.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.cfg.Updates.CheckInterval()):
		}
	}
}

// gitEnv is the whole environment of the broker's git for one kind of remote: exactly one
// transport is allowed. An SSH remote uses the read-only deploy key and pinned host keys.
// An HTTPS remote (the public GitHub repository) is anonymous: no credential helper, no
// prompt, and the system's certificate authorities decide whom git is talking to.
func gitEnv(proto, key string) []string {
	env := []string{"PATH=/usr/bin:/bin", "GIT_ALLOW_PROTOCOL=" + proto, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=/nonexistent", "LC_ALL=C", "GIT_TERMINAL_PROMPT=0"}
	if proto == "ssh" {
		env = append(env, "GIT_SSH_COMMAND=ssh -F /dev/null -oBatchMode=yes -oIdentitiesOnly=yes -oStrictHostKeyChecking=yes -oUserKnownHostsFile=/dev/null -oGlobalKnownHostsFile='/etc/ssh/ssh_known_hosts "+filepath.Join(filepath.Dir(key), "known_hosts")+"' -i "+key)
	}
	return env
}

// Git never checks out remote files in the broker. Closed output bounds matter even for
// an authenticated remote: kill git rather than buffering an arbitrarily large patch.
func gitOutput(ctx context.Context, dir string, env []string, limit int64, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "fetch.fsckObjects=true", "-c", "credential.helper=", "-c", "http.followRedirects=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return "", e
	}
	if e = cmd.Start(); e != nil {
		return "", e
	}
	b, e := release.ReadLimit(pipe, limit)
	if e != nil {
		_ = cmd.Process.Kill()
	}
	wait := cmd.Wait()
	if e != nil {
		return "", e
	}
	if wait != nil {
		return "", fmt.Errorf("git %s failed", args[0])
	}
	return string(b), nil
}

var keyPath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

// JSON would replace invalid UTF-8, and browser layout can hide bidi controls or
// combining marks. Escape each line reversibly before crossing either boundary.
func quotePatch(text string) string {
	lines := strings.Split(text, "\n")
	for i, s := range lines {
		quoted := strconv.QuoteToASCII(s)
		lines[i] = quoted[1 : len(quoted)-1]
	}
	return strings.Join(lines, "\n")
}

// binaryChange is a changed file that git takes for binary in the running release, in the
// candidate or in both. Git decides by content (a NUL byte among the first 8000), not by
// name, so a script with one NUL byte counts, and a shell still runs it. Was and Now are
// "text", "binary" or "absent". Shown says that the file's change is in the diff as text:
// true for every such file except an image (by name) that is text on neither side.
type binaryChange struct {
	Path  string `json:"path"` // escaped like a line of the patch
	Was   string `json:"was"`
	Now   string `json:"now"`
	Shown bool   `json:"shown"`
}

// imageName matches the files whose content the card leaves out when git takes them for binary.
var imageName = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|webp|ico)$`)

// maxBinaryChanges bounds the paths handed to git as arguments.
const maxBinaryChanges = 100

// numstat reads `git diff --numstat -z` (renames off): every path listed, once, and whether
// git takes the pair for binary ("-" for both counts).
func numstat(out string) (paths []string, binary map[string]bool, err error) {
	binary = map[string]bool{}
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, "\t", 3)
		if len(f) != 3 || f[2] == "" {
			return nil, nil, errors.New("unexpected git numstat output")
		}
		if _, seen := binary[f[2]]; !seen {
			paths = append(paths, f[2])
		}
		binary[f[2]] = binary[f[2]] || f[0] == "-" && f[1] == "-"
	}
	return paths, binary, nil
}

// releaseDiff is what the update card shows of the change from one commit to another: git's
// stat, the patch, and the files git takes for binary. Git leaves the content of a binary
// file out of a patch ("Binary files differ"), which would keep a change to a script out of
// the owner's review. So every such file except an image has its change in the patch as
// text (--text), ahead of the other files and in the order of the list. Stat and patch are
// escaped per line.
func releaseDiff(git func(limit int64, args ...string) (string, error), from, to string) (stat, patch string, binary []binaryChange, e error) {
	diff := func(limit int64, mode []string, a, b string, paths ...string) (string, error) {
		args := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--ignore-submodules=none"}, mode...)
		return git(limit, append(append(args, a, b, "--"), paths...)...)
	}
	incomplete := func(e error) (string, string, []binaryChange, error) {
		return "", "", nil, fmt.Errorf("cannot display complete diff: %w", e)
	}
	if stat, e = diff(32<<10, []string{"--stat"}, from, to); e != nil {
		return "", "", nil, e
	}
	out, e := diff(1<<20, []string{"--numstat", "-z"}, from, to)
	if e != nil {
		return incomplete(e)
	}
	paths, pair, e := numstat(out)
	if e != nil {
		return incomplete(e)
	}
	var literal []string
	for _, p := range paths {
		if pair[p] {
			literal = append(literal, ":(literal)"+p)
		}
	}
	if len(literal) > maxBinaryChanges {
		return incomplete(errors.New("too many binary files changed"))
	}
	var shown, others []string
	if len(literal) > 0 {
		// Which side is binary: each commit against the empty tree, for these paths only.
		empty, e := git(128, "hash-object", "-t", "tree", "/dev/null")
		if e != nil {
			return incomplete(e)
		}
		side := func(commit string) (map[string]bool, error) {
			out, e := diff(1<<20, []string{"--numstat", "-z"}, strings.TrimSpace(empty), commit, literal...)
			if e != nil {
				return nil, e
			}
			_, m, e := numstat(out)
			return m, e
		}
		was, e := side(from)
		if e != nil {
			return incomplete(e)
		}
		now, e := side(to)
		if e != nil {
			return incomplete(e)
		}
		state := func(m map[string]bool, p string) string {
			switch b, ok := m[p]; {
			case !ok:
				return "absent"
			case b:
				return "binary"
			}
			return "text"
		}
		for _, p := range paths {
			if !pair[p] {
				continue
			}
			quoted := strconv.QuoteToASCII(p)
			c := binaryChange{Path: quoted[1 : len(quoted)-1], Was: state(was, p), Now: state(now, p)}
			c.Shown = !imageName.MatchString(p) || c.Was == "text" || c.Now == "text"
			if c.Shown {
				shown, others = append(shown, ":(literal)"+p), append(others, ":(exclude,literal)"+p)
			}
			binary = append(binary, c)
		}
	}
	if len(shown) == 0 {
		// Images appear in the stat and as "Binary files differ".
		if patch, e = diff(4<<20, []string{"--patch"}, from, to); e != nil {
			return incomplete(e)
		}
		return quotePatch(stat), quotePatch(patch), binary, nil
	}
	text, e := diff(4<<20, []string{"--text", "--patch"}, from, to, shown...)
	if e != nil {
		return incomplete(e)
	}
	rest, e := diff(4<<20, []string{"--patch"}, from, to, append([]string{"."}, others...)...)
	if e != nil {
		return incomplete(e)
	}
	if len(text)+len(rest) > 4<<20 {
		return incomplete(errors.New("release data too large"))
	}
	return quotePatch(stat), quotePatch(text + rest), binary, nil
}

func (s *Server) discover(ctx context.Context, v *updateView) error {
	cfg := s.cfg.Updates
	src := cfg.Sources()
	v.Sources = src.Names()
	// The configuration alone may not have dropped a release source (maint.SourcesProblem):
	// then nothing is fetched or offered, and the runner would refuse the install anyway.
	st, _ := s.runnerStatus()
	if p := maint.SourcesProblem(st.Runner.Sources, cfg, maint.ReadInstalled(cfg.Cache())); p != "" {
		return errors.New(p)
	}
	proto := release.GitProtocol(cfg.Repo)
	switch {
	case proto == "":
		return errors.New("updates require repo = https://HOST/OWNER/NAME.git or ssh://git@HOST/OWNER/NAME.git")
	case proto == "ssh" && !keyPath.MatchString(cfg.DeployKey):
		return errors.New("an SSH repo URL requires an absolute deploy_key")
	}
	dir := filepath.Join(s.cfg.DataDir, "update.git")
	var e error
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	env := gitEnv(proto, cfg.DeployKey)
	git := func(limit int64, args ...string) (string, error) {
		return gitOutput(ctx, dir, env, limit, args...)
	}
	if _, e = git(4096, "init", "--bare", "--quiet"); e != nil {
		return e
	}
	if _, e = git(4096, "fetch", "--quiet", "--prune", "--no-tags", "--", cfg.Repo, "+refs/heads/main:refs/heads/main", "+refs/tags/v*:refs/tags/v*"); e != nil {
		return e
	}
	text, e := git(65, "show", "refs/heads/main:VERSION")
	if e != nil {
		return e
	}
	ver := strings.TrimSuffix(text, "\n")
	if !release.ValidVersion(ver) || !release.ValidVersion(release.Version) || !release.ValidCommit(release.Commit) {
		return errors.New("invalid main or running build identity")
	}
	if !release.Newer(ver, release.Version) {
		return nil
	}
	tags, e := git(1<<16, "tag", "--list", "v*")
	if e != nil {
		return e
	}
	latest := "0.0.0"
	for _, t := range strings.Fields(tags) {
		if n := strings.TrimPrefix(t, "v"); release.Newer(n, latest) {
			latest = n
		}
	}
	if latest != ver {
		return errors.New("latest tag does not match VERSION on main")
	}
	ref := "refs/tags/v" + ver
	sha, e := git(64, "rev-parse", "--verify", ref+"^{commit}")
	if e != nil {
		return e
	}
	sha = strings.TrimSpace(sha)
	if !release.ValidCommit(sha) {
		return errors.New("invalid tag commit")
	}
	v.Candidate = release.Metadata{Version: ver, Commit: sha}
	tagVersion, e := git(65, "show", sha+":VERSION")
	if e != nil || text != tagVersion {
		return errors.New("tag VERSION mismatch")
	}
	for _, pair := range [][2]string{{release.Commit, sha}, {sha, "refs/heads/main"}} {
		if _, e = git(256, "merge-base", "--is-ancestor", pair[0], pair[1]); e != nil {
			return errors.New("tag is not on the running commit to main ancestry path")
		}
	}
	if v.Stat, v.Diff, v.Binary, e = releaseDiff(git, release.Commit, sha); e != nil {
		return e
	}
	// Every configured source must answer and agree: a second source that is configured but
	// unreachable blocks the update instead of quietly leaving GitHub as the only one.
	if e = src.Fill(ctx, &v.Candidate); e != nil {
		return e
	}
	if !v.Candidate.Valid() {
		return errors.New("release hashes are not usable")
	}
	return nil
}
func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request, _ string) {
	s.updates.RLock()
	v := s.updates.view
	s.updates.RUnlock()
	v.Current, v.Commit = release.Version, release.Commit
	if s.cfg.Updates.Repo == "" {
		v.Error = "Update discovery is disabled"
	}
	if v.Sources == nil {
		v.Sources = s.cfg.Updates.Sources().Names()
	}
	if b, e := os.ReadFile(filepath.Join(s.cfg.Updates.Cache(), "status")); e == nil {
		v.Status = string(b)
	}
	writeJSON(w, 200, v)
}
func (s *Server) updateAction(id string) (canon.Action, error) {
	s.updates.RLock()
	defer s.updates.RUnlock()
	v := s.updates.view
	m := v.Candidate
	if s.cfg.Updates.Repo == "" || v.Error != "" || !m.Valid() || m.Commit != id {
		return canon.Action{}, errConflict("update is not available or sources disagree")
	}
	return canon.Action{Object: "update", ID: id, Action: "approve", Update: canon.Update{FromVersion: release.Version, FromCommit: release.Commit, ToVersion: m.Version, ToCommit: id, DaemonHash: m.GitHub[release.Daemon], LinuxARM: m.GitHub["aqmas-linux-arm64"], LinuxAMD: m.GitHub["aqmas-linux-amd64"], DarwinARM: m.GitHub["aqmas-darwin-arm64"]}}, nil
}
func (s *Server) queueUpdate(w http.ResponseWriter, r *http.Request, sg canon.Signed, assertion json.RawMessage, pkID int64) {
	a, e := s.updateAction(sg.ID)
	if e != nil || a != sg.Action {
		s.writeErr(w, r, errConflict("candidate changed"))
		return
	}
	text, e := canon.Build(a, sg.Nonce, sg.IssuedAt)
	if e == nil {
		sess, ok := s.sessionHash(r)
		if !ok {
			e = errUnauth("session ended")
		} else {
			e = s.spool(r, sess, pkID, "update_approve", "update:"+a.ID, maint.Request{Canonical: text, Assertion: assertion})
		}
	}
	if e != nil {
		s.writeErr(w, r, e)
		return
	}
	s.notify.Send("aqmas: update approved", fmt.Sprintf("%s (%s)", a.ToVersion, a.ID), s.cfg.PublicBaseURL)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) latestRelease(w http.ResponseWriter, r *http.Request, _ *store.Host) {
	b, e := os.ReadFile(filepath.Join(s.cfg.Updates.Cache(), "latest.json"))
	var m release.Metadata
	if e != nil || json.Unmarshal(b, &m) != nil || !m.Valid() {
		http.NotFound(w, r)
		return
	}
	// A CLI of 0.8.1 or earlier reads the bastion's verified digests from "forgejo" and
	// refuses a reply without it; newer CLIs read "github" (and "second" when present). The
	// duplicate keeps old CLIs able to upgrade themselves and goes when none are left.
	if b, e = m.LegacyJSON(); e != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(b, '\n'))
}
func (s *Server) releaseAsset(w http.ResponseWriter, r *http.Request, _ *store.Host) {
	v, a := r.PathValue("version"), r.PathValue("asset")
	if !release.ValidVersion(v) || a != "SHA256SUMS" && a != release.ExtraSums && a != release.MoreSums && !slices.Contains(release.CLIAssets[:], a) {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(s.cfg.Updates.Cache())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	f, err := root.Open(filepath.Join(v, a))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, a, st.ModTime(), f)
}
