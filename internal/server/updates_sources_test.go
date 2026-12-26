package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/release"
)

// updateLab is everything update discovery talks to, on loopback: a git repository served
// over plain HTTP (as the public repository is over HTTPS), GitHub's release API and a
// second source's Forgejo-shaped one.
type updateLab struct {
	repo, running, tagged string
	github, second        *httptest.Server
	secondSums            release.Sums
	sums                  release.Sums
}

func newUpdateLab(t *testing.T) *updateLab {
	t.Helper()
	// The broker runs git with PATH=/usr/bin:/bin and nothing else.
	if _, err := os.Stat("/usr/bin/git"); err != nil {
		t.Skip("no /usr/bin/git")
	}
	exe, err := exec.Command("/usr/bin/git", "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path failed")
	}
	if _, err = os.Stat(filepath.Join(strings.TrimSpace(string(exe)), "git-remote-http")); err != nil {
		t.Skip("git has no HTTP transport here")
	}
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	git := func(wd string, args ...string) string {
		t.Helper()
		c := exec.Command("/usr/bin/git", args...)
		c.Dir = wd
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C",
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com"}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(version, note, script string) string {
		if err := os.WriteFile(filepath.Join(work, "VERSION"), []byte(version+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "NOTES"), []byte(note+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "run.sh"), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		git(work, "add", "VERSION", "NOTES", "run.sh")
		git(work, "commit", "-q", "-m", "release "+version)
		return git(work, "rev-parse", "HEAD")
	}
	git(dir, "init", "-q", "-b", "main", work)
	l := &updateLab{sums: release.Sums{}}
	// The release's script has a NUL byte: git takes it for binary, a shell still runs it.
	l.running = commit("1.0.0", "first", "#!/bin/sh\necho one\n")
	l.tagged = commit("1.0.1", "second", "#!/bin/sh\n: \x00\necho one\necho two\n")
	git(work, "tag", "v1.0.0", l.running)
	git(work, "tag", "v1.0.1", l.tagged)
	bare := filepath.Join(dir, "srv", "example", "aqmas.git")
	git(dir, "clone", "-q", "--bare", work, bare)
	git(bare, "update-server-info")
	files := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(dir, "srv"))))
	t.Cleanup(files.Close)
	l.repo = files.URL + "/example/aqmas.git"

	for _, a := range release.Assets {
		l.sums[a] = strings.Repeat("a", 64)
	}
	l.secondSums = maps.Clone(l.sums)
	const id, id2, id3 = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000003"
	extra := release.Sums{release.DarwinAMD: strings.Repeat("e", 64)}.ExtraText()
	more := release.Sums{release.LinuxARM: strings.Repeat("d", 64)}.MoreText()
	serve := func(github bool, sums func() release.Sums) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("a token was sent although none is configured")
			}
			switch {
			case strings.HasSuffix(r.URL.Path, "/releases/tags/v1.0.1"):
				fmt.Fprintf(w, `{"tag_name":"v1.0.1","assets":[{"name":"SHA256SUMS","id":1,"uuid":%q},{"name":"SHA256SUMS.extra","id":2,"uuid":%q},{"name":"SHA256SUMS.more","id":3,"uuid":%q}]}`, id, id2, id3)
			case github && strings.HasSuffix(r.URL.Path, "/releases/assets/1"), !github && r.URL.Path == "/attachments/"+id:
				fmt.Fprint(w, sums().Text())
			case github && strings.HasSuffix(r.URL.Path, "/releases/assets/2"), !github && r.URL.Path == "/attachments/"+id2:
				fmt.Fprint(w, extra)
			case github && strings.HasSuffix(r.URL.Path, "/releases/assets/3"), !github && r.URL.Path == "/attachments/"+id3:
				fmt.Fprint(w, more)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	l.github = serve(true, func() release.Sums { return l.sums })
	l.second = serve(false, func() release.Sums { return l.secondSums })
	return l
}

// discover runs one discovery pass the way pollUpdates does and publishes its result.
func (e *env) discoverNow() updateView {
	e.t.Helper()
	v := updateView{}
	if err := e.s.discover(e.t.Context(), &v); err != nil {
		v.Error = err.Error()
	}
	v.checked = true
	e.s.updates.Lock()
	e.s.updates.view = v
	e.s.updates.Unlock()
	var out updateView
	mustStatus(e.t, "updates view", e.webDo("GET", "/api/ui/updates", nil, &out), 200)
	return out
}

func updateEnv(t *testing.T, l *updateLab) *env {
	e := newEnv(t)
	e.cfg.Updates.Repo = l.repo
	e.cfg.Updates.GitHub.API = l.github.URL + "/repos/example/aqmas"
	e.cfg.Updates.SpoolDir, e.cfg.Updates.CacheDir = t.TempDir(), t.TempDir()
	oldV, oldC := release.Version, release.Commit
	release.Version, release.Commit = "1.0.0", l.running
	t.Cleanup(func() { release.Version, release.Commit = oldV, oldC })
	e.setupOwner()
	e.installRunner()
	return e
}

// With nothing but the public repository: discovery over anonymous HTTP(S), the diff, the
// hashes from GitHub alone, and the owner's approval reaching the runner's spool. No deploy
// key, no token, no second source.
func TestUpdateDiscoveryGitHubOnly(t *testing.T) {
	l := newUpdateLab(t)
	e := updateEnv(t, l)
	v := e.discoverNow()
	c := v.Candidate
	switch {
	case v.Error != "":
		t.Fatal(v.Error)
	case c.Version != "1.0.1" || c.Commit != l.tagged || !c.Valid() || c.Compared() != 1 || !c.GitHub.Agrees(l.sums):
		t.Fatalf("candidate %+v", c)
	case len(v.Sources) != 1 || v.Sources[0] != "GitHub":
		t.Fatalf("sources %v", v.Sources)
	case !strings.Contains(v.Diff, "+1.0.1") || !strings.Contains(v.Diff, "-first") || !strings.Contains(v.Stat, "VERSION"):
		t.Fatalf("diff:\n%s\n%s", v.Stat, v.Diff)
	// The script's change is in the diff although git takes the file for binary, and the
	// view says that it changed from text to binary.
	case len(v.Binary) != 1 || v.Binary[0] != (binaryChange{Path: "run.sh", Was: "text", Now: "binary", Shown: true}):
		t.Fatalf("binary files %+v", v.Binary)
	case !strings.HasPrefix(v.Diff, "diff --git a/run.sh b/run.sh\n") || !strings.Contains(v.Diff, "\n+: \\x00\n") || !strings.Contains(v.Diff, "\n+echo two\n") || strings.Contains(v.Diff, "Binary files"):
		t.Fatalf("the script's change is not in the diff:\n%s", v.Diff)
	}
	path := "/api/ui/updates/" + l.tagged
	mustStatus(t, "approve", e.approve(path, "decide", api.ChallengeRequest{Action: "approve"}), 200)
	b, err := os.ReadFile(maint.RequestPath(e.cfg.Updates.Spool()))
	if err != nil || !bytes.Contains(b, []byte(l.tagged)) || !bytes.Contains(b, []byte(l.sums[release.Daemon])) {
		t.Fatal("the approval did not reach the spool", err)
	}
	// A second pass reuses the bare repository.
	if v = e.discoverNow(); v.Error != "" || v.Candidate.Commit != l.tagged {
		t.Fatalf("second pass: %+v", v)
	}
}

// A configured second source is compared too, and it is not optional once configured.
func TestUpdateDiscoverySecondSource(t *testing.T) {
	l := newUpdateLab(t)
	e := updateEnv(t, l)
	e.cfg.Updates.Second.API = l.second.URL + "/api/v1/repos/example/aqmas"
	name := "second source (" + strings.TrimPrefix(l.second.URL, "http://") + ")"
	path := "/api/ui/updates/" + l.tagged

	v := e.discoverNow()
	if v.Error != "" || v.Candidate.Compared() != 2 || !v.Candidate.Valid() || len(v.Sources) != 2 || v.Sources[1] != name {
		t.Fatalf("two agreeing sources: %+v", v)
	}
	_, code := e.challenge(path, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "challenge with agreeing sources", code, 200)

	l.secondSums = maps.Clone(l.sums)
	l.secondSums["aqmas-linux-amd64"] = strings.Repeat("b", 64)
	if v = e.discoverNow(); !strings.Contains(v.Error, "disagree") || !strings.Contains(v.Error, name) {
		t.Fatalf("disagreeing second source: %+v", v)
	}
	_, code = e.challenge(path, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "challenge with disagreeing sources", code, 409)

	// Unreachable: the update is blocked, not offered on GitHub's word alone.
	l.secondSums = l.sums
	l.second.Close()
	if v = e.discoverNow(); !strings.Contains(v.Error, name) || v.Candidate.Valid() && v.Error == "" {
		t.Fatalf("unreachable second source: %+v", v)
	}
	_, code = e.challenge(path, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "challenge with an unreachable source", code, 409)
	if _, err := os.Stat(maint.RequestPath(e.cfg.Updates.Spool())); err == nil {
		t.Fatal("an update was queued")
	}
}

// What a fleet CLI is told: a 0.8.1 CLI needs "forgejo" equal to "github"; a current one
// reads how many sources the bastion compared.
func TestLatestReleaseWire(t *testing.T) {
	e := newEnv(t)
	e.cfg.Updates.CacheDir = t.TempDir()
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("agenthost")))
	sums := release.Sums{}
	for _, a := range release.Assets {
		sums[a] = strings.Repeat("a", 64)
	}
	commit := strings.Repeat("c", 40)
	text, _ := json.Marshal(sums)
	for name, tc := range map[string]struct {
		record   string
		compared int
	}{
		"GitHub only":      {`{"version":"1.2.3","commit":"` + commit + `","github":` + string(text) + `,"sources":1}`, 1},
		"second source":    {`{"version":"1.2.3","commit":"` + commit + `","github":` + string(text) + `,"second":` + string(text) + `,"sources":2}`, 2},
		"written by 0.8.1": {`{"version":"1.2.3","commit":"` + commit + `","forgejo":` + string(text) + `,"github":` + string(text) + `}`, 2},
	} {
		if err := os.WriteFile(filepath.Join(e.cfg.Updates.CacheDir, "latest.json"), []byte(tc.record), 0644); err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		st, err := agentDo(t, c, "GET", e.agent.URL+"/v1/releases/latest", nil, &raw)
		if err != nil || st != 200 {
			t.Fatal(name, st, err)
		}
		var old struct {
			Version         string
			Forgejo, GitHub release.Sums
		}
		var m release.Metadata
		if json.Unmarshal(raw, &old) != nil || old.Version != "1.2.3" || !old.Forgejo.Agrees(old.GitHub) {
			t.Errorf("%s: a 0.8.1 CLI refuses %s", name, raw)
		}
		if err := json.Unmarshal(raw, &m); err != nil || !m.Valid() || m.Compared() != tc.compared {
			t.Errorf("%s: a current CLI reads %+v (%v)", name, m, err)
		}
	}
}

// The Setup page is told which sources apply and where they were decided.
func TestSetupSources(t *testing.T) {
	type out struct {
		setupOut
		Sources setupSources `json:"update_sources"`
	}
	view := func(e *env) out {
		var v out
		mustStatus(t, "view", e.webDo("GET", "/api/ui/setup", nil, &v), 200)
		return v
	}
	e := newEnv(t)
	e.setupOwner()
	e.installRunner()
	v := view(e)
	if s := v.Sources; s.Origin != maint.SourcesDefault || s.Repo != release.GitHubRepo || s.GitHubAPI != release.GitHubAPI || s.SecondAPI != "" || len(s.Compared) != 1 || s.Compared[0] != "GitHub" || len(s.Active) != 0 ||
		v.state("enable-updates") != "available:" {
		t.Fatalf("nothing configured: %+v %s", s, v.state("enable-updates"))
	}
	// Enabled, GitHub only: the page says so instead of staying silent.
	e.cfg.Updates.Repo = release.GitHubRepo
	if s := view(e).Sources; s.Origin != maint.SourcesConfig || len(s.Active) != 1 || !strings.Contains(s.Note, "No second release source") {
		t.Fatalf("GitHub only: %+v", s)
	}
	e.cfg.Updates.Second.API = "https://forge.example.com/api/v1/repos/example/agent-quartermaster"
	if s := view(e).Sources; s.SecondAPI != e.cfg.Updates.Second.API || len(s.Active) != 2 || s.Active[1] != "second source (forge.example.com)" || s.Compared[1] != s.Active[1] || s.Note != "" {
		t.Fatalf("second source: %+v", s)
	}
	// A pin made at the machine wins over the configuration.
	p := newEnv(t)
	p.setupOwner()
	p.sources = &maint.Sources{Repo: "ssh://git@forge.example.com/example/agent-quartermaster.git", SecondAPI: "https://forge.example.com/api/v1/repos/example/agent-quartermaster"}
	p.installRunner()
	if s := view(p).Sources; s.Origin != maint.SourcesPinned || s.GitHubAPI != release.GitHubAPI || len(s.Compared) != 2 {
		t.Fatalf("pinned: %+v", s)
	}
	// Before self-update is enabled there is nothing to complain about: the task writes the pin.
	if s := view(p).Sources; s.Problem != "" {
		t.Fatalf("problem before self-update is on: %+v", s)
	}
	// Enabled, but the configuration lacks the second source the pin names (a 0.8.1
	// configuration without the table): a blocking problem with the fix, and no upgrade.
	two := release.Metadata{Version: "1.0.0", Commit: strings.Repeat("c", 40), GitHub: release.Sums{}}
	for _, a := range release.Assets {
		two.GitHub[a] = strings.Repeat("a", 64)
	}
	two.Second = two.GitHub
	record, _ := json.Marshal(two)
	if err := os.WriteFile(filepath.Join(p.cfg.Updates.Cache(), "latest.json"), record, 0644); err != nil {
		t.Fatal(err)
	}
	p.cfg.Updates.Repo = p.sources.Repo
	pv := view(p)
	if slices.Contains(pv.settled(), "enable-updates") {
		t.Fatal("self-update with a source problem was folded away")
	}
	if s := pv.Sources; !strings.Contains(s.Problem, "[updates.second]\napi = \""+p.sources.SecondAPI+"\"") || !strings.Contains(s.Problem, "--github-only") || s.Note != "" ||
		!strings.HasPrefix(pv.state("upgrade"), "blocked:The release sources pinned on this machine include a second source") {
		t.Fatalf("pin with a second source, configuration without: %+v / %s", s, pv.state("upgrade"))
	}
	// Discovery refuses too: nothing is fetched or offered.
	var dv updateView
	if err := p.s.discover(t.Context(), &dv); err == nil || !strings.Contains(err.Error(), "pinned on this machine") {
		t.Fatalf("discovery with a dropped second source: %v", err)
	}
	p.cfg.Updates.Second.API = "https://other.example.com/api/v1/repos/a/b"
	if s := view(p).Sources; !strings.Contains(s.Problem, "names a different one") {
		t.Fatalf("pin and configuration disagree: %+v", s)
	}
	p.cfg.Updates.Second.API = p.sources.SecondAPI
	p.s.updates.Lock()
	p.s.updates.view.checked = true // a finished check that found nothing newer
	p.s.updates.Unlock()
	if pv = view(p); pv.Sources.Problem != "" || strings.HasPrefix(pv.state("upgrade"), "blocked") || !slices.Contains(pv.settled(), "enable-updates") {
		t.Fatalf("pin and configuration agree: %+v %v", pv.Sources, pv.settled())
	}
	// A failed "Run again" stays in the queue with its failure, though self-update is on.
	status := maint.ReadStatus(maint.StatusPath(p.cfg.Updates.Cache()))
	status.Tasks[maint.TaskUpdates] = &maint.TaskStatus{Task: maint.TaskUpdates, State: "failed", Message: "the release check failed"}
	b, _ := json.Marshal(status)
	requireNoError(t, os.WriteFile(maint.StatusPath(p.cfg.Updates.Cache()), b, 0o644))
	if pv = view(p); slices.Contains(pv.settled(), "enable-updates") {
		t.Fatalf("a failed re-run was folded away: %v", pv.settled())
	}
	delete(status.Tasks, maint.TaskUpdates)
	b, _ = json.Marshal(status)
	requireNoError(t, os.WriteFile(maint.StatusPath(p.cfg.Updates.Cache()), b, 0o644))
	// A pinned repository the running configuration does not use yet: back in the queue,
	// also when neither side has a second source.
	q := newEnv(t)
	q.setupOwner()
	q.sources = &maint.Sources{Repo: "https://github.com/example/fork.git", GitHubAPI: "https://api.github.com/repos/example/fork"}
	q.installRunner()
	q.cfg.Updates.Repo = release.GitHubRepo
	one := two
	one.Second = nil
	oneRecord, _ := json.Marshal(one)
	if err := os.WriteFile(filepath.Join(q.cfg.Updates.Cache(), "latest.json"), oneRecord, 0644); err != nil {
		t.Fatal(err)
	}
	if qv := view(q); slices.Contains(qv.settled(), "enable-updates") || qv.state("enable-updates") != "done:" || qv.Sources.Problem != "" || !strings.Contains(qv.Sources.Note, "differ") {
		t.Fatalf("pinned repository differs: %s %v %+v", qv.state("enable-updates"), qv.settled(), qv.Sources)
	}
	// No pin: the installed release was verified against two sources, the configuration
	// names one. Blocked until the owner pins GitHub alone at the machine.
	r := newEnv(t)
	r.setupOwner()
	r.installRunner()
	r.cfg.Updates.Repo = release.GitHubRepo
	if err := os.WriteFile(filepath.Join(r.cfg.Updates.Cache(), "latest.json"), record, 0644); err != nil {
		t.Fatal(err)
	}
	if rv := view(r); !strings.Contains(rv.Sources.Problem, "verified against two published sources") || !strings.HasPrefix(rv.state("upgrade"), "blocked:") {
		t.Fatalf("two-source identity, one-source configuration: %+v", rv.Sources)
	}
	r.sources = &maint.Sources{Repo: release.GitHubRepo, GitHubAPI: release.GitHubAPI}
	r.installRunner()
	r.s.updates.Lock()
	r.s.updates.view.checked = true
	r.s.updates.Unlock()
	if rv := view(r); rv.Sources.Problem != "" || strings.HasPrefix(rv.state("upgrade"), "blocked") {
		t.Fatalf("after pinning GitHub alone: %+v %s", rv.Sources, rv.state("upgrade"))
	}
	// The broker refuses, before any tap, a request for sources other than the fixed ones.
	for name, params := range map[string]map[string]any{
		"adds a second source": {"repo": release.GitHubRepo, "github_api": release.GitHubAPI, "second_api": "https://forge.example.com/api/v1/repos/a/b", "known_hosts": []string{}},
		"another repository":   {"repo": "https://github.com/example/other.git", "github_api": release.GitHubAPI, "second_api": "", "known_hosts": []string{}},
	} {
		n := newEnv(t)
		n.setupOwner()
		n.installRunner()
		mustStatus(t, name, n.webDo("POST", "/api/ui/setup/enable-updates/challenge", map[string]any{"params": params}, nil), 409)
		mustStatus(t, "the fixed sources", n.webDo("POST", "/api/ui/setup/enable-updates/challenge", map[string]any{"params": map[string]any{"repo": release.GitHubRepo, "github_api": release.GitHubAPI, "second_api": "", "known_hosts": []string{}}}, nil), 200)
	}
}
