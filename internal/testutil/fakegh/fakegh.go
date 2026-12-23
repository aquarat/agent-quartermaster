// Package fakegh is an in-memory fake of the parts of GitHub that the aqmas GitHub proxy
// forwards to (docs/GITHUB.md §6): the REST API, GraphQL, uploads, git smart HTTP (through the
// real `git http-backend`) and LFS. It is a test helper only.
//
// Everything is served under /{host}/... with host one of github.com, api.github.com and
// uploads.github.com, so one fake stands for the three hosts (aqmasd's test base). LFS storage
// is at /storage/{oid}. GET /__fake/calls lists the recorded calls (DELETE clears them).
//
// Credentials: the tokens given in Options. The API accepts `Authorization: token T`,
// `Bearer T` or Basic with T as the password; git accepts Basic only. Calls record the token's
// label, never its value. Like GitHub, a token without the `workflow` scope cannot create or
// change files under .github/workflows (contents API and git pushes).
package fakegh

import (
	"encoding/base64"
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
)

// Token is one credential the fake accepts.
type Token struct {
	Label   string   `json:"label"` // what calls record
	Login   string   `json:"login"`
	UserID  int64    `json:"user_id"`
	Scopes  []string `json:"scopes"`
	Expires string   `json:"expires,omitempty"` // "2026-12-31 00:00:00 UTC" style, or ""
}

// Node is a GraphQL node the fake can resolve.
type Node struct {
	Type       string `json:"type"`
	Repository string `json:"repository,omitempty"` // owner/name for repository-scoped nodes
	Login      string `json:"login,omitempty"`
}

// Options configures a Fake.
type Options struct {
	// Tokens by value.
	Tokens map[string]Token
	// GitRoot holds the bare repositories (owner/name.git); required for git.
	GitRoot string
	// GitExecPath is `git --exec-path`; found at New when empty.
	GitExecPath string
}

// Call is one recorded request.
type Call struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`
	Token  string `json:"token"` // the token's label, "" without one, "invalid"
	Status int    `json:"status"`
	// Operation is the GraphQL operation name (or "nodes" for a node resolution).
	Operation string `json:"operation,omitempty"`
}

type repo struct {
	ID       int64
	Owner    string // as created
	Name     string
	files    map[string]string
	releases int
}

// Fake is the fake GitHub. Use it as an http.Handler.
type Fake struct {
	o       Options
	mu      sync.Mutex
	calls   []Call
	repos   map[string]*repo // lower owner/name
	renamed map[string]int64 // old lower owner/name -> id
	// The node table: only these IDs resolve, as on GitHub. nodeData holds a node's fields.
	nodes       map[string]Node
	nodeData    map[string]map[string]any
	labels      map[string][]map[string]any // by lower owner/name
	milestones  map[string][]map[string]any
	issues      map[string][]map[string]any
	pulls       map[string][]map[string]any
	comments    map[string][]map[string]any
	deleted     []string
	attachments []Attachment
	accounts    map[int64]account
	lfs         map[string][]byte
	backend     string
}

type account struct {
	login string
	org   bool
}

// AddAccount registers a user or organisation (org) by numeric ID for GET /user/{id} and GET
// /organizations/{id}. Token users are registered by their UserID.
func (f *Fake) AddAccount(login string, id int64, org bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[id] = account{login: login, org: org}
}

// New makes a Fake.
func New(o Options) (*Fake, error) {
	if len(o.Tokens) == 0 {
		return nil, errors.New("fakegh: at least one token")
	}
	f := &Fake{o: o, repos: map[string]*repo{}, renamed: map[string]int64{}, nodes: map[string]Node{}, nodeData: map[string]map[string]any{},
		labels: map[string][]map[string]any{}, milestones: map[string][]map[string]any{}, issues: map[string][]map[string]any{},
		pulls: map[string][]map[string]any{}, comments: map[string][]map[string]any{}, accounts: map[int64]account{}, lfs: map[string][]byte{}}
	for _, t := range o.Tokens {
		if t.UserID != 0 {
			f.accounts[t.UserID] = account{login: t.Login}
		}
	}
	if o.GitRoot != "" {
		exe := o.GitExecPath
		if exe == "" {
			out, err := exec.Command("git", "--exec-path").Output()
			if err != nil {
				return nil, fmt.Errorf("fakegh: git --exec-path: %w", err)
			}
			exe = strings.TrimSpace(string(out))
		}
		f.backend = filepath.Join(exe, "git-http-backend")
		if _, err := os.Stat(f.backend); err != nil {
			return nil, fmt.Errorf("fakegh: %w", err)
		}
	}
	return f, nil
}

// AddNode lets GraphQL resolve id.
func (f *Fake) AddNode(id string, n Node) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodes[id] = n
}

// Calls returns the recorded calls.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// ResetCalls forgets the recorded calls.
func (f *Fake) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

// CreateRepo makes a repository (owner/name) with the given ID: in the API and, with a git
// root, a bare repository whose main branch holds one commit with README.md. Its node ID is
// "R_<id>".
func (f *Fake) CreateRepo(full string, id int64) error {
	if !nameRE.MatchString(full) {
		return fmt.Errorf("fakegh: bad repository name %q", full)
	}
	owner, name, _ := strings.Cut(full, "/")
	key := strings.ToLower(full)
	f.mu.Lock()
	f.repos[key] = &repo{ID: id, Owner: owner, Name: name, files: map[string]string{}}
	f.nodes["R_"+strconv.FormatInt(id, 10)] = Node{Type: "Repository", Repository: key}
	f.mu.Unlock()
	if f.o.GitRoot == "" {
		return nil
	}
	bare := filepath.Join(f.o.GitRoot, key+".git")
	work, err := os.MkdirTemp("", "fakegh-seed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	steps := [][]string{
		{"git", "init", "--bare", "--initial-branch=main", bare},
		{"git", "-C", bare, "config", "http.receivepack", "true"},
		{"git", "init", "--initial-branch=main", work},
	}
	for _, s := range steps {
		if out, err := gitCmd(s...); err != nil {
			return fmt.Errorf("fakegh: %v: %s", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# "+full+"\n"), 0o644); err != nil {
		return err
	}
	for _, s := range [][]string{
		{"git", "-C", work, "add", "README.md"},
		{"git", "-C", work, "-c", "user.name=fake", "-c", "user.email=fake@example.invalid", "commit", "-q", "-m", "initial"},
		{"git", "-C", work, "push", "-q", bare, "main"},
	} {
		if out, err := gitCmd(s...); err != nil {
			return fmt.Errorf("fakegh: %v: %s", err, out)
		}
	}
	return os.WriteFile(filepath.Join(bare, "hooks", "pre-receive"), []byte(preReceive), 0o755)
}

// Rename moves a repository; the old name answers 301 to /repositories/{id}, as GitHub does.
func (f *Fake) Rename(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.repos[strings.ToLower(from)]
	if r == nil {
		return errors.New("fakegh: no such repository")
	}
	delete(f.repos, strings.ToLower(from))
	r.Owner, r.Name, _ = strings.Cut(to, "/")
	f.repos[strings.ToLower(to)] = r
	f.renamed[strings.ToLower(from)] = r.ID
	f.nodes["R_"+strconv.FormatInt(r.ID, 10)] = Node{Type: "Repository", Repository: strings.ToLower(to)}
	return nil
}

func gitCmd(args ...string) ([]byte, error) {
	c := exec.Command(args[0], args[1:]...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	return c.CombinedOutput()
}

// preReceive refuses workflow changes unless the pushing token has the workflow scope, with
// GitHub's wording.
const preReceive = `#!/bin/sh
zero=0000000000000000000000000000000000000000
while read old new ref; do
  [ "$new" = "$zero" ] && continue
  if [ "$old" = "$zero" ]; then range="$new --not --all"; else range="$old..$new"; fi
  if git log --format= --name-only $range | grep -q '^\.github/workflows/'; then
    if [ "$FAKEGH_WORKFLOW" != "1" ]; then
      echo 'refusing to allow a Personal Access Token to create or update workflow without ` + "`workflow`" + ` scope' >&2
      exit 1
    fi
  fi
done
exit 0
`

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
	r.ResponseWriter.WriteHeader(s)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	return r.ResponseWriter.Write(b)
}

// ServeHTTP routes /{host}/..., /storage/... and /__fake/calls.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/__fake/calls" {
		if r.Method == http.MethodDelete {
			f.ResetCalls()
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.Calls())
		return
	}
	if r.URL.Path == "/__fake/model" {
		repo := r.URL.Query().Get("repo")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issues": f.Issues(repo), "pulls": f.Pulls(repo), "comments": f.Comments(repo), "deleted_refs": f.DeletedRefs(), "attachments": f.Attachments()})
		return
	}
	host, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rest = "/" + rest
	if host == "storage" {
		f.storage(w, r, rest)
		return
	}
	rec := &recorder{ResponseWriter: w}
	tok, label := f.auth(r, host == "github.com")
	c := Call{Method: r.Method, Host: host, Path: rest, Query: r.URL.RawQuery, Token: label}
	switch host {
	case "api.github.com":
		c.Operation = f.api(rec, r, rest, tok)
	case "uploads.github.com":
		f.uploads(rec, r, rest, tok)
	case "github.com":
		f.git(rec, r, rest, tok)
	default:
		writeJSON(rec, 404, map[string]any{"message": "Not Found"})
	}
	c.Status = rec.status
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
}

// auth finds the token: API forms, or Basic only for git.
func (f *Fake) auth(r *http.Request, gitOnly bool) (*Token, string) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return nil, ""
	}
	var v string
	switch {
	case !gitOnly && strings.HasPrefix(h, "token "):
		v = strings.TrimPrefix(h, "token ")
	case !gitOnly && strings.HasPrefix(h, "Bearer "):
		v = strings.TrimPrefix(h, "Bearer ")
	case strings.HasPrefix(h, "Basic "):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
		if err == nil {
			_, v, _ = strings.Cut(string(raw), ":")
		}
	}
	if t, ok := f.o.Tokens[v]; ok && v != "" {
		return &t, t.Label
	}
	return nil, "invalid"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func notFound(w http.ResponseWriter) { writeJSON(w, 404, map[string]any{"message": "Not Found"}) }

func hasScope(t *Token, s string) bool { return t != nil && slices.Contains(t.Scopes, s) }

func (f *Fake) repoJSON(rp *repo) map[string]any {
	return map[string]any{"id": rp.ID, "node_id": "R_" + strconv.FormatInt(rp.ID, 10), "name": rp.Name, "full_name": rp.Owner + "/" + rp.Name,
		"private": true, "owner": map[string]any{"login": rp.Owner}, "default_branch": "main"}
}
