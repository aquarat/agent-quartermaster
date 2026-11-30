// Command fakegh serves the in-memory fake GitHub (internal/testutil/fakegh) for the interop
// tests: aqmasd (built with -tags interop) forwards GitHub calls to it through
// AQMASD_GITHUB_TEST_BASE.
//
//	go run ./test/interop/fakegh -listen 127.0.0.1:0 -git-root /tmp/x/git -tokens /tmp/x/tokens.json \
//	    -repo acme/web=42 [-node I_1=Issue:acme/web] [-node U_1=User:alice] \
//	    [-label acme/web=bug:LA_bug] [-milestone acme/web=v1:MI_v1] [-ref acme/web=refs/heads/fix-42:REF_fix42]
//
// GraphQL is executed against a model of these seeds (internal/testutil/fakegh): issues and
// pull requests created through it get node IDs too; GET /__fake/model?repo=OWNER/NAME shows
// the issues, pull requests and deleted refs.
//
// The tokens file is a JSON array of {"token","label","login","user_id","scopes","expires"};
// token values are never printed. The three GitHub hosts are served under /{host}/..., LFS
// storage at /storage/..., and GET /__fake/calls lists the recorded calls (DELETE clears). It
// prints one line "fakegh: listening on <url>" when ready.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/testutil/fakegh"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var repos, nodes, labels, milestones, refs, orgs list
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on")
	gitRoot := flag.String("git-root", "", "directory for the bare repositories (required)")
	tokenFile := flag.String("tokens", "", "JSON file with the accepted tokens (required)")
	flag.Var(&repos, "repo", "repository OWNER/NAME=ID (its node ID is R_<ID>), repeatable")
	flag.Var(&nodes, "node", "GraphQL node ID=TYPE:OWNER/NAME (repository-scoped) or ID=TYPE:LOGIN (User, Organization, Bot), repeatable")
	flag.Var(&labels, "label", "label OWNER/NAME=LABEL:NODE_ID, repeatable")
	flag.Var(&milestones, "milestone", "milestone OWNER/NAME=TITLE:NODE_ID, repeatable")
	flag.Var(&refs, "ref", "ref node OWNER/NAME=refs/heads/BRANCH:NODE_ID (deleteRef deletes the branch), repeatable")
	flag.Var(&orgs, "org", "organisation LOGIN=ID for GET /organizations/{id} (token users are known by their user_id), repeatable")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("fakegh: ")
	if *gitRoot == "" || *tokenFile == "" {
		log.Fatal("-git-root and -tokens are required")
	}
	raw, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatalf("tokens: %v", err)
	}
	var tl []json.RawMessage
	if err := json.Unmarshal(raw, &tl); err != nil {
		log.Fatal("tokens: not a JSON array of tokens")
	}
	toks := map[string]fakegh.Token{}
	for _, m := range tl {
		var v struct {
			Token string `json:"token"`
		}
		var t fakegh.Token
		if json.Unmarshal(m, &v) != nil || json.Unmarshal(m, &t) != nil || v.Token == "" {
			log.Fatal("tokens: each entry needs a token")
		}
		toks[v.Token] = t
	}
	f, err := fakegh.New(fakegh.Options{Tokens: toks, GitRoot: *gitRoot})
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range repos {
		name, id, ok := strings.Cut(r, "=")
		n, err := strconv.ParseInt(id, 10, 64)
		if !ok || err != nil {
			log.Fatalf("-repo %q: want OWNER/NAME=ID", r)
		}
		if err := f.CreateRepo(name, n); err != nil {
			log.Fatal(err)
		}
	}
	for _, x := range nodes {
		id, spec, ok1 := strings.Cut(x, "=")
		typ, v, ok2 := strings.Cut(spec, ":")
		if !ok1 || !ok2 {
			log.Fatalf("-node %q: want ID=TYPE:VALUE", x)
		}
		n := fakegh.Node{Type: typ}
		if strings.Contains(v, "/") {
			n.Repository = strings.ToLower(v)
		} else {
			n.Login = strings.ToLower(v)
		}
		f.AddNode(id, n)
	}
	seed := func(flagName string, l list, add func(repo, name, id string)) {
		for _, x := range l {
			repo, spec, ok1 := strings.Cut(x, "=")
			i := strings.LastIndex(spec, ":")
			if !ok1 || i <= 0 || i == len(spec)-1 {
				log.Fatalf("-%s %q: want OWNER/NAME=VALUE:NODE_ID", flagName, x)
			}
			add(repo, spec[:i], spec[i+1:])
		}
	}
	for _, o := range orgs {
		login, id, ok := strings.Cut(o, "=")
		n, err := strconv.ParseInt(id, 10, 64)
		if !ok || err != nil {
			log.Fatalf("-org %q: want LOGIN=ID", o)
		}
		f.AddAccount(login, n, true)
	}
	seed("label", labels, f.AddLabel)
	seed("milestone", milestones, f.AddMilestone)
	seed("ref", refs, f.AddRef)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 30 * time.Second}
	fmt.Printf("fakegh: listening on http://%s\n", ln.Addr())
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
