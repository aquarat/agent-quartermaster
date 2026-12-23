package ghscope

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// TestEncodedSlash: %2F in the ref, branch, tag, label or file path that ends a listed
// /repos route is read as the "/" it stands for; everywhere else it stays refused
// (decision 261223-143507-01).
func TestEncodedSlash(t *testing.T) {
	W := ghaccess.LevelWrite
	both := []string{"acme/web", "evil/other"}
	write := want{repos: web, level: W, write: true}
	admin := want{repos: web, level: W, caps: []string{"admin"}, write: true}
	workflows := want{repos: web, level: W, caps: []string{"workflows"}, write: true}
	bad := want{status: 400}
	cases := []struct {
		name string
		r    Request
		w    want
	}{
		// What gh 2.103.3 sends.
		{"pr merge --delete-branch", api("DELETE", "/repos/acme/web/git/refs/heads%2Ffeature"), write},
		{"release delete --cleanup-tag", api("DELETE", "/repos/acme/web/git/refs/tags%2Fv1.0.0"), write},
		{"release verify", api("GET", "/repos/acme/web/git/ref/tags%2Fv1.0.0"), want{repos: web}},
		{"workflow view --yaml", api("GET", "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml"), want{repos: web}},
		{"ruleset check", api("GET", "/repos/acme/web/rules/branches/feat%2Fx"), want{repos: web}},
		{"api branches", api("GET", "/repos/acme/web/branches/feat%2Fx"), want{repos: web}},
		{"release create notes", api("GET", "/repos/acme/web/compare/rel%2Fv1...HEAD"), want{repos: web}},
		{"release view", api("GET", "/repos/acme/web/releases/tags/rel%2Fv1"), want{repos: web}},
		{"label delete", api("DELETE", "/repos/acme/web/labels/kind%2Fbug"), write},
		{"label edit", api("PATCH", "/repos/acme/web/labels/kind%2Fbug"), write},
		{"commit by branch", api("GET", "/repos/acme/web/commits/feat%2Fx"), want{repos: web}},
		// The other listed routes, and the forms of one path.
		{"branch nested", api("GET", "/repos/acme/web/branches/a%2Fb%2Fc"), want{repos: web}},
		{"lower-case escape", api("DELETE", "/repos/acme/web/git/refs/heads%2ffeature"), write},
		{"mixed forms", api("GET", "/repos/acme/web/git/ref/heads/feat%2Fx"), want{repos: web}},
		{"matching refs", api("GET", "/repos/acme/web/git/matching-refs/heads%2Ffeat"), want{repos: web}},
		{"ref update", api("PATCH", "/repos/acme/web/git/refs/heads%2Ffeat%2Fx"), write},
		{"commit status", api("GET", "/repos/acme/web/commits/feat%2Fx/status"), want{repos: web}},
		{"commit comment", api("POST", "/repos/acme/web/commits/feat%2Fx/comments"), write},
		{"readme dir", api("GET", "/repos/acme/web/readme/docs%2Fapi"), want{repos: web}},
		{"tarball", api("GET", "/repos/acme/web/tarball/feat%2Fx"), want{repos: web}},
		{"zipball", api("GET", "/repos/acme/web/zipball/feat%2Fx"), want{repos: web}},
		{"by id", api("DELETE", "/repositories/42/git/refs/heads%2Ffeature"), write},
		{"route case", api("DELETE", "/REPOS/Acme/Web/Git/Refs/heads%2Ffeature"), write},
		{"percent in a name", api("GET", "/repos/acme/web/branches/100%25%2Fdone"), want{repos: web}},
		{"other file", api("PUT", "/repos/acme/web/contents/src%2Fmain.go"), write},
		// Rules that read the tail see what GitHub sees: workflow files.
		{"workflow put", api("PUT", "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml"), workflows},
		{"workflow put lower", api("PUT", "/repos/acme/web/contents/.github%2fworkflows%2fci.yml"), workflows},
		{"workflow delete case", api("DELETE", "/repos/acme/web/contents/.GitHub%2FWorkflows%2Fci.yml"), workflows},
		{"workflow half encoded", api("PUT", "/repos/acme/web/contents/.github/workflows%2Fci.yml"), workflows},
		{"workflow half encoded 2", api("PUT", "/repos/acme/web/contents/.github%2Fworkflows/ci.yml"), workflows},
		{"workflow all escaped", api("PUT", "/repos/acme/web/contents/%2Egithub%2F%77orkflows%2Fci.yml"), workflows},
		{"workflow directory", api("DELETE", "/repos/acme/web/contents/.github%2Fworkflows"), workflows},
		{"workflow by id", api("PUT", "/repositories/42/contents/.github%2Fworkflows%2Fci.yml"), workflows},
		{"near workflow", api("PUT", "/repos/acme/web/contents/.github%2Fworkflows-old%2Fci.yml"), write},
		// Branch protection, wherever the branch's slashes are.
		{"protection encoded branch", api("PUT", "/repos/acme/web/branches/feat%2Fx/protection"), admin},
		{"protection plain branch", api("PUT", "/repos/acme/web/branches/release/1.0/protection"), admin},
		{"protection all encoded", api("DELETE", "/repos/acme/web/branches/feat%2Fx%2Fprotection"), admin},
		{"protection deeper", api("PATCH", "/repos/acme/web/branches/a%2Fb%2Fc/protection/required_status_checks"), admin},
		{"protection sub-route", api("POST", "/repos/acme/web/branches/feat%2Fx/protection/enforce_admins"), admin},
		{"protection read", api("GET", "/repos/acme/web/branches/feat%2Fx/protection"), want{repos: web}},
		{"branch rename", api("POST", "/repos/acme/web/branches/feat%2Fx/rename"), write},
		// Compare names other repositories in its tail.
		{"compare slash branch", api("GET", "/repos/acme/web/compare/main...feat%2Fx"), want{repos: web}},
		{"compare three part", api("GET", "/repos/acme/web/compare/main...evil%3Aother%3Afeat%2Fx"), want{repos: both}},
		{"compare three part plain colon", api("GET", "/repos/acme/web/compare/main...evil:other:feat%2Fx"), want{repos: both}},
		{"compare base three part", api("GET", "/repos/acme/web/compare/evil:other:rel%2F1...main"), want{repos: both}},
		{"compare fork", api("GET", "/repos/acme/web/compare/main...evil%3Afeat%2Fx"), want{status: 403}},
		{"compare fork single ref", api("GET", "/repos/acme/web/compare/evil:feat%2Fx"), want{status: 403}},
		{"compare bad repo", api("GET", "/repos/acme/web/compare/main...evil:oth%2Fer:x"), bad},

		// The repository comes from literal segments only.
		{"slash in owner", api("GET", "/repos/acme%2Fweb/git/refs/heads"), bad},
		{"slash in repo", api("GET", "/repos/acme/web%2Fgit/refs/heads%2Fx"), bad},
		{"slash after repos", api("GET", "/repos%2Facme/web/git/refs/heads"), bad},
		{"whole path encoded", api("GET", "/repos%2Facme%2Fweb%2Fgit%2Frefs%2Fheads%2Fx"), bad},
		{"escaped owner with a tail", api("GET", "/repos/acm%65/web/git/refs/heads%2Fx"), bad},
		{"escaped repo with a tail", api("GET", "/repos/acme/w%65b/git/refs/heads%2Fx"), bad},
		{"escaped id with a tail", api("GET", "/repositories/%342/git/refs/heads%2Fx"), bad},
		{"slash in id", api("GET", "/repositories/42%2Fgit/refs/heads"), bad},
		// Only after the route word, and the route word as written.
		{"slash in route word", api("GET", "/repos/acme/web/git%2Frefs/heads"), bad},
		{"slash joins route word", api("DELETE", "/repos/acme/web/git/refs%2Fheads%2Fx"), bad},
		{"escaped route word", api("DELETE", "/repos/acme/web/git/ref%73/heads%2Fx"), bad},
		{"escaped first word", api("PUT", "/repos/acme/web/content%73/.github%2Fworkflows%2Fci.yml"), bad},
		{"tags joined", api("GET", "/repos/acme/web/releases/tags%2Fv1"), bad},
		// Routes that are not listed keep refusing it: an encoded slash there would move what
		// a rule takes a segment for.
		{"environment name", api("PUT", "/repos/acme/web/environments/prod%2Feu/secrets/X"), bad},
		{"environment secrets joined", api("PUT", "/repos/acme/web/environments/prod%2Fsecrets%2FX"), bad},
		{"actions secrets", api("PUT", "/repos/acme/web/actions/secrets%2FX"), bad},
		{"actions joined", api("GET", "/repos/acme/web/actions%2Fsecrets"), bad},
		{"actions workflow", api("POST", "/repos/acme/web/actions/workflows/a%2Fci.yml/dispatches"), bad},
		{"sub issues", api("POST", "/repos/acme/web/issues/1%2Fsub_issues"), bad},
		{"issue label", api("DELETE", "/repos/acme/web/issues/1/labels/kind%2Fbug"), bad},
		{"pull merge", api("PUT", "/repos/acme/web/pulls/1%2Fmerge"), bad},
		{"hooks", api("GET", "/repos/acme/web/hooks%2F1"), bad},
		{"collaborator", api("PUT", "/repos/acme/web/collaborators/bob%2Fx"), bad},
		{"git blob", api("GET", "/repos/acme/web/git/blobs/a%2Fb"), bad},
		{"git tree", api("GET", "/repos/acme/web/git/trees/feat%2Fx"), bad},
		{"release asset", api("GET", "/repos/acme/web/releases/assets%2F1"), bad},
		{"release id", api("DELETE", "/repos/acme/web/releases/1%2Fassets"), bad},
		{"rulesets", api("GET", "/repos/acme/web/rules/x%2Fy"), bad},
		{"repo root", api("GET", "/repos/acme/web/x%2Fy"), bad},
		{"starred", api("PUT", "/user/starred/acme%2Fweb"), bad},
		{"org", api("GET", "/orgs/acme%2Fx/members"), bad},
		{"users", api("GET", "/users/alice%2Frepos"), bad},
		{"gists", api("GET", "/gists/a%2Fb"), bad},
		{"search", api("GET", "/search/issues%2Fx"), bad},
		{"networks", api("GET", "/networks/acme/web%2Fevents"), bad},
		{"graphql", api("POST", "/graphql%2Fx"), bad},
		// Dot segments, empty segments, backslashes and NULs after decoding.
		{"dot dot", api("GET", "/repos/acme/web/contents/a%2F..%2Fb"), bad},
		{"dot", api("GET", "/repos/acme/web/contents/a%2F.%2Fb"), bad},
		{"escaped dot dot", api("GET", "/repos/acme/web/contents/a%2F%2e%2e%2Fb"), bad},
		{"leading dot dot", api("GET", "/repos/acme/web/contents/%2e%2e%2Fx"), bad},
		{"climb to another repository", api("GET", "/repos/acme/web/contents/..%2F..%2F..%2Fevil%2Fother%2Fcontents%2Fx"), bad},
		{"climb in a ref", api("DELETE", "/repos/acme/web/git/refs/heads%2F..%2F..%2F..%2F..%2Fevil%2Fother"), bad},
		{"climb to protection", api("PUT", "/repos/acme/web/branches/x%2F..%2Fmain/protection"), bad},
		{"trailing dot dot", api("GET", "/repos/acme/web/branches/feat%2F.."), bad},
		{"empty inside", api("GET", "/repos/acme/web/contents/a%2F%2Fb"), bad},
		{"empty first", api("GET", "/repos/acme/web/contents/%2Fa"), bad},
		{"empty last", api("GET", "/repos/acme/web/contents/a%2F"), bad},
		{"only a slash", api("DELETE", "/repos/acme/web/git/refs/%2F"), bad},
		{"backslash", api("GET", "/repos/acme/web/contents/a%5Cb"), bad},
		{"backslash climb", api("GET", "/repos/acme/web/contents/a%2Fb%5C..%5Cc"), bad},
		{"nul", api("GET", "/repos/acme/web/contents/a%00b"), bad},
		{"nul after a slash", api("GET", "/repos/acme/web/contents/a%2Fb%00"), bad},
		// Encoded twice: refused in these tails, with or without an encoded slash.
		{"twice", api("DELETE", "/repos/acme/web/git/refs/heads%252Ffeature"), bad},
		{"twice workflow", api("PUT", "/repos/acme/web/contents/.github%252Fworkflows%252Fci.yml"), bad},
		{"twice lower", api("PUT", "/repos/acme/web/contents/.github%252fworkflows%252fci.yml"), bad},
		{"twice spelled out", api("PUT", "/repos/acme/web/contents/.github%25%32%46workflows"), bad},
		{"twice dots", api("GET", "/repos/acme/web/contents/a%2F%252e%252e%2Fb"), bad},
		{"twice with a slash", api("GET", "/repos/acme/web/compare/main...evil%253Aother%253Ax%2Fy"), bad},
		// The other hosts take no encoded slash at all.
		{"uploads", Request{Host: HostUploads, Method: "POST", Path: "/repos/acme/web/releases/7%2Fassets"}, bad},
		{"uploads listed words", Request{Host: HostUploads, Method: "POST", Path: "/repos/acme/web/git/refs/heads%2Fx"}, bad},
		{"git info refs", gitReq("GET", "/acme/web.git/info%2Frefs", "service=git-upload-pack", nil), bad},
		{"git repo", gitReq("GET", "/acme%2Fweb.git/info/refs", "service=git-upload-pack", nil), bad},
		{"git raw", gitReq("GET", "/acme/web/raw/main%2FREADME.md", "", nil), bad},
		{"git listed words", gitReq("GET", "/repos/acme/web/contents/a%2Fb", "", nil), bad},
		{"lfs", gitReq("POST", "/acme/web.git/info/lfs%2Flocks", "", nil), bad},
	}
	for _, c := range cases {
		check(t, c.name, c.r, c.w)
	}
}

// TestEncodedSlashUnchanged: paths without an encoded slash classify as before, the escaped
// owner the catalogue always accepted included.
func TestEncodedSlashUnchanged(t *testing.T) {
	check(t, "escaped owner", api("GET", "/repos/acm%65/web/git/refs/heads/x"), want{repos: web})
	check(t, "escaped route word", api("GET", "/repos/acme/web/git/ref%73/heads/x"), want{repos: web})
	check(t, "unlisted percent", api("GET", "/repos/acme/web/issues/1%252F2"), want{repos: web})
	check(t, "environment secret", api("PUT", "/repos/acme/web/environments/prod/secrets/X"), want{repos: web, level: ghaccess.LevelWrite, caps: []string{"secrets"}, write: true})
}

// TestEncodedSlashSameAsPlain: on every listed route and method, a tail written with %2F is
// classified exactly as the same tail written with "/": no rule can be moved by the encoding.
func TestEncodedSlashSameAsPlain(t *testing.T) {
	tails := []string{"a/b", "heads/feat/x", ".github/workflows/ci.yml", ".GITHUB/workflows", "feat/x/protection", "x/protection/required_status_checks",
		"protection/x", "a/secrets/b", "a/variables", "1/sub_issues", "3/reviews", "a/rerequest", "main...evil:other:feat/x", "main...evil:feat/x",
		"evil:other:a/b...main", "a/b/c/d/e", "hooks/1", "actions/secrets", "x/codespaces", "transfer/x", "generate/x", "forks/x", "merge-upstream/x"}
	encodings := []func(string) string{
		func(s string) string { return strings.ReplaceAll(s, "/", "%2F") },
		func(s string) string { return strings.ReplaceAll(s, "/", "%2f") },
		func(s string) string { return strings.Replace(s, "/", "%2F", 1) },
		func(s string) string {
			i := strings.LastIndexByte(s, '/')
			return s[:i] + "%2F" + s[i+1:]
		},
	}
	n := 0
	for _, base := range []string{"/repos/acme/web/", "/repositories/42/"} {
		for _, words := range slashTails {
			for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
				for _, tail := range tails {
					plain := base + strings.Join(words, "/") + "/" + tail
					pn, perr := Classify(context.Background(), Request{Host: HostAPI, Method: m, Path: plain, Header: http.Header{}, Login: "owner"}, newRes())
					for _, enc := range encodings {
						path := base + strings.Join(words, "/") + "/" + enc(tail)
						en, eerr := Classify(context.Background(), Request{Host: HostAPI, Method: m, Path: path, Header: http.Header{}, Login: "owner"}, newRes())
						n++
						if (perr == nil) != (eerr == nil) {
							t.Errorf("%s %s: %v, but %s: %v", m, path, eerr, plain, perr)
							continue
						}
						if perr != nil {
							var a, b *Refusal
							if !errors.As(perr, &a) || !errors.As(eerr, &b) || a.Status != b.Status || a.Message != b.Message {
								t.Errorf("%s %s: refused as %v, but %s as %v", m, path, eerr, plain, perr)
							}
							continue
						}
						if !slices.Equal(pn.Repositories, en.Repositories) || pn.Level != en.Level || !slices.Equal(pn.Caps, en.Caps) || pn.Write != en.Write || pn.Route != en.Route || !slices.Equal(pn.Owners, en.Owners) {
							t.Errorf("%s %s: %+v, but %s: %+v", m, path, en, plain, pn)
						}
						if a, b := Peek(HostAPI, m, path, ""), Peek(HostAPI, m, plain, ""); a != b {
							t.Errorf("%s %s: Peek %d, but %s: %d", m, path, a, plain, b)
						}
					}
				}
			}
		}
	}
	if n < 5000 {
		t.Fatalf("only %d comparisons ran", n)
	}
}

// TestEncodedSlashGrants: what a grant allows does not change with the encoding.
func TestEncodedSlashGrants(t *testing.T) {
	g := ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelWrite, Caps: []string{}}
	for _, c := range []struct {
		m, path, missing string
	}{
		{"PUT", "/repos/acme/web/contents/.github%2Fworkflows%2Fx.yml", "--cap workflows"},
		{"DELETE", "/repos/acme/web/contents/.github%2Fworkflows%2Fx.yml", "--cap workflows"},
		{"PUT", "/repos/acme/web/branches/release%2F1.0/protection", "--cap admin"},
		{"DELETE", "/repos/acme/web/branches/release/1.0/protection", "--cap admin"},
		{"GET", "/repos/acme/web/compare/main...evil%3Aother%3Afeat%2Fx", "--repo evil/other"},
		{"DELETE", "/repos/evil/other/git/refs/heads%2Fmain", "--repo evil/other"},
	} {
		n, err := Classify(context.Background(), Request{Host: HostAPI, Method: c.m, Path: c.path, Header: http.Header{}}, newRes())
		if err != nil {
			t.Errorf("%s %s: %v", c.m, c.path, err)
			continue
		}
		if g.Allows(n) || ghaccess.Missing(g, n) != c.missing {
			t.Errorf("%s %s: allowed=%t missing=%q, want %q", c.m, c.path, g.Allows(n), ghaccess.Missing(g, n), c.missing)
		}
	}
	n, err := Classify(context.Background(), Request{Host: HostAPI, Method: "DELETE", Path: "/repos/acme/web/git/refs/heads%2Ffeature", Header: http.Header{}}, newRes())
	if err != nil || !g.Allows(n) {
		t.Fatalf("a write grant must delete a branch of its repository: %v", err)
	}
	read := ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelRead, Caps: []string{}}
	if read.Allows(n) {
		t.Fatal("a read grant deleted a branch")
	}
}

// TestSplitHostPath: the segments the rules get.
func TestSplitHostPath(t *testing.T) {
	for _, c := range []struct {
		host, path, want string
	}{
		{HostAPI, "/repos/acme/web/git/refs/heads%2Ffeature", "repos acme web git refs heads feature"},
		{HostAPI, "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml", "repos acme web contents .github workflows ci.yml"},
		{HostAPI, "/repos/acme/web/branches/feat%2Fx/protection", "repos acme web branches feat x protection"},
		{HostAPI, "/repositories/42/compare/a%2Fb...c", "repositories 42 compare a b...c"},
		{HostAPI, "/repos/acme/web/issues/1", "repos acme web issues 1"},
		{HostGit, "/acme/web.git/info/refs", "acme web.git info refs"},
	} {
		got, err := splitHostPath(c.host, c.path)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s%s: %q %v", c.host, c.path, got, err)
		}
	}
	for _, c := range []struct{ host, path string }{
		{HostGit, "/repos/acme/web/git/refs/heads%2Ffeature"},
		{HostUploads, "/repos/acme/web/git/refs/heads%2Ffeature"},
		{"", "/repos/acme/web/git/refs/heads%2Ffeature"},
		{HostAPI, "/repos/acme/web/git/refs/"},
		{HostAPI, "/repos/acme/web/git/refs/%2F"},
	} {
		if got, err := splitHostPath(c.host, c.path); err == nil {
			t.Errorf("%s%s: accepted as %q", c.host, c.path, got)
		}
	}
	if _, err := splitPath("/repos/acme/web/git/refs/heads%2Ffeature"); err == nil {
		t.Error("splitPath took an encoded slash")
	}
}
