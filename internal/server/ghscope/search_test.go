package ghscope

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// searchQ is GET /search/{kind} with q and further parameters (key, value pairs).
func searchQ(kind, q string, kv ...string) Request {
	v := url.Values{"q": {q}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return apiQ("GET", "/search/"+kind, v.Encode())
}

// grouped reports whether q has a parenthesis or an AND or OR outside quotes.
func grouped(q string) bool {
	in := false
	var plain strings.Builder
	for _, r := range q {
		switch {
		case r == '"':
			in = !in
		case !in:
			plain.WriteRune(r)
		}
	}
	if strings.ContainsAny(plain.String(), "()") {
		return true
	}
	for _, w := range strings.Fields(plain.String()) {
		if w == "AND" || w == "OR" {
			return true
		}
	}
	return false
}

// checkRefused: the call is refused (400 or 403), whatever the reason.
func checkRefused(t *testing.T, name string, r Request) {
	t.Helper()
	r.Header = http.Header{}
	r.Login = "owner"
	n, err := Classify(context.Background(), r, newRes())
	var rf *Refusal
	if !errors.As(err, &rf) || rf.Status != 400 && rf.Status != 403 {
		t.Errorf("%s: want a refusal, got %+v %v", name, n, err)
	}
}

var (
	webAPI  = []string{"acme/api", "acme/web"}
	webEvil = []string{"acme/web", "evil/x"}
	account = []string{"account"}
)

// Advanced issue search (advanced_search=true), as gh 2.103.3 writes it and as an adversary
// might. A search is limited only when the structure proves repo: qualifiers bound it; every
// repository a repo: qualifier names is touched.
func TestSearchGrouping(t *testing.T) {
	adv := []string{"advanced_search", "true"}
	for _, c := range []struct {
		name string
		q    string
		want want
	}{
		// gh search issues|prs, as sent.
		{"gh search issues fix --repo", "( fix ) repo:acme/web type:issue", want{repos: web}},
		{"gh search prs --repo --review-requested", "repo:acme/web review-requested:@me state:open type:pr", want{repos: web}},
		{"gh search prs --author, no repo", "author:@me state:open type:pr", want{caps: account}},
		{"gh search issues fix, no repo", "fix type:issue", want{caps: account}},
		{"gh search issues, two --repo", "( fix ) (repo:acme/api OR repo:acme/web) type:issue", want{repos: webAPI}},
		{"gh search issues --include-prs --visibility", "( fix ) (is:private OR is:public) repo:acme/web", want{repos: web}},
		{"gh search issues --match", "( fix ) (in:body OR in:title) repo:acme/web type:issue", want{repos: web}},
		{"gh search issues --owner", "( fix ) type:issue user:acme", want{caps: account}},
		{"gh search issues --owner --repo", "( fix ) repo:acme/web type:issue user:acme", want{caps: account}},
		{"gh keywords with a qualifier", "( fix label:\"good first\" ) repo:acme/web type:issue", want{repos: web}},
		// The keywords are the user's own text: an OR inside gh's parentheses does not widen
		// the search, and the repository it names is touched all the same.
		{"keywords name another repository", "( fix OR repo:evil/x ) repo:acme/web", want{repos: webEvil}},
		{"keywords with OR", "( fix OR bug crash ) repo:acme/web state:open", want{repos: web}},
		// Bound by structure.
		{"one group", "(repo:acme/web)", want{repos: web}},
		{"nested group", "((repo:acme/web)) fix", want{repos: web}},
		{"explicit AND", "repo:acme/web AND fix", want{repos: web}},
		{"AND of an OR group", "fix AND (repo:acme/web OR repo:acme/api)", want{repos: webAPI}},
		{"OR of two repositories", "repo:acme/web OR repo:acme/api", want{repos: webAPI}},
		{"OR of repository groups", "(repo:acme/web is:open) OR (repo:acme/api is:closed)", want{repos: webAPI}},
		{"OR inside OR", "(fix OR bug) (repo:acme/web OR (repo:acme/api AND is:open))", want{repos: webAPI}},
		{"two repositories, spaces", "repo:acme/web repo:acme/api", want{repos: webAPI}},
		{"five deep", "(((((repo:acme/web)))))", want{repos: web}},
		{"quoted parentheses and operators", "\"(a OR b)\" \"OR\" label:\"x (y)\" repo:acme/web", want{repos: web}},
		{"quoted repo:", "\"repo:evil/x\" repo:acme/web", want{repos: web}},
		{"quoted repo: in a group", "( \"repo:evil/x\" OR fix ) repo:acme/web", want{repos: web}},
		// Widened by structure: account, like any search across GitHub.
		{"OR with a term", "repo:acme/web OR fix", want{caps: account}},
		{"term OR repository", "fix OR repo:acme/web", want{caps: account}},
		{"group OR term", "( repo:acme/web ) OR fix", want{caps: account}},
		{"OR with a term in a group", "(repo:acme/web OR fix) is:open", want{caps: account}},
		{"OR binds looser than a space", "repo:acme/web is:open fix OR repo:acme/api", want{caps: account}},
		{"OR after an AND run", "repo:acme/web AND fix OR repo:acme/api", want{caps: account}},
		{"repository group OR term", "(repo:acme/web OR repo:acme/api) OR fix", want{caps: account}},
		{"OR with an unbound group", "repo:acme/web OR (fix AND is:open)", want{caps: account}},
		{"OR with an unbound nested group", "(repo:acme/web OR (fix is:open)) label:bug", want{caps: account}},
		{"only terms in groups", "(fix OR bug) (is:open)", want{caps: account}},
		// Widened by a qualifier anywhere.
		{"negated repo", "-repo:acme/web", want{caps: account}},
		{"negated repo beside a positive one", "repo:acme/web -repo:acme/api", want{caps: account}},
		{"negated repo in a group", "( fix OR -repo:evil/x ) repo:acme/web", want{caps: account}},
		{"org in a group", "( fix OR org:evil ) repo:acme/web", want{caps: account}},
		{"user in a group", "(user:evil) repo:acme/web", want{caps: account}},
		{"owner beside", "repo:acme/web owner:evil", want{caps: account}},
		{"negated org", "repo:acme/web -org:evil", want{caps: account}},
		{"repo list", "repo:acme/web,evil/x", want{caps: account}},
		{"repo wildcard", "repo:acme/*", want{caps: account}},
		{"repo owner only", "repo:acme", want{caps: account}},
		// Case variants and operators aqmas does not read.
		{"Repo:", "Repo:acme/web", want{status: 403}},
		{"REPO: in a group", "(REPO:acme/web)", want{status: 403}},
		{"lower or", "repo:acme/web or repo:evil/x", want{status: 403}},
		{"mixed Or", "repo:acme/web Or repo:evil/x", want{status: 403}},
		{"lower and", "repo:acme/web and fix", want{status: 403}},
		{"NOT", "repo:acme/web NOT fix", want{status: 403}},
		{"not in a group", "(not fix) repo:acme/web", want{status: 403}},
		{"negated OR", "repo:acme/web -OR fix", want{status: 403}},
		{"unknown qualifier in a group", "(evil:x) repo:acme/web", want{status: 403}},
		// Shapes that are not a group.
		{"negated group", "-(fix) repo:acme/web", want{status: 403}},
		{"negated repository group", "-(repo:evil/x) repo:acme/web", want{status: 403}},
		{"parenthesis inside a term", "fix(x) repo:acme/web", want{status: 403}},
		{"parenthesis in a value", "label:(a OR b) repo:acme/web", want{status: 403}},
		{"parenthesis after a phrase", "\"a\"(b) repo:acme/web", want{status: 403}},
		{"term glued to a group", "(fix)x repo:acme/web", want{status: 400}},
		{"group glued to a group", "(fix)(repo:acme/web)", want{status: 400}},
		{"phrase glued to a group", "(fix)\"x\" repo:acme/web", want{status: 400}},
		{"empty group", "() repo:acme/web", want{status: 400}},
		{"unclosed group", "(fix repo:acme/web", want{status: 400}},
		{"unopened group", "fix) repo:acme/web", want{status: 400}},
		{"leading OR", "OR repo:acme/web", want{status: 400}},
		{"trailing OR", "repo:acme/web OR", want{status: 400}},
		{"trailing OR in a group", "(repo:acme/web OR) fix", want{status: 400}},
		{"doubled OR", "repo:acme/web OR OR repo:acme/api", want{status: 400}},
		{"AND OR", "repo:acme/web AND OR repo:acme/api", want{status: 400}},
		{"six deep", "((((((repo:acme/web))))))", want{status: 403}},
		{"backslash in a group", "(fix\\) repo:acme/web", want{status: 400}},
		{"newline in a group", "(fix\nOR repo:acme/web)", want{status: 400}},
	} {
		check(t, c.name, searchQ("issues", c.q, adv...), c.want)
		// Without advanced_search=true GitHub reads the legacy grammar, where a parenthesis
		// is part of a word and "(repo:acme/web)" limits nothing: a query with a group or an
		// operator is refused, any other is decided the same way.
		if grouped(c.q) {
			checkRefused(t, c.name+" (no advanced_search)", searchQ("issues", c.q))
		} else {
			check(t, c.name+" (no advanced_search)", searchQ("issues", c.q), c.want)
		}
	}

	// advanced_search is issue search's, and only true.
	check(t, "advanced_search=false", searchQ("issues", "repo:acme/web", "advanced_search", "false"), want{status: 400})
	check(t, "advanced_search=1", searchQ("issues", "repo:acme/web", "advanced_search", "1"), want{status: 400})
	check(t, "advanced_search empty", searchQ("issues", "repo:acme/web", "advanced_search", ""), want{status: 400})
	check(t, "search_type", searchQ("issues", "repo:acme/web", "search_type", "hybrid"), want{status: 400})
	for _, kind := range []string{"code", "commits", "repositories", "users", "topics", "labels"} {
		check(t, kind+" advanced_search", searchQ(kind, "repo:acme/web fix", adv...), want{status: 400})
	}

	// The other searches have no grouping: parentheses and operators stay refused, so a query
	// GitHub would read in a grammar aqmas has not checked is never forwarded.
	for _, kind := range []string{"code", "commits", "repositories", "users", "topics"} {
		for _, q := range []string{
			"(fix) repo:acme/web", "( fix ) repo:acme/web", "(repo:acme/web OR repo:acme/api)", "repo:acme/web OR repo:acme/api",
			"repo:acme/web AND fix", "repo:acme/web or fix", "repo:acme/web NOT fix", "fix) repo:acme/web", "-(fix) repo:acme/web",
		} {
			check(t, kind+" "+q, searchQ(kind, q), want{status: 403})
		}
	}
	check(t, "code, quoted parentheses", searchQ("code", "\"f(x)\" repo:acme/web"), want{repos: web})
	check(t, "code, two repositories", searchQ("code", "fix repo:acme/web repo:acme/api"), want{repos: webAPI})
	check(t, "code, org beside", searchQ("code", "fix repo:acme/web org:evil"), want{status: 403})
}

// GitHub gets the query rebuilt from what was parsed: groups and operators included.
func TestSearchGroupingRebuilt(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ q, want string }{
		// gh search issues fix --repo acme/web, as sent.
		{"( fix ) repo:acme/web type:issue", "(fix) repo:acme/web type:issue"},
		{"(  fix )   (repo:acme/api   OR  repo:acme/web)", "(fix) (repo:acme/api OR repo:acme/web)"},
		{"( ( fix OR \"a  (b)\" ) AND is:open ) repo:acme/web", "((fix OR \"a  (b)\") AND is:open) repo:acme/web"},
		{"  repo:acme/web  ", "repo:acme/web"},
	} {
		r := searchQ("issues", c.q, "advanced_search", "true", "per_page", "30", "page", "1")
		r.Header = http.Header{}
		n, err := Classify(ctx, r, newRes())
		want := url.Values{"q": {c.want}, "advanced_search": {"true"}, "per_page": {"30"}, "page": {"1"}}.Encode()
		if err != nil || n.Query == nil || *n.Query != want {
			t.Errorf("%q: %v, forwarded %v, want %q", c.q, err, n.Query, want)
		}
	}
	// A tab separates nothing for GitHub (a qualifier's value runs to the next space): refused,
	// in both grammars.
	for _, q := range []string{"(fix\t) repo:acme/web", "sort:updated\trepo:acme/web", "repo:acme/web\tfix"} {
		check(t, "tab, advanced", searchQ("issues", q, "advanced_search", "true"), want{status: 400})
		if !strings.Contains(q, "(") {
			check(t, "tab, legacy", searchQ("issues", q), want{status: 400})
			check(t, "tab, code", searchQ("code", q), want{status: 400})
		}
	}
	// gh's own bytes.
	r := apiQ("GET", "/search/issues", "advanced_search=true&page=1&per_page=30&q=%28+fix+%29+repo%3Aacme%2Fweb+type%3Aissue")
	r.Header = http.Header{}
	n, err := Classify(ctx, r, newRes())
	if want := "advanced_search=true&page=1&per_page=30&q=%28fix%29+repo%3Aacme%2Fweb+type%3Aissue"; err != nil || n.Query == nil || *n.Query != want {
		t.Errorf("gh search issues: %v, forwarded %v", err, n.Query)
	}
}

// The reader itself: what bounds a query, and that reading the rebuilt query gives the same
// answer (so what GitHub gets means what was decided).
func TestSearchReader(t *testing.T) {
	for _, c := range []struct {
		q       string
		limited bool
		repos   string
	}{
		{"", false, ""},
		{"fix", false, ""},
		{"repo:acme/web", true, "acme/web"},
		{"repo:Acme/Web repo:\"acme/web\"", true, "acme/web"},
		{"(fix OR repo:evil/x) repo:acme/web", true, "acme/web evil/x"},
		{"(fix OR repo:evil/x) AND (repo:acme/web OR repo:acme/api)", true, "acme/api acme/web evil/x"},
		{"repo:acme/web OR fix", false, ""},
		{"(repo:acme/web OR fix) repo:acme/api", true, "acme/api acme/web"},
		{"(repo:acme/web AND fix) OR repo:acme/api", true, "acme/api acme/web"},
		{"(repo:acme/web AND fix) OR is:open", false, ""},
	} {
		repos, limited, canon, err := searchRepos(c.q, true)
		if err != nil || limited != c.limited || strings.Join(repos, " ") != c.repos {
			t.Errorf("%q: limited=%t repos=%v err=%v", c.q, limited, repos, err)
			continue
		}
		repos2, limited2, canon2, err := searchRepos(canon, true)
		if err != nil || limited2 != limited || strings.Join(repos2, " ") != c.repos || canon2 != canon {
			t.Errorf("%q rebuilt as %q reads differently: limited=%t repos=%v canon=%q err=%v", c.q, canon, limited2, repos2, canon2, err)
		}
	}
	// Without grouping every parenthesis and operator is refused, in or out of place.
	for _, q := range []string{"(fix)", "fix)", "(", ")", "a OR b", "a AND b", "a or b", "NOT a", "-(a)"} {
		if _, _, _, err := searchRepos(q, false); err == nil {
			t.Errorf("%q read without grouping", q)
		}
	}
}
