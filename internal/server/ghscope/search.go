package ghscope

import (
	"slices"
	"strings"
	"unicode"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

// The search query reader, shared by REST search (rest.go) and the GraphQL search field
// (graphql.go) so that both agree on when a search is limited to repositories.
//
// GitHub has two grammars (docs/decisions/261223-144500-01-github-search-limits.md has what
// was observed of each):
//
//   - legacy, for every search: terms and qualifiers joined by spaces; repeated repo:, user:
//     and org: qualifiers are OR-ed with each other and the rest AND-ed. A parenthesis is part
//     of a term there: "(repo:acme/web)" is a word to look for across GitHub, not a qualifier.
//   - advanced issue search, only where the call asks for it (advanced_search=true on
//     /search/issues, the GraphQL type ISSUE_ADVANCED): AND, OR, parentheses up to five deep; a
//     space is AND, AND binds tighter than OR, repeated repo: qualifiers are AND-ed like any
//     other term.
//
// So groups and operators are read only for a call that asks for the advanced grammar
// (grouping); any other query with a parenthesis or an operator is refused, because the legacy
// grammar would not see its qualifiers.
//
// A search is limited when two conditions hold:
//
//  1. no repo: qualifier anywhere in the query, inside groups too, is negated or unreadable,
//     and there is no org:, user: or owner: anywhere. Every repository a repo: qualifier names
//     is touched: the legacy grammar searches their union.
//  2. the structure proves a bound: a run of terms joined only by AND or spaces is bound when
//     one of them is; a run with an OR in it is bound only when every one of its terms is
//     (true whichever operator binds tighter); a group is bound when its content is; a single
//     term is bound only when it is a repo: qualifier. Without groups this is "at least one
//     repo:", as before.
//
// So `( fix OR repo:acme/api ) repo:acme/web` is limited and touches both repositories,
// `(repo:acme/web OR repo:acme/api) is:open` likewise, and `repo:acme/web OR fix` is not.

// maxSearchDepth is how deep GitHub nests parentheses in an issue search.
const maxSearchDepth = 5

var searchQualifiers = map[string]bool{"repo": true, "org": true, "user": true, "owner": true, "is": true, "state": true,
	"label": true, "author": true, "assignee": true, "mentions": true, "commenter": true, "involves": true, "in": true,
	"language": true, "type": true, "created": true, "updated": true, "closed": true, "merged": true, "sort": true,
	"no": true, "base": true, "head": true, "milestone": true, "review": true, "reviewed-by": true,
	"review-requested": true, "user-review-requested": true, "team-review-requested": true, "draft": true,
	"status": true, "archived": true, "comments": true, "reactions": true, "interactions": true, "linked": true,
	"path": true, "filename": true, "extension": true, "size": true, "fork": true, "stars": true, "forks": true,
	"topic": true, "topics": true, "pushed": true, "license": true, "followers": true, "location": true, "repos": true,
	"fullname": true, "team": true, "app": true, "reason": true, "symbol": true, "content": true, "hash": true,
	"parent": true, "tree": true, "committer": true, "author-name": true, "author-email": true, "committer-name": true,
	"committer-email": true, "author-date": true, "committer-date": true, "merge": true, "visibility": true,
	// What gh also writes: a discussion's category, a project's items, repository search counts.
	"category": true, "project": true, "good-first-issues": true, "help-wanted-issues": true}

// searchTok is a token of a search query: a word (a term, a phrase or a qualifier), or a
// parenthesis that opens or closes a group.
type searchTok struct {
	kind byte // 'w', '(' or ')'
	text string
}

// searchRepos reads a search query strictly and returns it rebuilt (canon, which is how GitHub
// gets it), every repository a repo: qualifier names, and limited: whether those qualifiers
// are what limits the search (the two conditions above).
//
// A word is a term, a quoted phrase ("..."), or QUALIFIER:VALUE with an exact lower-case
// qualifier from searchQualifiers and a bare or quoted value, each optionally negated with "-".
// With grouping (an advanced issue search), "(" opens a group at the start of a word and ")"
// closes one at its end, and the exact words AND and OR join two terms. A quote anywhere else, a backslash,
// control or unusual space characters, and, or and not as bare words in any other case, a
// negated group, parentheses without grouping and unknown qualifiers are refused.
func searchRepos(q string, grouping bool) (repos []string, limited bool, canon string, err error) {
	toks, err := searchTokens(q, grouping)
	if err != nil {
		return nil, false, "", err
	}
	s := &searchScan{toks: toks, grouping: grouping}
	bound, canon, err := s.group(0)
	if err != nil {
		return nil, false, "", err
	}
	if s.pos < len(s.toks) {
		return nil, false, "", badReq("search query: unbalanced parentheses")
	}
	if len(s.repos) == 0 || s.widened || !bound {
		return nil, false, canon, nil
	}
	slices.Sort(s.repos)
	return slices.Compact(s.repos), true, canon, nil
}

type searchScan struct {
	toks     []searchTok
	pos      int
	grouping bool
	repos    []string
	// widened: a negated or unreadable repo:, or an org:, user: or owner:, anywhere.
	widened bool
}

// group reads terms up to a ")" or the end. It returns the terms rebuilt and whether repo:
// qualifiers bound them.
func (s *searchScan) group(depth int) (bound bool, canon string, err error) {
	var parts []string
	anyBound, allBound, or, terms := false, true, false, 0
	operand := true // a term must come next: at the start, and after an operator
	for s.pos < len(s.toks) && s.toks[s.pos].kind != ')' {
		t := s.toks[s.pos]
		s.pos++
		var b bool
		text := t.text
		switch {
		case t.kind == '(':
			if depth >= maxSearchDepth {
				return false, "", refused("search query: parentheses nest too deep")
			}
			if b, text, err = s.group(depth + 1); err != nil {
				return false, "", err
			}
			if s.pos >= len(s.toks) {
				return false, "", badReq("search query: unbalanced parentheses")
			}
			s.pos++ // the ")"
			text = "(" + text + ")"
		case s.grouping && (text == "AND" || text == "OR"):
			if operand {
				return false, "", badReq("search query: AND and OR join two terms")
			}
			or = or || text == "OR"
			parts = append(parts, text)
			operand = true
			continue
		default:
			if b, err = s.word(text); err != nil {
				return false, "", err
			}
		}
		terms++
		operand = false
		anyBound = anyBound || b
		allBound = allBound && b
		parts = append(parts, text)
	}
	switch {
	case terms == 0 && depth > 0:
		return false, "", badReq("search query: an empty group")
	case terms > 0 && operand:
		return false, "", badReq("search query: AND and OR join two terms")
	}
	canon = strings.Join(parts, " ")
	if or {
		// Every term must be bound, whichever of AND and OR binds tighter.
		return terms > 0 && allBound, canon, nil
	}
	return anyBound, canon, nil
}

// word checks one term, phrase or qualifier, and reports whether it is a repo: qualifier that
// bounds what it is AND-ed with.
func (s *searchScan) word(t string) (bound bool, err error) {
	neg := strings.HasPrefix(t, "-")
	body := strings.TrimPrefix(t, "-")
	switch strings.ToLower(body) {
	case "and", "or", "not":
		// Operators in any case (the search may read them so); as words, quote them.
		if s.grouping {
			return false, refused("search query: write the operators AND and OR in capitals between two terms; not is not supported through aqmas; quote the word to search for it")
		}
		return false, refused("search query: and, or and not are read as operators only in an advanced issue search (AND and OR in capitals, with advanced_search=true or the GraphQL type ISSUE_ADVANCED); quote them to search for the word")
	}
	if strings.HasPrefix(body, "\"") {
		if !quotedPhrase(body) {
			return false, badReq("search query: a quoted phrase is one \"...\" token")
		}
		return false, nil
	}
	k, v, isQual := strings.Cut(body, ":")
	if !isQual {
		if strings.Contains(body, "\"") {
			return false, badReq("search query: a quote may only open a whole \"...\" phrase")
		}
		return false, nil
	}
	if !searchQualifiers[k] {
		return false, refused("search query: qualifier " + k + ": is not one aqmas knows (qualifiers are lower case)")
	}
	if strings.Contains(v, "\"") && !quotedPhrase(v) {
		return false, badReq("search query: a quoted value is one \"...\" phrase")
	}
	switch k {
	case "repo":
		r := ghaccess.Normalise(strings.Trim(v, "\""))
		if neg || !ghaccess.ValidName(r) {
			s.widened = true
			return false, nil
		}
		s.repos = append(s.repos, r)
		return true, nil
	case "org", "user", "owner":
		s.widened = true
	}
	return false, nil
}

// search walks a GraphQL search(query:, type:) field, whose result type is t.
func (g *gqlWalk) search(f *ast.Field, t string) {
	args := f.ArgumentMap(g.vars)
	q, _ := args["query"].(string)
	typ, _ := args["type"].(string)
	// ISSUE_ADVANCED asks for the advanced grammar; every other type may be read in the
	// legacy one, where a parenthesis hides a qualifier.
	repos, limited, _, err := searchRepos(q, typ == "ISSUE_ADVANCED")
	if err != nil {
		g.fail(err.(*Refusal))
		return
	}
	// Only these types are limited by repo: qualifiers as written; any other (users,
	// semantic or hybrid issue search) is a search across GitHub.
	switch typ {
	case "ISSUE", "ISSUE_ADVANCED", "REPOSITORY", "DISCUSSION":
	default:
		limited = false
	}
	if !limited {
		// A search across GitHub: account, and its results are foreign (identities only).
		g.need(ghaccess.CapAccount)
		g.walk(f.SelectionSet, t, false, 1)
		return
	}
	if len(repos) > maxSearchRepos {
		g.fail(refused("GraphQL search names too many repositories"))
		return
	}
	// As for repository(owner, name): a name GitHub would answer with the repository it moved
	// to touches that repository too, and one that does not resolve is refused.
	for _, r := range repos {
		canon, err := g.c.res.Canonical(g.c.ctx, r)
		canon = ghaccess.Normalise(canon)
		if err != nil || !ghaccess.ValidName(canon) {
			g.fail(refused("GraphQL search: repository " + r + " could not be resolved"))
			return
		}
		g.repos = append(g.repos, r, canon)
	}
	// Every result is an issue, pull request, discussion or repository of one of those
	// repositories, all of which the call touches: own, as if reached through repository().
	// What a result links to elsewhere (headRepository, cross-references, a user's
	// repositories) is still foreign: only the same-repository edges of scope.go stay own.
	g.walk(f.SelectionSet, t, true, 1)
}

// maxSearchRepos bounds the repositories one GraphQL search may name (each is resolved).
const maxSearchRepos = 16

// quotedPhrase: exactly "..." with no quote or backslash inside.
func quotedPhrase(s string) bool {
	return len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && !strings.ContainsAny(s[1:len(s)-1], "\"\\")
}

// searchTokens splits on spaces outside double quotes. Only the ASCII space separates tokens,
// as for GitHub; a tab and any other control or space character is refused. (GitHub ends a
// qualifier's value at a space only: after a tab, a following repo: is part of the value
// before it, and a GraphQL query string reaches GitHub as written.) With grouping, a "("
// outside quotes is a token of its own and must start a word, and a ")" is one and must end a
// word; without, both are refused.
func searchTokens(q string, grouping bool) ([]searchTok, error) {
	var out []searchTok
	var cur strings.Builder
	in := false
	closed := false // the last character closed a group: a space, a ")" or the end must follow
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, searchTok{'w', cur.String()})
			cur.Reset()
		}
	}
	for _, r := range q {
		paren := (r == '(' || r == ')') && !in
		space := r == ' ' && !in
		switch {
		case r == '\\':
			return nil, badReq("search query: backslashes are not supported through aqmas")
		case paren && !grouping:
			return nil, refused("search query: parentheses group terms only in an advanced issue search (advanced_search=true, or the GraphQL type ISSUE_ADVANCED); quote them to search for the characters")
		case closed && !space && r != ')':
			return nil, badReq("search query: a space must follow a closing parenthesis")
		case paren && r == '(':
			if cur.Len() > 0 {
				return nil, refused("search query: a parenthesis opens a group at the start of a term only (a negated group is not supported); quote it to search for the character")
			}
			out = append(out, searchTok{kind: '('})
		case paren:
			flush()
			out = append(out, searchTok{kind: ')'})
			closed = true
		case r == '"':
			in = !in
			cur.WriteRune(r)
		case space:
			flush()
			closed = false
		case r < 0x20 || r == 0x7f || r != ' ' && unicode.IsSpace(r) || unicode.Is(unicode.Cf, r):
			return nil, badReq("search query: control and unusual space characters are not supported")
		default:
			cur.WriteRune(r)
		}
	}
	if in {
		return nil, badReq("search query: unbalanced quotes")
	}
	flush()
	return out, nil
}
