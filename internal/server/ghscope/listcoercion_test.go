package ghscope

import (
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// GraphQL reads one value written where the schema has a list as the list of that value (input
// coercion), as a literal and through a variable. The classifier reads arguments the same way:
// a file change or an ID given alone needs what it needs in a list.
func TestOneValueForAList(t *testing.T) {
	W := ghaccess.LevelWrite
	const (
		oid     = `"1111111111111111111111111111111111111111"`
		byInput = `mutation($in: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $in) { commit { oid } } }`
		wfLit   = `{path: ".github/workflows/ci.yml", contents: "eA=="}`
		docLit  = `{path: "README.md", contents: "eA=="}`
	)
	// literal is the mutation with its input written in the document; before is put between
	// "mutation" and the selection (variable definitions).
	literal := func(before, changes string) string {
		return `mutation` + before + ` { createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "Acme/Web", branchName: "main"}, expectedHeadOid: ` + oid + `, message: {headline: "x"}, fileChanges: ` + changes + `}) { commit { oid } } }`
	}
	input := func(changes map[string]any) map[string]any {
		return map[string]any{"in": map[string]any{"branch": map[string]any{"repositoryNameWithOwner": "Acme/Web", "branchName": "main"}, "expectedHeadOid": "1111111111111111111111111111111111111111", "message": map[string]any{"headline": "x"}, "fileChanges": changes}}
	}
	wf := map[string]any{"path": ".github/workflows/ci.yml", "contents": "eA=="}
	doc := map[string]any{"path": "README.md", "contents": "eA=="}
	gone := map[string]any{"path": ".github/workflows/ci.yml"}
	workflow := want{repos: web, level: W, caps: []string{"workflows"}, write: true}
	plainWrite := want{repos: web, level: W, write: true}
	both := want{repos: []string{"acme/web", "evil/other"}, level: W, write: true}
	const (
		labelsByInput = `mutation($in: AddLabelsToLabelableInput!) { addLabelsToLabelable(input: $in) { clientMutationId } }`
		labelsByList  = `mutation($l: [ID!]!) { addLabelsToLabelable(input: {labelableId: "I_1", labelIds: $l}) { clientMutationId } }`
	)
	for _, c := range []struct {
		name string
		r    Request
		w    want
	}{
		// A workflow file needs the capability in every form.
		{"workflow addition, a list in the variable", gql(byInput, input(map[string]any{"additions": []any{wf}}), ""), workflow},
		{"workflow addition, one object in the variable", gql(byInput, input(map[string]any{"additions": wf}), ""), workflow},
		{"workflow addition, a literal list", gql(literal("", `{additions: [`+wfLit+`]}`), nil, ""), workflow},
		{"workflow addition, one literal object", gql(literal("", `{additions: `+wfLit+`}`), nil, ""), workflow},
		{"workflow addition, one object as the list's variable", gql(literal("($a: [FileAddition!])", `{additions: $a}`), map[string]any{"a": wf}, ""), workflow},
		{"workflow addition, a list as the list's variable", gql(literal("($a: [FileAddition!])", `{additions: $a}`), map[string]any{"a": []any{doc, wf}}, ""), workflow},
		{"workflow addition, the path in a variable", gql(literal("($p: String!)", `{additions: {path: $p, contents: "eA=="}}`), map[string]any{"p": ".github/workflows/ci.yml"}, ""), workflow},
		{"workflow addition, one object in the variable's default", gql(`mutation($in: CreateCommitOnBranchInput! = {branch: {repositoryNameWithOwner: "Acme/Web", branchName: "main"}, expectedHeadOid: `+oid+`, message: {headline: "x"}, fileChanges: {additions: `+wfLit+`}}) { createCommitOnBranch(input: $in) { commit { oid } } }`, nil, ""), workflow},
		{"workflow deletion, one object in the variable", gql(byInput, input(map[string]any{"deletions": gone}), ""), workflow},
		{"workflow deletion, one literal object", gql(literal("", `{deletions: {path: ".github/workflows/ci.yml"}}`), nil, ""), workflow},
		{"workflow deletion beside an ordinary addition", gql(byInput, input(map[string]any{"additions": doc, "deletions": gone}), ""), workflow},
		// Any other file is a plain write in every form.
		{"ordinary addition, one object in the variable", gql(byInput, input(map[string]any{"additions": doc}), ""), plainWrite},
		{"ordinary addition, one literal object", gql(literal("", `{additions: `+docLit+`}`), nil, ""), plainWrite},
		{"no file changes", gql(byInput, input(map[string]any{"additions": nil, "deletions": []any{}}), ""), plainWrite},
		// One ID where a list of IDs is expected is resolved and attributed like a list of one.
		{"another repository's ID, a literal list", gql(`mutation { addLabelsToLabelable(input: {labelableId: "I_1", labelIds: ["I_other"]}) { clientMutationId } }`, nil, ""), both},
		{"another repository's ID, one literal", gql(`mutation { addLabelsToLabelable(input: {labelableId: "I_1", labelIds: "I_other"}) { clientMutationId } }`, nil, ""), both},
		{"another repository's ID, a list in the variable", gql(labelsByInput, map[string]any{"in": map[string]any{"labelableId": "I_1", "labelIds": []any{"I_other"}}}, ""), both},
		{"another repository's ID, alone in the variable", gql(labelsByInput, map[string]any{"in": map[string]any{"labelableId": "I_1", "labelIds": "I_other"}}, ""), both},
		{"another repository's ID, alone as the list's variable", gql(labelsByList, map[string]any{"l": "I_other"}, ""), both},
		{"an unknown ID, alone in the variable", gql(labelsByInput, map[string]any{"in": map[string]any{"labelableId": "I_1", "labelIds": "X_9"}}, ""), want{status: 403}},
		{"an unknown ID, alone as the list's variable", gql(labelsByList, map[string]any{"l": "X_9"}, ""), want{status: 403}},
		{"an empty ID, alone in the variable", gql(labelsByInput, map[string]any{"in": map[string]any{"labelableId": "I_1", "labelIds": ""}}, ""), want{status: 403}},
		{"nodes, one literal ID", gql(`{ nodes(ids: "I_other") { id } }`, nil, ""), want{repos: []string{"evil/other"}}},
		{"nodes, one ID in the variable", gql(`query($ids: [ID!]!) { nodes(ids: $ids) { id } }`, map[string]any{"ids": "I_other"}, ""), want{repos: []string{"evil/other"}}},
		{"nodes, a list in the variable", gql(`query($ids: [ID!]!) { nodes(ids: $ids) { id } }`, map[string]any{"ids": []any{"I_1", "I_other"}}, ""), want{repos: []string{"acme/web", "evil/other"}}},
	} {
		check(t, c.name, c.r, c.w)
	}
}

// commitOnBranch refuses file changes in a shape it does not know (argMap never hands it one)
// where it once passed over them.
func TestCommitOnBranchUnreadShapes(t *testing.T) {
	wf := map[string]any{"path": ".github/workflows/ci.yml", "contents": "eA=="}
	for name, changes := range map[string]any{
		"file changes that are no object": []any{map[string]any{"additions": []any{wf}}},
		"additions that are no list":      map[string]any{"additions": wf},
		"deletions of another list type":  map[string]any{"deletions": []map[string]any{wf}},
		"an addition that is no object":   map[string]any{"additions": []any{".github/workflows/ci.yml"}},
		"an addition without a path":      map[string]any{"additions": []any{map[string]any{"contents": "eA=="}}},
	} {
		g := &gqlWalk{caps: map[string]bool{}}
		commitOnBranch(g, map[string]any{"input": map[string]any{"fileChanges": changes}})
		if g.err == nil {
			t.Errorf("%s: read as needing %v", name, g.caps)
		}
	}
	g := &gqlWalk{caps: map[string]bool{}}
	commitOnBranch(g, map[string]any{"input": map[string]any{"fileChanges": map[string]any{"additions": []any{wf}, "deletions": nil}}})
	if g.err != nil || !g.caps[ghaccess.CapWorkflows] {
		t.Errorf("a list of additions: %v, caps %v", g.err, g.caps)
	}
}

// Literals overflowing 64 bits at custom-scalar positions pass GraphQL validation and must be
// refused as malformed arguments (400), never panic inside ArgumentMap.
func TestOutOfRangeCustomScalarLiterals(t *testing.T) {
	for name, q := range map[string]string{
		"GitObjectID int overflow":       `{ repository(owner:"acme", name:"web") { object(oid: 99999999999999999999999999999) { id } } }`,
		"GitObjectID negative overflow":  `{ repository(owner:"acme", name:"web") { object(oid: -99999999999999999999999999999) { id } } }`,
		"GitObjectID float overflow":     `{ repository(owner:"acme", name:"web") { object(oid: 1e500) { id } } }`,
		"GitTimestamp int overflow":      `{ repository(owner:"acme", name:"web") { defaultBranchRef { target { ... on Commit { history(since: 99999999999999999999999999999) { totalCount } } } } } }`,
		"node selection custom overflow": `{ node(id:"R_web") { ... on Repository { object(oid: 99999999999999999999999999999) { id } } } }`,
	} {
		check(t, name, gql(q, nil, ""), want{status: 400})
	}
}
