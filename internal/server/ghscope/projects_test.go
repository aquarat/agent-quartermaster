package ghscope

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

// projectRes adds project items to the resolver: one that holds an issue of acme/web, one that
// holds a pull request of another repository, a draft (no repository: the project's owner) and
// a field of the project.
func projectRes() *fakeRes {
	r := newRes()
	r.nodes["PVTI_web"] = Node{Type: "ProjectV2Item", Repository: "acme/web"}
	r.nodes["PVTI_other"] = Node{Type: "ProjectV2Item", Repository: "evil/other"}
	r.nodes["PVTI_draft"] = Node{Type: "ProjectV2Item", Login: "acme"}
	r.nodes["PVTF_1"] = Node{Type: "ProjectV2Field", Login: "acme"}
	r.nodes["PVT_mine"] = Node{Type: "ProjectV2", Login: "owner"}
	return r
}

func classifyProject(r Request) (Need, error) {
	r.Header, r.Login, r.Complete = http.Header{}, "owner", true
	return Classify(context.Background(), r, projectRes())
}

// What gh's issue and pull request commands send for --project, --add-project and
// --remove-project (gh 2.103.3, api.UpdateProjectV2Items): one document with an
// addProjectV2ItemById or a deleteProjectV2Item per project.
const ghProjectItems = `mutation UpdateProjectV2Items($input_000: AddProjectV2ItemByIdInput!, $input_001: DeleteProjectV2ItemInput!) {add_000: addProjectV2ItemById(input: $input_000) { item { id } } delete_001: deleteProjectV2Item(input: $input_001) { deletedItemId }}`

func TestProjectItems(t *testing.T) {
	const W = ghaccess.LevelWrite
	add := func(project, content string) Request {
		return gql(`mutation { addProjectV2ItemById(input: {projectId: "`+project+`", contentId: "`+content+`"}) { item { id } } }`, nil, "")
	}
	del := func(project, item string) Request {
		return gql(`mutation($i: DeleteProjectV2ItemInput!) { deleteProjectV2Item(input: $i) { deletedItemId } }`, map[string]any{"i": map[string]any{"projectId": project, "itemId": item}}, "")
	}
	type result struct {
		repos []string
		ok    bool
	}
	other := []string{"evil/other"}
	for _, c := range []struct {
		name string
		r    Request
		w    result
	}{
		{"gh: add and remove", gql(ghProjectItems, map[string]any{
			"input_000": map[string]any{"contentId": "I_1", "projectId": "PVT_1"},
			"input_001": map[string]any{"itemId": "PVTI_web", "projectId": "PVT_mine"}}, ""), result{web, true}},
		{"add an issue", add("PVT_1", "I_1"), result{web, true}},
		{"add a pull request", add("PVT_mine", "PR_1"), result{web, true}},
		{"add an issue of another repository", add("PVT_1", "I_other"), result{other, true}},
		{"remove an item", del("PVT_1", "PVTI_web"), result{web, true}},
		{"remove an item of another repository", del("PVT_1", "PVTI_other"), result{other, true}},
		{"a new issue on a project", gql(`mutation { createIssue(input: {repositoryId: "R_web", title: "t", projectV2Ids: ["PVT_1"]}) { issue { id } } }`, nil, ""), result{web, true}},
		// Only an issue or a pull request, in a repository, ties the call to a grant.
		{"add a repository", add("PVT_1", "R_web"), result{}},
		{"add a label", add("PVT_1", "L_1"), result{}},
		{"add a user", add("PVT_1", "U_alice"), result{}},
		{"add a project", add("PVT_1", "PVT_mine"), result{}},
		{"add an item", add("PVT_1", "PVTI_web"), result{}},
		{"add something unresolved", add("PVT_1", "X_9"), result{}},
		{"add to something unresolved", add("X_9", "I_1"), result{}},
		{"remove a draft", del("PVT_1", "PVTI_draft"), result{}},
		{"remove an issue", del("PVT_1", "I_1"), result{}},
		{"remove a field", del("PVT_1", "PVTF_1"), result{}},
		{"remove a project", del("PVT_1", "PVT_mine"), result{}},
		{"remove something unresolved", del("PVT_1", "X_9"), result{}},
		{"an add beside a refused remove", gql(ghProjectItems, map[string]any{
			"input_000": map[string]any{"contentId": "I_1", "projectId": "PVT_1"},
			"input_001": map[string]any{"itemId": "PVTI_draft", "projectId": "PVT_1"}}, ""), result{}},
	} {
		n, err := classifyProject(c.r)
		if !c.w.ok {
			if rf, ok := err.(*Refusal); !ok || rf.Status != http.StatusForbidden {
				t.Errorf("%s: want a refusal (403), got %+v %v", c.name, n, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !slices.Equal(n.Repositories, c.w.repos) || n.Level != W || !n.Write || !slices.Equal(n.Caps, []string{ghaccess.CapAccount}) || len(n.Owners) != 0 {
			t.Errorf("%s: got %+v", c.name, n)
		}
		// The repository of the issue, the pull request or the item must be granted at write,
		// with account: neither alone is enough, and nor is another repository.
		for _, g := range []ghaccess.Access{
			{Repositories: c.w.repos, Level: W, Caps: []string{}},
			{Repositories: c.w.repos, Level: ghaccess.LevelRead, Caps: []string{ghaccess.CapAccount}},
			{Repositories: []string{"acme/api"}, Level: W, Caps: []string{ghaccess.CapAccount}},
			{Repositories: []string{}, Level: W, Caps: []string{ghaccess.CapAccount}},
		} {
			if g.Allows(n) {
				t.Errorf("%s: allowed by %+v", c.name, g)
			}
		}
		if g := (ghaccess.Access{Repositories: c.w.repos, Level: W, Caps: []string{ghaccess.CapAccount}}); !g.Allows(n) {
			t.Errorf("%s: refused with write and account on %v", c.name, c.w.repos)
		}
	}
}

// sampleInput builds a value the schema accepts for an input of type t: its required fields
// only, every ID the project PVT_1.
func sampleInput(sch *ast.Schema, t *ast.Type) any {
	if t.Elem != nil {
		return []any{sampleInput(sch, t.Elem)}
	}
	switch t.NamedType {
	case "ID":
		return "PVT_1"
	case "String":
		return "x"
	case "Int":
		return 1
	case "Float":
		return 1.5
	case "Boolean":
		return true
	}
	d := sch.Types[t.NamedType]
	switch d.Kind {
	case ast.Enum:
		return d.EnumValues[0].Name
	case ast.InputObject:
		m := map[string]any{}
		for _, f := range d.Fields {
			if f.Type.NonNull {
				m[f.Name] = sampleInput(sch, f.Type)
			}
		}
		return m
	}
	return "2026-01-01"
}

// Every other Projects mutation of the embedded schema is refused, whatever the grant: they
// create, change, publish, copy or delete a project, its fields, drafts or item values.
func TestProjectsMutationsRefused(t *testing.T) {
	sch, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	kept := []string{"addProjectV2ItemById", "deleteProjectV2Item"}
	for _, name := range MutationNames() {
		if strings.Contains(name, "Project") && !slices.Contains(kept, name) {
			t.Errorf("mutation %s is forwarded: of Projects only %v may be", name, kept)
		}
	}
	for _, name := range kept {
		if r, ok := mutationRules[name]; !ok || r.special == nil || !slices.Equal(r.caps, []string{ghaccess.CapAccount}) {
			t.Errorf("mutation %s must need account and a repository's issue or pull request", name)
		}
	}
	seen := 0
	for _, f := range sch.Mutation.Fields {
		if !strings.Contains(f.Name, "ProjectV2") || slices.Contains(kept, f.Name) {
			continue
		}
		seen++
		in := f.Arguments.ForName("input")
		if in == nil {
			t.Errorf("mutation %s has no input argument", f.Name)
			continue
		}
		vars := map[string]any{"input": sampleInput(sch, in.Type)}
		_, err := classifyProject(gql(`mutation($input: `+in.Type.String()+`) { `+f.Name+`(input: $input) { clientMutationId } }`, vars, ""))
		rf, ok := err.(*Refusal)
		if !ok || rf.Status != http.StatusForbidden || !strings.Contains(rf.Message, "changing a project") || !strings.Contains(rf.Message, f.Name) {
			t.Errorf("%s: want the Projects refusal (403), got %v", f.Name, err)
		}
	}
	// The ones the table held until now, deleting and publishing a project among them.
	if seen < 19 {
		t.Errorf("only %d other ProjectV2 mutations in the embedded schema", seen)
	}
	for name, q := range map[string]string{
		"delete":                          `mutation { deleteProjectV2(input:{projectId:"PVT_1"}) { clientMutationId } }`,
		"make public":                     `mutation { updateProjectV2(input:{projectId:"PVT_1", public:true, closed:true}) { clientMutationId } }`,
		"own project":                     `mutation { deleteProjectV2(input:{projectId:"PVT_mine"}) { clientMutationId } }`,
		"copy":                            `mutation { copyProjectV2(input:{projectId:"PVT_1", ownerId:"U_alice", title:"t"}) { clientMutationId } }`,
		"delete field":                    `mutation { deleteProjectV2Field(input:{fieldId:"PVTF_1"}) { clientMutationId } }`,
		"beside a write the grant covers": `mutation { addComment(input:{subjectId:"I_1", body:"x"}) { clientMutationId } deleteProjectV2(input:{projectId:"PVT_1"}) { clientMutationId } }`,
		"in a fragment":                   `mutation { ...M } fragment M on Mutation { deleteProjectV2(input:{projectId:"PVT_1"}) { clientMutationId } }`,
		"under an alias":                  `mutation { addStar: deleteProjectV2(input:{projectId:"PVT_1"}) { clientMutationId } }`,
	} {
		if _, err := classifyProject(gql(q, nil, "")); err == nil || !strings.Contains(err.Error(), "changing a project") {
			t.Errorf("%s: want the Projects refusal, got %v", name, err)
		}
	}
}

// Reading a project by ID is as it was (identities, with account). An item that holds an issue
// or a pull request is now read as that one's repository's.
func TestProjectNodes(t *testing.T) {
	for _, c := range []struct {
		name, q string
		repos   []string
		caps    []string
		refused bool
	}{
		{"a project", `{ node(id:"PVT_1") { ... on ProjectV2 { title number url } } }`, []string{}, []string{"account"}, false},
		{"a project's items", `{ node(id:"PVT_1") { ... on ProjectV2 { items(first:5) { nodes { content { ... on Issue { body } } } } } } }`, nil, nil, true},
		{"an item of a granted issue", `{ node(id:"PVTI_web") { ... on ProjectV2Item { id content { ... on Issue { title body } } } } }`, web, []string{}, false},
		{"an item's project", `{ node(id:"PVTI_web") { ... on ProjectV2Item { project { title } } } }`, web, []string{}, false},
		{"an item's project, beyond identity", `{ node(id:"PVTI_web") { ... on ProjectV2Item { project { items(first:5) { nodes { id } } } } } }`, nil, nil, true},
		{"a draft item", `{ node(id:"PVTI_draft") { ... on ProjectV2Item { id } } }`, []string{}, []string{"account"}, false},
	} {
		n, err := classifyProject(gql(c.q, nil, ""))
		if c.refused {
			if rf, ok := err.(*Refusal); !ok || rf.Status != http.StatusForbidden {
				t.Errorf("%s: want a refusal (403), got %+v %v", c.name, n, err)
			}
			continue
		}
		if err != nil || !slices.Equal(n.Repositories, c.repos) || !slices.Equal(n.Caps, c.caps) || n.Level != ghaccess.LevelRead || n.Write {
			t.Errorf("%s: got %+v %v", c.name, n, err)
		}
	}
}

// The resolution query reads an item's issue or pull request; a draft, or content the token
// cannot see, leaves the item with the project's owner.
func TestProjectItemNodes(t *testing.T) {
	m, err := ParseNodes([]byte(`{"data":{"nodes":[` +
		`{"__typename":"ProjectV2Item","id":"A","aqItemContent":{"__typename":"Issue","aqRepo":{"nameWithOwner":"Acme/Web"}},"aqItemProject":{"aqOwner":{"__typename":"Organization","login":"Acme"}}},` +
		`{"__typename":"ProjectV2Item","id":"B","aqItemContent":{"__typename":"PullRequest","aqRepo":{"nameWithOwner":"evil/other"}},"aqItemProject":{"aqOwner":{"__typename":"User","login":"alice"}}},` +
		`{"__typename":"ProjectV2Item","id":"C","aqItemContent":{"__typename":"DraftIssue"},"aqItemProject":{"aqOwner":{"__typename":"Organization","login":"Acme"}}},` +
		`{"__typename":"ProjectV2Item","id":"D","aqItemContent":null,"aqItemProject":{"aqOwner":{"__typename":"Organization","login":"Acme"}}},` +
		`{"__typename":"ProjectV2","id":"E","aqOwner":{"__typename":"User","login":"Alice"}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Node{
		"A": {Type: "ProjectV2Item", Repository: "acme/web"},
		"B": {Type: "ProjectV2Item", Repository: "evil/other"},
		"C": {Type: "ProjectV2Item", Login: "acme"},
		"D": {Type: "ProjectV2Item", Login: "acme"},
		"E": {Type: "ProjectV2", Login: "alice"},
	}
	if len(m) != len(want) {
		t.Fatalf("%v", m)
	}
	for id, w := range want {
		if m[id] != w {
			t.Errorf("%s: got %+v, want %+v", id, m[id], w)
		}
	}
	for _, part := range []string{"aqItemContent: content", "... on Issue { aqRepo: repository { nameWithOwner } }", "... on PullRequest { aqRepo: repository { nameWithOwner } }"} {
		if !strings.Contains(NodesQuery, part) {
			t.Errorf("the resolution query lacks %q", part)
		}
	}
}
