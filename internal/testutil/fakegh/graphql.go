package fakegh

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/server/ghscope"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator"
)

// GraphQL: requests are read like GitHub reads them (exactly the keys query, variables,
// operationName), validated against the same public schema the proxy embeds, and executed
// against a small model: repositories with their labels, milestones, issues, pull requests and
// refs, the node table, and the viewer. Fields the model does not know answer with a value of
// their type (null where nullable, empty connections, zero scalars), so any valid query gets a
// well-formed answer. Node IDs resolve only through the node table.

type object struct {
	typ   string
	id    string
	repo  string // lower owner/name the object belongs to
	login string // an owner's login
	data  map[string]any
}

type executor struct {
	f    *Fake
	sch  *ast.Schema
	vars map[string]any
	tok  *Token
	errs []string
}

func (f *Fake) graphqlAnswer(w http.ResponseWriter, r *http.Request, tok *Token) string {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	var body map[string]any
	if err != nil || json.Unmarshal(raw, &body) != nil {
		writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
		return ""
	}
	query, _ := body["query"].(string)
	opName, _ := body["operationName"].(string)
	vars, _ := body["variables"].(map[string]any)
	if vars == nil {
		vars = map[string]any{}
	}
	sch, err := ghscope.Schema()
	if err != nil {
		writeJSON(w, 500, map[string]any{"message": "schema"})
		return ""
	}
	// Validated as the proxy validates (GitHub's looser reading of overlapping fields).
	doc, errs := ghscope.LoadQuery(sch, query)
	if len(errs) > 0 {
		writeJSON(w, 200, map[string]any{"errors": []any{map[string]any{"message": errs[0].Message}}})
		return "invalid"
	}
	var op *ast.OperationDefinition
	if opName != "" {
		op = doc.Operations.ForName(opName)
	} else if len(doc.Operations) == 1 {
		op = doc.Operations[0]
	}
	if op == nil {
		writeJSON(w, 200, map[string]any{"errors": []any{map[string]any{"message": "operation not found"}}})
		return "invalid"
	}
	coerced, verr := validator.VariableValues(sch, op, vars)
	if verr != nil {
		writeJSON(w, 200, map[string]any{"errors": []any{map[string]any{"message": verr.Error()}}})
		return "invalid"
	}
	e := &executor{f: f, sch: sch, vars: coerced, tok: tok}
	root := &object{typ: "Query"}
	if op.Operation == ast.Mutation {
		root.typ = "Mutation"
	}
	f.mu.Lock()
	data := e.selection(op.SelectionSet, root)
	f.mu.Unlock()
	out := map[string]any{"data": data}
	if len(e.errs) > 0 {
		errs := []any{}
		for _, m := range e.errs {
			errs = append(errs, map[string]any{"message": m})
		}
		out["errors"] = errs
	}
	writeJSON(w, 200, out)
	name := op.Name
	if name == "" {
		name = "anonymous"
	}
	if name == "AqmasNodes" {
		name = "nodes"
	}
	return name
}

// implements reports whether a concrete type is (or implements, or belongs to) cond.
func (e *executor) implements(typ, cond string) bool {
	if cond == "" || cond == typ {
		return true
	}
	for _, p := range e.sch.PossibleTypes[cond] {
		if p.Name == typ {
			return true
		}
	}
	return false
}

func (e *executor) selection(sel ast.SelectionSet, o *object) map[string]any {
	out := map[string]any{}
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			key := x.Alias
			if key == "" {
				key = x.Name
			}
			out[key] = e.field(x, o)
		case *ast.InlineFragment:
			if e.implements(o.typ, x.TypeCondition) {
				for k, v := range e.selection(x.SelectionSet, o) {
					out[k] = v
				}
			}
		case *ast.FragmentSpread:
			if x.Definition != nil && e.implements(o.typ, x.Definition.TypeCondition) {
				for k, v := range e.selection(x.Definition.SelectionSet, o) {
					out[k] = v
				}
			}
		}
	}
	return out
}

func (e *executor) repoObj(key string) *object {
	r := e.f.repos[key]
	if r == nil {
		return nil
	}
	full := r.Owner + "/" + r.Name
	return &object{typ: "Repository", id: "R_" + strconv.FormatInt(r.ID, 10), repo: key, data: map[string]any{
		"name": r.Name, "nameWithOwner": full, "url": "https://github.com/" + full, "hasIssuesEnabled": true,
		"isPrivate": true, "viewerPermission": "ADMIN", "databaseId": r.ID}}
}

func (e *executor) nodeObj(id string) *object {
	n, ok := e.f.nodes[id]
	if !ok {
		return nil
	}
	if n.Type == "Repository" {
		return e.repoObj(n.Repository)
	}
	o := &object{typ: n.Type, id: id, repo: n.Repository, login: n.Login, data: map[string]any{}}
	if d, ok := e.f.nodeData[id]; ok {
		o.data = d
	}
	if n.Login != "" {
		o.data["login"] = n.Login
	}
	return o
}

// field answers one field of o.
func (e *executor) field(x *ast.Field, o *object) any {
	if x.Name == "__typename" {
		return o.typ
	}
	if x.Definition == nil {
		return nil
	}
	args := x.ArgumentMap(e.vars)
	t := x.Definition.Type
	switch o.typ + "." + x.Name {
	case "Query.repository":
		owner, _ := args["owner"].(string)
		name, _ := args["name"].(string)
		return e.objOrNil(e.repoObj(strings.ToLower(owner+"/"+name)), x)
	case "Query.__type":
		// Type introspection, as gh's feature detection asks it, answered from the schema.
		name, _ := args["name"].(string)
		return e.introType(x.SelectionSet, e.sch.Types[name])
	case "Query.viewer":
		return e.selection(x.SelectionSet, &object{typ: "User", id: "U_viewer", login: e.tok.Login, data: map[string]any{"login": e.tok.Login, "name": e.tok.Login}})
	case "Query.node":
		id, _ := args["id"].(string)
		return e.objOrNil(e.nodeObj(id), x)
	case "Query.nodes":
		ids, _ := args["ids"].([]any)
		out := []any{}
		for _, v := range ids {
			id, _ := v.(string)
			out = append(out, e.objOrNil(e.nodeObj(id), x))
		}
		return out
	case "Repository.labels":
		return e.conn(x, o, "Label", e.f.labels[o.repo])
	case "Repository.milestones":
		return e.conn(x, o, "Milestone", e.f.milestones[o.repo])
	case "Repository.issues":
		return e.conn(x, o, "Issue", e.f.issues[o.repo])
	case "Repository.pullRequests":
		head, _ := args["headRefName"].(string)
		var items []map[string]any
		for _, p := range e.f.pulls[o.repo] {
			if head == "" || p["headRefName"] == head {
				items = append(items, p)
			}
		}
		return e.conn(x, o, "PullRequest", items)
	case "Repository.pullRequest", "Repository.issue", "Repository.issueOrPullRequest":
		// By number, as gh's edit and comment commands look them up.
		num := fmt.Sprint(args["number"])
		for typ, items := range map[string][]map[string]any{"PullRequest": e.f.pulls[o.repo], "Issue": e.f.issues[o.repo]} {
			if x.Name == "pullRequest" && typ != "PullRequest" || x.Name == "issue" && typ != "Issue" {
				continue
			}
			for _, it := range items {
				if fmt.Sprint(it["number"]) == num {
					id, _ := it["id"].(string)
					return e.selection(x.SelectionSet, &object{typ: typ, id: id, repo: o.repo, data: it})
				}
			}
		}
		return nil
	case "Repository.defaultBranchRef":
		return e.selection(x.SelectionSet, &object{typ: "Ref", id: "REF_default", repo: o.repo, data: map[string]any{"name": "main", "prefix": "refs/heads/"}})
	case "Repository.owner":
		owner, _, _ := strings.Cut(o.repo, "/")
		return e.selection(x.SelectionSet, &object{typ: "User", id: "U_" + owner, login: owner, data: map[string]any{"login": owner}})
	}
	if o.typ == "Mutation" {
		return e.mutation(x, args)
	}
	if v, ok := o.data[x.Name]; ok {
		if ob, isObj := v.(*object); isObj {
			return e.selection(x.SelectionSet, ob)
		}
		if len(x.SelectionSet) == 0 {
			return v
		}
	}
	if x.Name == "id" && o.id != "" {
		return o.id
	}
	if t.Elem == nil && (o.repo != "" || o.login != "") {
		// An object reached from a node keeps the node's repository or owner: a discussion
		// comment's discussion is in its repository, a project's owner is its login.
		if def := e.sch.Types[t.NamedType]; def != nil && def.Kind != ast.Scalar && def.Kind != ast.Enum {
			if typ := e.concrete(def, o); typ == "Repository" && o.repo != "" {
				return e.objOrNil(e.repoObj(o.repo), x)
			} else if typ != "" && def.Fields.ForName("nodes") == nil && def.Fields.ForName("edges") == nil {
				return e.selection(x.SelectionSet, &object{typ: typ, repo: o.repo, login: o.login, data: map[string]any{"login": o.login}})
			}
		}
	}
	return e.zero(x, t, o)
}

// introFields flattens a selection of an introspection object (fragments included).
func introFields(sel ast.SelectionSet) []*ast.Field {
	var out []*ast.Field
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			out = append(out, x)
		case *ast.InlineFragment:
			out = append(out, introFields(x.SelectionSet)...)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				out = append(out, introFields(x.Definition.SelectionSet)...)
			}
		}
	}
	return out
}

func responseKey(x *ast.Field) string {
	if x.Alias != "" {
		return x.Alias
	}
	return x.Name
}

// introType answers __type(name:) for def (nil: no such type) with the parts the proxy lets
// through that a type's own definition holds: name, kind, description, fields with their
// arguments, enumValues and inputFields. Type references are not modelled and answer null.
func (e *executor) introType(sel ast.SelectionSet, def *ast.Definition) any {
	if def == nil {
		return nil
	}
	out := map[string]any{}
	for _, x := range introFields(sel) {
		deprecated, _ := x.ArgumentMap(e.vars)["includeDeprecated"].(bool)
		var v any
		switch x.Name {
		case "__typename":
			v = "__Type"
		case "name":
			v = def.Name
		case "kind":
			v = string(def.Kind)
		case "description":
			v = def.Description
		case "fields":
			if def.Kind == ast.Object || def.Kind == ast.Interface {
				list := []any{}
				for _, fd := range def.Fields {
					if strings.HasPrefix(fd.Name, "__") || fd.Directives.ForName("deprecated") != nil && !deprecated {
						continue
					}
					list = append(list, introMember(x.SelectionSet, "__Field", fd.Name, fd.Description, fd.Directives, fd.Arguments))
				}
				v = list
			}
		case "inputFields":
			if def.Kind == ast.InputObject {
				list := []any{}
				for _, fd := range def.Fields {
					list = append(list, introMember(x.SelectionSet, "__InputValue", fd.Name, fd.Description, fd.Directives, nil))
				}
				v = list
			}
		case "enumValues":
			if def.Kind == ast.Enum {
				list := []any{}
				for _, ev := range def.EnumValues {
					if ev.Directives.ForName("deprecated") != nil && !deprecated {
						continue
					}
					list = append(list, introMember(x.SelectionSet, "__EnumValue", ev.Name, ev.Description, ev.Directives, nil))
				}
				v = list
			}
		}
		out[responseKey(x)] = v
	}
	return out
}

// introMember answers one field, argument, input field or enum value of a type.
func introMember(sel ast.SelectionSet, typ, name, description string, dirs ast.DirectiveList, args ast.ArgumentDefinitionList) map[string]any {
	out := map[string]any{}
	for _, x := range introFields(sel) {
		var v any
		switch x.Name {
		case "__typename":
			v = typ
		case "name":
			v = name
		case "description":
			v = description
		case "isDeprecated":
			v = dirs.ForName("deprecated") != nil
		case "args":
			list := []any{}
			for _, a := range args {
				list = append(list, introMember(x.SelectionSet, "__InputValue", a.Name, a.Description, a.Directives, nil))
			}
			v = list
		}
		out[responseKey(x)] = v
	}
	return out
}

// concrete picks the type an object of def's type takes for an object carrying a repository
// (Repository where it can be one) or an owner's login (Organization or User).
func (e *executor) concrete(def *ast.Definition, o *object) string {
	if def.Kind == ast.Object {
		if o.repo == "" && def.Name != "User" && def.Name != "Organization" {
			return ""
		}
		return def.Name
	}
	can := map[string]bool{}
	for _, p := range e.sch.PossibleTypes[def.Name] {
		can[p.Name] = true
	}
	switch {
	case o.repo != "" && can["Repository"]:
		return "Repository"
	case o.login != "" && can["Organization"]:
		return "Organization"
	case o.login != "" && can["User"]:
		return "User"
	}
	return ""
}

func (e *executor) objOrNil(o *object, x *ast.Field) any {
	if o == nil {
		return nil
	}
	return e.selection(x.SelectionSet, o)
}

// conn answers a connection field with items of type typ.
func (e *executor) conn(x *ast.Field, parent *object, typ string, items []map[string]any) any {
	conn := &object{typ: x.Definition.Type.Name(), repo: parent.repo, data: map[string]any{"totalCount": len(items)}}
	out := map[string]any{}
	for _, s := range x.SelectionSet {
		f, ok := s.(*ast.Field)
		if !ok {
			continue
		}
		key := f.Alias
		if key == "" {
			key = f.Name
		}
		switch f.Name {
		case "nodes":
			l := []any{}
			for _, it := range items {
				id, _ := it["id"].(string)
				l = append(l, e.selection(f.SelectionSet, &object{typ: typ, id: id, repo: parent.repo, data: it}))
			}
			out[key] = l
		case "edges":
			l := []any{}
			for _, it := range items {
				id, _ := it["id"].(string)
				node := &object{typ: typ, id: id, repo: parent.repo, data: it}
				edge := map[string]any{}
				for _, es := range f.SelectionSet {
					ef, ok := es.(*ast.Field)
					if !ok {
						continue
					}
					k := ef.Alias
					if k == "" {
						k = ef.Name
					}
					if ef.Name == "node" {
						edge[k] = e.selection(ef.SelectionSet, node)
					} else {
						edge[k] = e.field(ef, &object{typ: ef.ObjectDefinition.Name})
					}
				}
				l = append(l, edge)
			}
			out[key] = l
		default:
			out[key] = e.field(f, conn)
		}
	}
	return out
}

// zero is a well-formed value of a type the model does not fill: null where nullable (except
// connections, which are empty), empty lists, zero scalars.
func (e *executor) zero(x *ast.Field, t *ast.Type, o *object) any {
	if t.Elem != nil {
		return []any{}
	}
	def := e.sch.Types[t.NamedType]
	if def == nil {
		return nil
	}
	switch def.Kind {
	case ast.Scalar:
		if !t.NonNull {
			return nil
		}
		switch t.NamedType {
		case "Int", "Float":
			return 0
		case "Boolean":
			return false
		case "ID":
			return "X_0"
		case "DateTime":
			return "2026-01-01T00:00:00Z"
		case "GitObjectID":
			return strings.Repeat("0", 40)
		case "URI":
			return "https://github.com/"
		}
		return ""
	case ast.Enum:
		if !t.NonNull || len(def.EnumValues) == 0 {
			return nil
		}
		return def.EnumValues[0].Name
	case ast.Object:
		isConn := def.Fields.ForName("nodes") != nil || def.Fields.ForName("edges") != nil || def.Name == "PageInfo"
		if !t.NonNull && !isConn {
			return nil
		}
		return e.selection(x.SelectionSet, &object{typ: def.Name, repo: o.repo, login: o.login, data: map[string]any{}})
	}
	return nil
}

func inputOf(args map[string]any) map[string]any {
	in, _ := args["input"].(map[string]any)
	if in == nil {
		in = map[string]any{}
	}
	return in
}

// mutation runs the mutations gh's issue and pull request flows use; others answer their
// payload type's zero value.
func (e *executor) mutation(x *ast.Field, args map[string]any) any {
	in := inputOf(args)
	payload := &object{typ: x.Definition.Type.Name(), data: map[string]any{"clientMutationId": in["clientMutationId"]}}
	repoOf := func(id string) string {
		n, ok := e.f.nodes[id]
		if !ok {
			return ""
		}
		return n.Repository
	}
	switch x.Name {
	case "createIssue":
		repo := repoOf(str(in["repositoryId"]))
		if repo == "" {
			e.errs = append(e.errs, "Could not resolve to a node with the global id")
			return nil
		}
		it := e.f.newItem(repo, "Issue", str(in["title"]), str(in["body"]))
		it["labelIds"] = in["labelIds"]
		it["milestoneId"] = in["milestoneId"]
		return e.selection(x.SelectionSet, payloadWith(payload, "issue", &object{typ: "Issue", id: it["id"].(string), repo: repo, data: it}))
	case "createPullRequest":
		repo := repoOf(str(in["repositoryId"]))
		if repo == "" {
			e.errs = append(e.errs, "Could not resolve to a node with the global id")
			return nil
		}
		it := e.f.newItem(repo, "PullRequest", str(in["title"]), str(in["body"]))
		it["headRefName"], it["baseRefName"] = str(in["headRefName"]), str(in["baseRefName"])
		return e.selection(x.SelectionSet, payloadWith(payload, "pullRequest", &object{typ: "PullRequest", id: it["id"].(string), repo: repo, data: it}))
	case "updatePullRequest":
		id := str(in["pullRequestId"])
		if d, ok := e.f.nodeData[id]; ok {
			for _, k := range []string{"milestoneId", "labelIds", "assigneeIds", "title", "body"} {
				if v, ok := in[k]; ok {
					d[k] = v
				}
			}
			return e.selection(x.SelectionSet, payloadWith(payload, "pullRequest", &object{typ: "PullRequest", id: id, repo: repoOf(id), data: d}))
		}
		e.errs = append(e.errs, "Could not resolve to a node with the global id")
		return nil
	case "updateIssue":
		id := str(in["id"])
		if d, ok := e.f.nodeData[id]; ok && e.f.nodes[id].Type == "Issue" {
			for _, k := range []string{"milestoneId", "labelIds", "assigneeIds", "title", "body"} {
				if v, ok := in[k]; ok {
					d[k] = v
				}
			}
			return e.selection(x.SelectionSet, payloadWith(payload, "issue", &object{typ: "Issue", id: id, repo: repoOf(id), data: d}))
		}
		e.errs = append(e.errs, "Could not resolve to a node with the global id")
		return nil
	case "addComment":
		subject := str(in["subjectId"])
		n, ok := e.f.nodes[subject]
		if !ok || n.Type != "Issue" && n.Type != "PullRequest" {
			e.errs = append(e.errs, "Could not resolve to a node with the global id")
			return nil
		}
		num := len(e.f.comments[n.Repository]) + 1
		id := fmt.Sprintf("IC_%s_%d", subject, num)
		c := map[string]any{"id": id, "subjectId": subject, "body": str(in["body"]), "url": str(e.f.nodeData[subject]["url"]) + "#issuecomment-" + strconv.Itoa(num)}
		e.f.comments[n.Repository] = append(e.f.comments[n.Repository], c)
		e.f.nodes[id] = Node{Type: "IssueComment", Repository: n.Repository}
		e.f.nodeData[id] = c
		edge := &object{typ: "IssueCommentEdge", repo: n.Repository, data: map[string]any{"node": &object{typ: "IssueComment", id: id, repo: n.Repository, data: c}}}
		return e.selection(x.SelectionSet, payloadWith(payload, "commentEdge", edge))
	case "deleteRef":
		id := str(in["refId"])
		n, ok := e.f.nodes[id]
		if !ok || n.Type != "Ref" {
			e.errs = append(e.errs, "Could not resolve to a node with the global id")
			return nil
		}
		if name, _ := e.f.nodeData[id]["name"].(string); name != "" && e.f.o.GitRoot != "" {
			_, _ = exec.Command("git", "-C", filepath.Join(e.f.o.GitRoot, n.Repository+".git"), "update-ref", "-d", name).CombinedOutput()
		}
		delete(e.f.nodes, id)
		e.f.deleted = append(e.f.deleted, id)
	}
	return e.selection(x.SelectionSet, payload)
}

func payloadWith(p *object, field string, o *object) *object {
	p.data[field] = o
	return p
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// newItem files an issue or pull request in repo and registers its node. Caller holds mu.
func (f *Fake) newItem(repo, typ, title, body string) map[string]any {
	r := f.repos[repo]
	n := len(f.issues[repo]) + len(f.pulls[repo]) + 1
	prefix, path := "I_", "/issues/"
	if typ == "PullRequest" {
		prefix, path = "PR_", "/pull/"
	}
	id := fmt.Sprintf("%s%d_%d", prefix, r.ID, n)
	it := map[string]any{"id": id, "number": n, "title": title, "body": body, "state": "OPEN",
		"url": "https://github.com/" + r.Owner + "/" + r.Name + path + strconv.Itoa(n)}
	if typ == "PullRequest" {
		f.pulls[repo] = append(f.pulls[repo], it)
	} else {
		f.issues[repo] = append(f.issues[repo], it)
	}
	f.nodes[id] = Node{Type: typ, Repository: repo}
	f.nodeData[id] = it
	return it
}

// AddLabel seeds a label (name) with node ID id in repo (owner/name).
func (f *Fake) AddLabel(repo, name, id string) {
	f.addItem(repo, "Label", id, map[string]any{"id": id, "name": name, "color": "d73a4a", "description": ""}, &f.labels)
}

// AddMilestone seeds a milestone (title) with node ID id in repo.
func (f *Fake) AddMilestone(repo, title, id string) {
	f.mu.Lock()
	n := len(f.milestones[strings.ToLower(repo)]) + 1
	f.mu.Unlock()
	f.addItem(repo, "Milestone", id, map[string]any{"id": id, "title": title, "number": n, "state": "OPEN"}, &f.milestones)
}

// AddRef seeds a ref node (for example refs/heads/fix-42) with node ID id in repo; deleteRef on
// it deletes the branch in the bare repository.
func (f *Fake) AddRef(repo, ref, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.ToLower(repo)
	name := strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/tags/")
	f.nodes[id] = Node{Type: "Ref", Repository: key}
	f.nodeData[id] = map[string]any{"id": id, "name": ref, "prefix": strings.TrimSuffix(ref, name)}
}

func (f *Fake) addItem(repo, typ, id string, it map[string]any, into *map[string][]map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.ToLower(repo)
	(*into)[key] = append((*into)[key], it)
	f.nodes[id] = Node{Type: typ, Repository: key}
	f.nodeData[id] = it
}

// Issues lists the issues of repo as the model holds them (title, body, labelIds, ...).
func (f *Fake) Issues(repo string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.issues[strings.ToLower(repo)])
}

// Pulls lists the pull requests of repo.
func (f *Fake) Pulls(repo string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.pulls[strings.ToLower(repo)])
}

// Comments lists the comments added to repo's issues and pull requests (subjectId, body).
func (f *Fake) Comments(repo string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.comments[strings.ToLower(repo)])
}

// DeletedRefs lists the ref node IDs deleted with deleteRef.
func (f *Fake) DeletedRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.deleted)
}
