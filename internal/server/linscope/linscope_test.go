package linscope

import (
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

func body(t *testing.T, query string, vars map[string]any, op string) []byte {
	t.Helper()
	m := map[string]any{"query": query}
	if vars != nil {
		m["variables"] = vars
	}
	if op != "" {
		m["operationName"] = op
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func classify(t *testing.T, query string, vars map[string]any) (Need, error) {
	t.Helper()
	return Classify(body(t, query, vars, ""))
}

// TestEveryRootFieldClassified: every root field of Query and Mutation in the embedded schema
// has exactly one rule or reason, and no table names a field the schema lacks.
func TestEveryRootFieldClassified(t *testing.T) {
	sch, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	if sch.Subscription == nil || sch.Query == nil || sch.Mutation == nil {
		t.Fatal("schema roots")
	}
	check := func(kind string, def *ast.Definition, rules map[string]rule) {
		seen := map[string]bool{}
		var missing []string
		for _, f := range def.Fields {
			seen[f.Name] = true
			_, inRules := rules[f.Name]
			_, inRefused := refusedRoots[kind+"."+f.Name]
			switch {
			case inRules && inRefused:
				t.Errorf("%s.%s is both allowed and refused", kind, f.Name)
			case !inRules && !inRefused:
				missing = append(missing, f.Name)
			}
		}
		if len(missing) > 0 {
			t.Errorf("%s root fields without a rule or a reason: %s", kind, strings.Join(missing, " "))
		}
		for n := range rules {
			if !seen[n] {
				t.Errorf("%s rule for %s, which the schema lacks", kind, n)
			}
		}
		for k := range refusedRoots {
			if strings.HasPrefix(k, kind+".") && !seen[strings.TrimPrefix(k, kind+".")] {
				t.Errorf("refusal for %s, which the schema lacks", k)
			}
		}
	}
	check("Q", sch.Query, queryRules)
	check("M", sch.Mutation, mutationRules)
	for n, x := range mutationRules {
		if linaccess.LevelRank(x.level) < linaccess.LevelRank(linaccess.LevelComment) {
			t.Errorf("mutation %s below comment", n)
		}
		for _, c := range x.caps {
			if _, ok := linaccess.Lookup(c); !ok {
				t.Errorf("mutation %s: unknown capability %s", n, c)
			}
		}
	}
	for n, x := range queryRules {
		if x.level != linaccess.LevelRead || x.check != nil {
			t.Errorf("query %s: a read needs level read and no check", n)
		}
	}
}

// TestAllowedMutationsReturnReachableTypes: no allowed root field returns a type that is never
// proxied (which would make it unusable and hide a classification mistake).
func TestAllowedRootsReachable(t *testing.T) {
	sch, _ := Schema()
	for _, pair := range []struct {
		def   *ast.Definition
		rules map[string]rule
	}{{sch.Query, queryRules}, {sch.Mutation, mutationRules}} {
		for _, f := range pair.def.Fields {
			if _, ok := pair.rules[f.Name]; !ok {
				continue
			}
			if why := neverType(f.Type.Name()); why != "" {
				t.Errorf("%s returns %s, which is never proxied (%s)", f.Name, f.Type.Name(), why)
			}
		}
	}
}

// urlish input fields of the allowed mutations: each is a link Linear shows (allowed as is) or
// refused by the mutation's check. A refreshed schema that adds one fails here until it is
// reviewed.
func TestMutationURLInputsReviewed(t *testing.T) {
	sch, _ := Schema()
	// Links Linear only shows, or that name Linear's own upload; filters compare, never load.
	links := map[string]bool{
		"AttachmentCreateInput.url":                      true,
		"EntityExternalLinkCreateInput.url":              true,
		"EntityExternalLinkUpdateInput.url":              true,
		"TimeScheduleCreateInput.externalUrl":            true,
		"TimeScheduleUpdateInput.externalUrl":            true,
		"Mutation.fileUploadDangerouslyDelete(assetUrl)": true,
	}
	checked := func(x string) bool {
		_, f, _ := strings.Cut(x, ".")
		return loadedURLFields[f]
	}
	var found []string
	var visit func(typ string, seen map[string]bool)
	visit = func(typ string, seen map[string]bool) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		d := sch.Types[typ]
		if d == nil || d.Kind != ast.InputObject {
			return
		}
		for _, f := range d.Fields {
			if strings.HasSuffix(strings.ToLower(f.Name), "url") && !strings.HasSuffix(typ, "Filter") {
				found = append(found, typ+"."+f.Name)
			}
			visit(f.Type.Name(), seen)
		}
	}
	for _, f := range sch.Mutation.Fields {
		if _, ok := mutationRules[f.Name]; !ok {
			continue
		}
		for _, a := range f.Arguments {
			if strings.HasSuffix(strings.ToLower(a.Name), "url") {
				found = append(found, "Mutation."+f.Name+"("+a.Name+")")
			}
			visit(a.Type.Name(), map[string]bool{})
		}
	}
	sort.Strings(found)
	found = slices.Compact(found)
	for _, x := range found {
		if !links[x] && !checked(x) {
			t.Errorf("URL input %s of an allowed mutation is not reviewed (a link Linear shows, or refused by a check)", x)
		}
	}
}

func wantNeed(t *testing.T, name, query string, vars map[string]any, level string, caps ...string) Need {
	t.Helper()
	n, err := classify(t, query, vars)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if caps == nil {
		caps = []string{}
	}
	if n.Level != level || !slices.Equal(linaccess.SortedSet(n.Caps), linaccess.SortedSet(caps)) {
		t.Fatalf("%s: need %s %v, want %s %v", name, n.Level, n.Caps, level, caps)
	}
	return n
}

func wantRefused(t *testing.T, name, query string, vars map[string]any, substr string) {
	t.Helper()
	_, err := classify(t, query, vars)
	var rf *Refusal
	if !errors.As(err, &rf) {
		t.Fatalf("%s: want a refusal, got %v", name, err)
	}
	if !strings.Contains(rf.Message, substr) {
		t.Fatalf("%s: refusal %q does not say %q", name, rf.Message, substr)
	}
}

func TestReads(t *testing.T) {
	n := wantNeed(t, "viewer", `query Me { viewer { id name email } organization { id name urlKey } teams { nodes { id key name } } }`, nil, "read")
	if n.Write || !strings.HasPrefix(n.Operation, "query Me: viewer,organization,teams") {
		t.Fatalf("viewer: %+v", n)
	}
	wantNeed(t, "issue", `query($id:String!){ issue(id:$id){ id identifier title description state{name} assignee{name} labels{nodes{name}} comments{nodes{body user{name}}} } }`, map[string]any{"id": "ENG-1"}, "read")
	wantNeed(t, "issues filter", `query { issues(first: 20, filter:{team:{key:{eq:"ENG"}}}) { nodes { id identifier title } pageInfo { hasNextPage endCursor } } }`, nil, "read")
	wantNeed(t, "search", `query { searchIssues(term:"bug", first:10) { nodes { id title } } }`, nil, "read")
	wantNeed(t, "projects", `query { projects { nodes { id name teams { nodes { key } } } } }`, nil, "read")
	wantNeed(t, "rate limit", `{ rateLimitStatus { kind } }`, nil, "read")
	// The account and initiatives, at the root or nested.
	wantNeed(t, "notifications", `query { notifications(first:10) { nodes { id type } } }`, nil, "read", "account")
	wantNeed(t, "favorites", `query { favorites { nodes { id } } }`, nil, "read", "account")
	wantNeed(t, "user settings", `query { userSettings { id } }`, nil, "read", "account")
	wantNeed(t, "custom views", `query { customViews { nodes { id name } } }`, nil, "read", "account")
	wantNeed(t, "drafts nested", `query { viewer { drafts { nodes { id } } } }`, nil, "read", "account")
	wantNeed(t, "initiatives", `query { initiatives { nodes { id name } } }`, nil, "read", "initiatives")
	wantNeed(t, "initiatives nested", `query { project(id:"p") { id initiatives { nodes { id name } } } }`, nil, "read", "initiatives")
	wantNeed(t, "intake", `query { emailIntakeAddresses { nodes { id } } }`, nil, "read", "team-admin")
	// __typename is free anywhere.
	wantNeed(t, "typename", `query { __typename viewer { __typename id } }`, nil, "read")
}

func TestReadRefusals(t *testing.T) {
	wantRefused(t, "introspection", `query { __schema { types { name } } }`, nil, "introspection")
	wantRefused(t, "__type", `query { __type(name:"Issue") { name } }`, nil, "introspection")
	wantRefused(t, "webhooks", `query { webhooks { nodes { id url } } }`, nil, "webhooks")
	wantRefused(t, "audit", `query { auditEntries { nodes { id } } }`, nil, "audit")
	wantRefused(t, "integrations", `query { integrations { nodes { id } } }`, nil, "integrations")
	wantRefused(t, "nested integrations", `query { organization { integrations { nodes { id service } } } }`, nil, "integrations")
	wantRefused(t, "nested webhooks", `query { team(id:"t") { webhooks { nodes { id } } } }`, nil, "webhooks")
	wantRefused(t, "nested integration settings", `query { team(id:"t") { integrationsSettings { id } } }`, nil, "integrations")
	wantRefused(t, "subscription", `query { organization { subscription { id } } }`, nil, "workspace administration")
	wantRefused(t, "invite hash", `query { viewer { inviteHash } }`, nil, "invite links")
	wantRefused(t, "team invite hash", `query { teams { nodes { inviteHash } } }`, nil, "invite links")
	wantRefused(t, "calendar", `query { viewer { calendarHash } }`, nil, "calendar")
	wantRefused(t, "auth settings", `query { organization { authSettings } }`, nil, "workspace administration")
	wantRefused(t, "invites", `query { organizationInvites { nodes { id } } }`, nil, "workspace administration")
	wantRefused(t, "sessions", `query { authenticationSessions { id } }`, nil, "sessions")
	wantRefused(t, "oauth apps", `query { oauthApplications { id } }`, nil, "OAuth")
	wantRefused(t, "customers", `query { customers { nodes { id } } }`, nil, "not offered")
	wantRefused(t, "nested customers", `query { issue(id:"x") { needs { nodes { id } } } }`, nil, "not offered")
	wantRefused(t, "import check fetches", `query { issueImportCheckCSV(csvUrl:"https://x", service:"jira") { success } }`, nil, "imports")
	// Through an inline fragment on a union/interface member.
	wantRefused(t, "via fragment", `query { viewer { ... on User { inviteHash } } }`, nil, "invite links")
}

func TestMutations(t *testing.T) {
	comment := `mutation($input: CommentCreateInput!){ commentCreate(input:$input){ success comment { id body } } }`
	n := wantNeed(t, "comment", comment, map[string]any{"input": map[string]any{"issueId": "ENG-1", "body": "hi"}}, "comment")
	if !n.Write || n.Mutations != 1 || n.Operation != "mutation (anonymous): commentCreate" {
		t.Fatalf("comment need: %+v", n)
	}
	wantNeed(t, "reaction", `mutation { reactionCreate(input:{emoji:"+1", issueId:"x"}) { success } }`, nil, "comment")
	wantNeed(t, "comment update", `mutation { commentUpdate(id:"c", input:{body:"x"}) { success } }`, nil, "comment")
	wantNeed(t, "comment delete", `mutation { commentDelete(id:"c") { success } }`, nil, "comment", "delete")
	wantNeed(t, "issue create", `mutation { issueCreate(input:{teamId:"t", title:"x"}) { success issue { id identifier url } } }`, nil, "write")
	wantNeed(t, "issue update", `mutation { issueUpdate(id:"ENG-1", input:{stateId:"s", priority:2}) { success } }`, nil, "write")
	wantNeed(t, "issue move", `mutation { issueUpdate(id:"ENG-1", input:{teamId:"t2"}) { success } }`, nil, "write", "move")
	wantNeed(t, "issue move by variable", `mutation($i: IssueUpdateInput!) { issueUpdate(id:"ENG-1", input:$i) { success } }`, map[string]any{"i": map[string]any{"teamId": "t2"}}, "write", "move")
	wantNeed(t, "issue update null team", `mutation($i: IssueUpdateInput!) { issueUpdate(id:"ENG-1", input:$i) { success } }`, map[string]any{"i": map[string]any{"title": "x", "teamId": nil}}, "write")
	wantNeed(t, "relation", `mutation { issueRelationCreate(input:{issueId:"a", relatedIssueId:"b", type:blocks}) { success } }`, nil, "write")
	wantNeed(t, "attachment link", `mutation { attachmentCreate(input:{issueId:"a", url:"https://example.com/x", title:"x"}) { success } }`, nil, "write")
	wantNeed(t, "project update post", `mutation { projectUpdateCreate(input:{projectId:"p", body:"on track"}) { success } }`, nil, "write")
	wantNeed(t, "issue archive", `mutation { issueArchive(id:"x") { success } }`, nil, "write", "delete")
	wantNeed(t, "issue delete", `mutation { issueDelete(id:"x") { success } }`, nil, "write", "delete")
	wantNeed(t, "file upload", `mutation { fileUpload(contentType:"image/png", filename:"a.png", size:10) { success uploadFile { uploadUrl assetUrl headers { key value } } } }`, nil, "write", "files")
	wantNeed(t, "project create", `mutation { projectCreate(input:{name:"x", teamIds:["t"]}) { success } }`, nil, "write", "projects")
	wantNeed(t, "document create", `mutation { documentCreate(input:{title:"x", projectId:"p"}) { success } }`, nil, "write", "projects")
	wantNeed(t, "milestone", `mutation { projectMilestoneCreate(input:{name:"m", projectId:"p"}) { success } }`, nil, "write", "projects")
	wantNeed(t, "cycle", `mutation { cycleUpdate(id:"c", input:{name:"x"}) { success } }`, nil, "write", "cycles")
	wantNeed(t, "label", `mutation { issueLabelCreate(input:{name:"x", teamId:"t"}) { success } }`, nil, "write", "labels")
	wantNeed(t, "workflow state", `mutation { workflowStateCreate(input:{name:"x", teamId:"t", type:"started", color:"#fff"}) { success } }`, nil, "write", "labels")
	wantNeed(t, "team", `mutation { teamUpdate(id:"t", input:{name:"x"}) { success } }`, nil, "write", "team-admin")
	wantNeed(t, "template", `mutation { templateCreate(input:{name:"x", type:"issue", templateData:{}}) { success } }`, nil, "write", "team-admin")
	wantNeed(t, "issue share", `mutation { issueShare(id:"x", userId:"u") { success } }`, nil, "write", "team-admin")
	wantNeed(t, "initiative", `mutation { initiativeCreate(input:{name:"x"}) { success } }`, nil, "write", "initiatives")
	wantNeed(t, "notification read", `mutation { notificationMarkReadAll(input:{issueId:"x"}, readAt:"2026-01-01T00:00:00Z") { success } }`, nil, "write", "account")
	wantNeed(t, "two mutations", `mutation { a: issueAddLabel(id:"x", labelId:"l") { success } b: commentDelete(id:"c") { success } }`, nil, "write", "delete")
	// Input fields that turn an ordinary edit into something a capability covers, wherever
	// they appear and however they are passed.
	wantNeed(t, "trash an archived issue", `mutation { issueUpdate(id:"x", input:{trashed:true}) { success } }`, nil, "write", "delete")
	wantNeed(t, "untrash by variable", `mutation($i: IssueUpdateInput!) { issueUpdate(id:"x", input:$i) { success } }`, map[string]any{"i": map[string]any{"trashed": nil}}, "write", "delete")
	wantNeed(t, "batch trash", `mutation { issueBatchUpdate(ids:["a"], input:{trashed:true}) { success } }`, nil, "write", "delete")
	wantNeed(t, "trash a document", `mutation { documentUpdate(id:"x", input:{trashed:true}) { success } }`, nil, "write", "delete", "projects")
	wantNeed(t, "trash flag of a project", `mutation { projectUpdate(id:"x", input:{trashed:true}) { success } }`, nil, "write", "delete", "projects")
	wantNeed(t, "inherit shared access", `mutation { issueUpdate(id:"x", input:{inheritsSharedAccess:true}) { success } }`, nil, "write", "team-admin")
	wantNeed(t, "comment on an initiative", `mutation { commentCreate(input:{initiativeId:"i", body:"x"}) { success } }`, nil, "comment", "initiatives")
	wantNeed(t, "react to an initiative update", `mutation { reactionCreate(input:{emoji:"+1", initiativeUpdateId:"u"}) { success } }`, nil, "comment", "initiatives")
	wantNeed(t, "document of an initiative", `mutation { documentCreate(input:{title:"x", initiativeId:"i"}) { success } }`, nil, "write", "initiatives", "projects")
	wantNeed(t, "remove the delegate", `mutation { issueUpdate(id:"x", input:{delegateId:null}) { success } }`, nil, "write")
	wantNeed(t, "own profile", `mutation { userUpdate(id:"me", input:{statusEmoji:":wave:"}) { success } }`, nil, "write", "account")
	wantNeed(t, "not a synced thread", `mutation { commentCreate(input:{issueId:"x", body:"b", createOnSyncedSlackThread:false}) { success } }`, nil, "comment")
}

func TestMutationRefusals(t *testing.T) {
	wantRefused(t, "webhook", `mutation { webhookCreate(input:{url:"https://x", teamId:"t"}) { success } }`, nil, "webhooks")
	wantRefused(t, "invite", `mutation { organizationInviteCreate(input:{email:"a@example.invalid"}) { success } }`, nil, "workspace administration")
	wantRefused(t, "org update", `mutation { organizationUpdate(input:{name:"x"}) { success } }`, nil, "workspace administration")
	wantRefused(t, "oauth", `mutation { oauthApplicationCreate(input:{name:"x"}) { success } }`, nil, "OAuth")
	wantRefused(t, "integration", `mutation { integrationDelete(id:"x") { success } }`, nil, "integrations")
	wantRefused(t, "image from url", `mutation { imageUploadFromUrl(url:"https://x") { success } }`, nil, "fetch a URL")
	wantRefused(t, "link url", `mutation { attachmentLinkURL(issueId:"x", url:"https://x") { success } }`, nil, "fetch")
	wantRefused(t, "icon url", `mutation { attachmentCreate(input:{issueId:"a", url:"https://x", title:"x", iconUrl:"https://x/i.png"}) { success } }`, nil, "iconUrl")
	wantRefused(t, "avatar", `mutation { userUpdate(id:"me", input:{avatarUrl:"https://x"}) { success } }`, nil, "avatarUrl")
	wantRefused(t, "export", `mutation { createCsvExportReport { success } }`, nil, "exports")
	wantRefused(t, "logout", `mutation { logoutAllSessions { success } }`, nil, "sessions")
	wantRefused(t, "role", `mutation { userChangeRole(id:"u", role:admin) { success } }`, nil, "workspace administration")
	wantRefused(t, "import", `mutation { importFileUpload(contentType:"text/csv", filename:"a.csv", size:1) { success } }`, nil, "imports")
	wantRefused(t, "other user's profile", `mutation { userUpdate(id:"u-other", input:{name:"x"}) { success } }`, nil, "workspace administration")
	wantRefused(t, "delegate to an agent", `mutation { issueUpdate(id:"x", input:{delegateId:"agent"}) { success } }`, nil, "agent session")
	wantRefused(t, "delegate on create", `mutation($i: IssueCreateInput!) { issueCreate(input:$i) { success } }`, map[string]any{"i": map[string]any{"teamId": "t", "title": "x", "delegateId": "agent"}}, "agent session")
	wantRefused(t, "team security", `mutation { teamUpdate(id:"t", input:{scimManaged:true}) { success } }`, nil, "workspace administration")
	wantRefused(t, "team security settings", `mutation { teamUpdate(id:"t", input:{securitySettings:{}}) { success } }`, nil, "workspace administration")
	wantRefused(t, "project slack", `mutation { projectUpdate(id:"p", input:{slackNewIssue:false}) { success } }`, nil, "integrations")
	wantRefused(t, "project slack channel", `mutation { projectCreate(input:{name:"x", teamIds:["t"]}, slackChannelName:"proj-x") { success } }`, nil, "integrations")
	wantRefused(t, "synced slack thread", `mutation { commentCreate(input:{issueId:"x", body:"b", createOnSyncedSlackThread:true}) { success } }`, nil, "integrations")
	var many strings.Builder
	many.WriteString("mutation {")
	for i := 0; i < 11; i++ {
		many.WriteString(" a" + string(rune('a'+i)) + `: issueAddLabel(id:"x", labelId:"l") { success }`)
	}
	many.WriteString(" }")
	wantRefused(t, "eleven mutations", many.String(), nil, "at most 10")
}

// TestOneValueForAList: GraphQL reads one value given where the schema has a list as the list
// of that value (input coercion). Its fields count like those of a list's item, as a literal
// and through a variable.
func TestOneValueForAList(t *testing.T) {
	const (
		byInput = `mutation($input: IssueBatchCreateInput!) { issueBatchCreate(input:$input) { success } }`
		byList  = `mutation($i: [IssueCreateInput!]!) { issueBatchCreate(input:{issues:$i}) { success } }`
	)
	issue := func(kv ...string) map[string]any {
		m := map[string]any{"teamId": "t", "title": "x"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	input := func(issues any) map[string]any { return map[string]any{"input": map[string]any{"issues": issues}} }

	// One issue and a list of one need the same, and the variables go on as they were sent.
	n := wantNeed(t, "one issue in the input", byInput, input(issue()), "write")
	if !strings.Contains(string(n.Body), `"issues":{`) {
		t.Fatalf("one issue in the input: forwarded as %s", n.Body)
	}
	wantNeed(t, "a list in the input", byInput, input([]any{issue()}), "write")
	wantNeed(t, "one issue as the list", byList, map[string]any{"i": issue()}, "write")
	wantNeed(t, "a list as the list", byList, map[string]any{"i": []any{issue(), issue()}}, "write")
	wantNeed(t, "one literal issue", `mutation { issueBatchCreate(input:{issues:{teamId:"t", title:"x"}}) { success } }`, nil, "write")
	undelegated := issue()
	undelegated["delegateId"] = nil
	wantNeed(t, "one issue with a null delegate", byInput, input(undelegated), "write")

	for _, c := range []struct {
		name  string
		issue map[string]any
		say   string
	}{
		{"delegate", issue("delegateId", "agent"), "agent session"},
		{"icon", issue("createAsUser", "x", "displayIconUrl", "https://example.com/i.png"), "displayIconUrl"},
	} {
		wantRefused(t, c.name+": a list in the input", byInput, input([]any{c.issue}), c.say)
		wantRefused(t, c.name+": one issue in the input", byInput, input(c.issue), c.say)
		wantRefused(t, c.name+": the second of a list", byInput, input([]any{issue(), c.issue}), c.say)
		wantRefused(t, c.name+": a list as the list", byList, map[string]any{"i": []any{c.issue}}, c.say)
		wantRefused(t, c.name+": one issue as the list", byList, map[string]any{"i": c.issue}, c.say)
	}
	wantRefused(t, "delegate: one literal issue", `mutation { issueBatchCreate(input:{issues:{teamId:"t", title:"x", delegateId:"agent"}}) { success } }`, nil, "agent session")
	wantRefused(t, "delegate: a variable in one literal issue", `mutation($d: String) { issueBatchCreate(input:{issues:{teamId:"t", title:"x", delegateId:$d}}) { success } }`, map[string]any{"d": "agent"}, "agent session")
	wantRefused(t, "delegate: one issue in the variable's default", `mutation($input: IssueBatchCreateInput! = {issues:{teamId:"t", title:"x", delegateId:"agent"}}) { issueBatchCreate(input:$input) { success } }`, nil, "agent session")
	wantRefused(t, "icon: one literal issue", `mutation { issueBatchCreate(input:{issues:{teamId:"t", title:"x", createAsUser:"x", displayIconUrl:"https://example.com/i.png"}}) { success } }`, nil, "displayIconUrl")

	// scanArgs refuses a value in a Go type it does not know (gqlargs never hands it one)
	// where it once passed over it.
	for name, v := range map[string]any{
		"a list of another type":    map[string]any{"input": map[string]any{"issues": []map[string]any{{"delegateId": "agent"}}}},
		"an object of another type": map[string]any{"input": map[string]map[string]any{"issue": {"delegateId": "agent"}}},
	} {
		if why := scanArgs(v, 0, map[string]bool{}); why == "" {
			t.Errorf("scanArgs passed over %s", name)
		}
	}
	if why := scanArgs(map[string]any{"a": []any{"s", true, int64(1), 1.5, nil, map[string]any{}}}, 0, map[string]bool{}); why != "" {
		t.Errorf("scanArgs refused plain values: %s", why)
	}

	// Out-of-range numeric literals at custom-scalar positions pass validation and are refused
	// cleanly rather than panicking inside ArgumentMap.
	for name, q := range map[string]string{
		"DateTime int overflow":         `mutation { issueReminder(id:"x", reminderAt: 99999999999999999999999999999) { success } }`,
		"DateTime float overflow":       `mutation { issueReminder(id:"x", reminderAt: 1e500) { success } }`,
		"JSON nested int overflow":      `mutation { fileUpload(contentType:"text/plain", filename:"a.txt", size:1, metaData:{a:[99999999999999999999999999999]}) { success } }`,
		"JSON nested float overflow":    `mutation { fileUpload(contentType:"text/plain", filename:"a.txt", size:1, metaData:{a:1e500}) { success } }`,
		"UUID single-for-list overflow": `mutation { issueBatchUpdate(ids: 99999999999999999999999999999, input:{}) { success } }`,
		"UUID list item overflow":       `mutation { issueBatchUpdate(ids: [99999999999999999999999999999], input:{}) { success } }`,
	} {
		wantRefused(t, name, q, nil, "out of range")
	}
	if _, err := Classify([]byte(`{"query":"mutation($m: JSON) { fileUpload(contentType:\"text/plain\", filename:\"a.txt\", size:1, metaData:$m) { success } }","variables":{"m":{"a":1e500}}}`)); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("JSON variable float overflow: got %v", err)
	}
}

func TestDocumentRefusals(t *testing.T) {
	wantRefused(t, "unknown field", `query { viewer { noSuchField } }`, nil, "noSuchField")
	wantRefused(t, "unknown root", `query { noSuchRoot { id } }`, nil, "noSuchRoot")
	wantRefused(t, "subscription", `subscription { issueUpdated { id } }`, nil, "subscriptions")
	deep := strings.Repeat("parent { ", 21) + "id" + strings.Repeat(" }", 21)
	wantRefused(t, "too deep", `query { issue(id:"x") { `+deep+` } }`, nil, "too deep")
	var alias strings.Builder
	alias.WriteString("query { ")
	for i := 0; i < 13; i++ {
		alias.WriteString(`x: viewer { id } `)
	}
	alias.WriteString("}")
	wantRefused(t, "same name", alias.String(), nil, "response name")
	wantRefused(t, "fragment cycle", `query { viewer { ...A } } fragment A on User { ...B } fragment B on User { ...A }`, nil, "cyclic")
	wantRefused(t, "complexity", `query { issues(first: 250) { nodes { id labels(first: 100) { nodes { id name } } } } }`, nil, "complexity")
	wantRefused(t, "two operations", `query A { viewer { id } } query B { viewer { name } }`, nil, "operationName")
	wantRefused(t, "bad variable", `query($id: String!) { issue(id:$id) { id } }`, map[string]any{"id": 3}, "variables")

	for name, raw := range map[string]string{
		"unknown member": `{"query":"{ viewer { id } }","extensions":{}}`,
		"duplicate key":  `{"query":"{ viewer { id } }","query":"{ viewer { name } }"}`,
		"not an object":  `["{ viewer { id } }"]`,
		"trailing":       `{"query":"{ viewer { id } }"} x`,
		"no query":       `{"variables":{}}`,
		"empty":          ``,
		"op not string":  `{"query":"{ viewer { id } }","operationName":3}`,
		"vars not obj":   `{"query":"{ viewer { id } }","variables":[]}`,
	} {
		_, err := Classify([]byte(raw))
		var rf *Refusal
		if !errors.As(err, &rf) || rf.Status != 400 {
			t.Errorf("%s: want 400, got %v", name, err)
		}
	}
	if _, err := Classify([]byte("{\"query\":\"{ viewer { id } }\xff\"}")); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
	big := `{"query":"{ viewer { id } }` + strings.Repeat(" ", linaccess.MaxQueryBytes) + `"}`
	if _, err := Classify([]byte(big)); err == nil {
		t.Error("an oversized document was accepted")
	}
}

// TestForwardsOnlyTheNamedOperation: the body forwarded is the chosen operation and the
// fragments it uses, its declared variables, and its name; it classifies the same.
func TestForwardsOnlyTheNamedOperation(t *testing.T) {
	q := `query A { viewer { ...U } } mutation B { issueDelete(id:"x") { success } } fragment U on User { id name } fragment Unused on Team { id }`
	n, err := Classify(body(t, q, map[string]any{"extra": 1}, "A"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(n.Body, &out); err != nil {
		t.Fatal(err)
	}
	text, _ := out["query"].(string)
	if out["operationName"] != "A" || out["variables"] != nil || strings.Contains(text, "issueDelete") || strings.Contains(text, "Unused") || !strings.Contains(text, "fragment U on User") {
		t.Fatalf("forwarded: %s", n.Body)
	}
	again, err := Classify(n.Body)
	if err != nil || again.Level != n.Level || string(again.Body) != string(n.Body) {
		t.Fatalf("re-classifying the forwarded body: %v %+v", err, again)
	}
	// The mutation of the same document needs delete.
	m, err := Classify(body(t, q, nil, "B"))
	if err != nil || !slices.Contains(m.Caps, "delete") || !m.Write {
		t.Fatalf("B: %v %+v", err, m)
	}
	// Strings with quotes, newlines and non-ASCII survive the round trip.
	s := `mutation { commentCreate(input:{issueId:"x", body:"line \"one\"\nzwei – drei \\ ü"}) { success } }`
	c, err := classify(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cb map[string]any
	_ = json.Unmarshal(c.Body, &cb)
	if !strings.Contains(cb["query"].(string), `line \"one\"\nzwei – drei \\ ü`) {
		t.Fatalf("string literal changed: %s", cb["query"])
	}
	// Declared variables are kept, numbers as written.
	v, err := classify(t, `query($n: Int) { issues(first: $n) { nodes { id } } }`, map[string]any{"n": 25, "other": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v.Body), `"variables":{"n":25}`) {
		t.Fatalf("variables: %s", v.Body)
	}
}

func TestPoints(t *testing.T) {
	n := wantNeed(t, "points", `query { issues(first: 10) { nodes { id title } } }`, nil, "read")
	// issues: 1 + 10 * (nodes: 1 + 1 * (0.1 + 0.1)) = 13
	if n.Points != 13 {
		t.Fatalf("points %d", n.Points)
	}
	d := wantNeed(t, "default page", `query { teams { nodes { id } } }`, nil, "read")
	if d.Points < 50 {
		t.Fatalf("default page points %d", d.Points)
	}
	// A page size in a variable counts in every numeric form Linear accepts for an Int
	// (250.0 and 2.5e2 are whole JSON numbers), and with first and last both given, the larger.
	nested := `query($n: Int) { issues(first: $n) { nodes { id labels(first: $n) { nodes { id } } } } }`
	for _, raw := range []string{`250`, `250.0`, `2.5e2`, `"250"`} {
		b := []byte(`{"query":` + strconvQuote(nested) + `,"variables":{"n":` + raw + `}}`)
		if _, err := Classify(b); err == nil || !strings.Contains(err.Error(), "complexity") {
			t.Errorf("first: %s: want a complexity refusal, got %v", raw, err)
		}
	}
	both := wantNeed(t, "first and last", `query { issues(first: 250, last: 1) { nodes { id } } }`, nil, "read")
	if both.Points != 276 {
		t.Fatalf("first and last: points %d", both.Points)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
