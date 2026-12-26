package ghscope

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

// refusalFor classifies a call that must be refused with 403 and returns the refusal's text.
func refusalFor(t *testing.T, name string, r Request) string {
	t.Helper()
	r.Header, r.Login, r.Complete = http.Header{}, "owner", true
	_, err := Classify(context.Background(), r, newRes())
	rf, ok := err.(*Refusal)
	if !ok || rf.Status != http.StatusForbidden {
		t.Errorf("%s: want a refusal (403), got %v", name, err)
		return ""
	}
	return rf.Message
}

// A repository's clone token is a GitHub credential: it is refused on a granted repository
// too, however the field is written and however the repository was reached.
func TestCloneTokenRefused(t *testing.T) {
	repo := func(sel string) string { return `{ repository(owner:"acme", name:"web") { ` + sel + ` } }` }
	for name, q := range map[string]string{
		"plain":                       repo(`tempCloneToken`),
		"beside other fields":         repo(`id name tempCloneToken url`),
		"under an alias":              repo(`description: tempCloneToken`),
		"inline fragment":             repo(`... on Repository { tempCloneToken }`),
		"inline fragment, no type":    repo(`... { tempCloneToken }`),
		"nested inline fragments":     repo(`... on Node { ... on Repository { tempCloneToken } }`),
		"named fragment":              `query { repository(owner:"acme", name:"web") { ...R } } fragment R on Repository { id ...T } fragment T on Repository { tempCloneToken }`,
		"included by a directive":     repo(`tempCloneToken @include(if: true)`),
		"skipped by a directive":      repo(`tempCloneToken @skip(if: true)`),
		"by the old name":             `{ repository(owner:"acme", name:"old") { tempCloneToken } }`,
		"node":                        `{ node(id:"R_web") { ... on Repository { tempCloneToken } } }`,
		"nodes":                       `{ nodes(ids:["PR_1", "R_web"]) { id ... on Repository { tempCloneToken } } }`,
		"an issue's repository":       repo(`issue(number:1) { repository { tempCloneToken } }`),
		"a pull request's base":       repo(`pullRequest(number:1) { baseRepository { tempCloneToken } }`),
		"a limited search result":     `{ search(query:"repo:acme/web", type:REPOSITORY, first:1) { nodes { ... on Repository { tempCloneToken } } } }`,
		"a mutation's payload":        `mutation { closeIssue(input:{issueId:"I_1"}) { issue { repository { tempCloneToken } } } }`,
		"below a node that is a user": `{ node(id:"U_alice") { ... on Node { ... on Repository { tempCloneToken } } } }`,
	} {
		if msg := refusalFor(t, name, gql(q, nil, "")); !strings.Contains(msg, "Repository.tempCloneToken is not available through aqmas") {
			t.Errorf("%s: refused for another reason: %q", name, msg)
		}
	}
	// A refusal is no need a grant could meet; the repository beside it reads as before.
	check(t, "without the token", gql(repo(`id name url sshUrl isPrivate`), nil, ""), want{repos: web})
}

// A granted repository answers two fields with the token owner's e-mail addresses. They need
// `user`, as the addresses do over REST.
func TestCommitEmailsNeedUser(t *testing.T) {
	user := want{repos: web, caps: []string{"user"}}
	repo := func(sel string) Request { return gql(`{ repository(owner:"acme", name:"web") { `+sel+` } }`, nil, "") }
	for name, r := range map[string]Request{
		"possible":        repo(`viewerPossibleCommitEmails`),
		"default":         repo(`viewerDefaultCommitEmail`),
		"both":            repo(`name viewerPossibleCommitEmails viewerDefaultCommitEmail`),
		"under an alias":  repo(`description: viewerDefaultCommitEmail`),
		"inline fragment": repo(`... on Repository { viewerPossibleCommitEmails }`),
		"named fragment":  gql(`query { repository(owner:"acme", name:"web") { ...R } } fragment R on Repository { viewerDefaultCommitEmail }`, nil, ""),
		"node":            gql(`{ node(id:"R_web") { ... on Repository { viewerPossibleCommitEmails } } }`, nil, ""),
	} {
		check(t, name, r, user)
		n := needOf(t, name, r)
		for _, g := range []ghaccess.Access{
			{Repositories: []string{"acme/web"}, Level: ghaccess.LevelRead, Caps: []string{}},
			{Repositories: []string{"acme/web"}, Level: ghaccess.LevelWrite, Caps: []string{ghaccess.CapAccount, ghaccess.CapAdmin}},
		} {
			if g.Allows(n) {
				t.Errorf("%s: allowed without user by %+v", name, g)
			}
			if m := ghaccess.Missing(g, n); m != "--cap user" {
				t.Errorf("%s: missing %q", name, m)
			}
		}
		if g := (ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelRead, Caps: []string{ghaccess.CapUser}}); !g.Allows(n) {
			t.Errorf("%s: refused with user", name)
		}
	}
	// In a mutation's payload too.
	check(t, "payload", gql(`mutation { closeIssue(input:{issueId:"I_1"}) { issue { repository { viewerDefaultCommitEmail } } } }`, nil, ""),
		want{repos: web, level: ghaccess.LevelWrite, caps: []string{"user"}, write: true})
}

// An organisation's single sign-on identities, IP allow list and verified domains, and an
// enterprise's owner information, are administration data: `account` does not read them,
// however the organisation was reached.
func TestOwnerAdministrationRefused(t *testing.T) {
	for name, c := range map[string][2]string{
		"allow list":             {`{ organization(login:"acme") { ipAllowListEntries(first:100) { nodes { allowListValue name isActive } } } }`, "Organization.ipAllowListEntries"},
		"single sign-on":         {`{ organization(login:"acme") { samlIdentityProvider { ssoUrl issuer externalIdentities(first:100) { nodes { samlIdentity { nameId } user { login } } } } } }`, "Organization.samlIdentityProvider"},
		"domains":                {`{ organization(login:"acme") { domains(first:10) { nodes { domain verificationToken } } } }`, "Organization.domains"},
		"enterprise":             {`{ enterprise(slug:"acme") { ownerInfo { admins(first:5) { totalCount } } } }`, "Enterprise.ownerInfo"},
		"enterprise sign-on":     {`{ enterprise(slug:"acme") { ownerInfo { samlIdentityProvider { recoveryCodes } } } }`, "Enterprise.ownerInfo"},
		"under an alias":         {`{ organization(login:"acme") { repositories: domains(first:1) { totalCount } } }`, "Organization.domains"},
		"by node":                {`{ node(id:"O_acme") { ... on Organization { domains(first:1) { totalCount } } } }`, "Organization.domains"},
		"the owner's own":        {`{ viewer { organizations(first:5) { nodes { login samlIdentityProvider { ssoUrl } } } } }`, "Organization.samlIdentityProvider"},
		"a repository's owner":   {`{ repository(owner:"acme", name:"web") { owner { ... on Organization { ipAllowListEntries(first:1) { totalCount } } } } }`, "Organization.ipAllowListEntries"},
		"repositoryOwner":        {`{ repositoryOwner(login:"acme") { ... on Organization { domains(first:1) { totalCount } } } }`, "Organization.domains"},
		"named fragment":         {`{ organization(login:"acme") { ...O } } fragment O on Organization { login domains(first:1) { totalCount } }`, "Organization.domains"},
		"nested inline fragment": {`{ organization(login:"acme") { ... on Node { ... on Organization { domains(first:1) { totalCount } } } } }`, "Organization.domains"},
	} {
		if msg := refusalFor(t, name, gql(c[0], nil, "")); !strings.Contains(msg, c[1]+" is not available through aqmas") {
			t.Errorf("%s: refused for another reason: %q", name, msg)
		}
	}
	// The rest of an organisation reads with account, as before.
	check(t, "organisation", gql(`{ organization(login:"acme") { login name description membersWithRole(first:5) { totalCount } teams(first:5) { nodes { name slug } } } }`, nil, ""), want{caps: []string{"account"}})
	check(t, "enterprise", gql(`{ enterprise(slug:"acme") { name slug } }`, nil, ""), want{})
}

// An owner stays an owner inside a fragment on an interface it shares with repository-scoped
// types: what is selected there needs `account`, as it does without the fragment.
func TestOwnerUnderSharedInterface(t *testing.T) {
	acct := want{caps: []string{"account"}}
	for _, c := range []struct {
		name, q string
		w       want
	}{
		{"projects, plain", `{ viewer { projectsV2(first:50) { nodes { title number url } } } }`, acct},
		{"projects", `{ viewer { ... on ProjectV2Owner { projectsV2(first:50) { nodes { title number url } } } } }`, acct},
		{"packages", `{ viewer { ... on PackageOwner { packages(first:50) { nodes { name id } } } } }`, acct},
		{"one project", `{ viewer { ... on ProjectV2Owner { projectV2(number:1) { title } } } }`, acct},
		{"named fragment", `{ viewer { ...P } } fragment P on ProjectV2Owner { projectsV2(first:5) { nodes { title } } }`, acct},
		{"nested fragments", `{ viewer { ... on Node { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } } }`, acct},
		{"a named fragment inside an inline one", `{ viewer { ... on Node { ...P } } } fragment P on ProjectV2Owner { projectsV2(first:5) { nodes { title } } }`, acct},
		{"a user", `{ user(login:"alice") { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } }`, acct},
		{"an organisation", `{ organization(login:"acme") { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } }`, acct},
		{"a repository owner", `{ repositoryOwner(login:"acme") { ... on ProjectV2Recent { recentProjects(first:5) { nodes { title } } } } }`, acct},
		{"an owner node", `{ node(id:"U_alice") { ... on PackageOwner { packages(first:5) { nodes { name } } } } }`, acct},
		{"the owner of a granted repository", `{ repository(owner:"acme", name:"web") { owner { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"back to the owner's own type", `{ organization(login:"acme") { ... on Node { ... on Organization { description } } } }`, acct},
		// Unions on a granted repository that include owners (RequestedReviewer includes
		// EnterpriseTeam; allowance and bypass actor unions mix User and Team with App).
		{"a pull request's requested reviewer, projects", `{ repository(owner:"acme", name:"web") { pullRequest(number:1) { reviewRequests(first:10) { nodes { requestedReviewer { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title number url } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a pull request's requested reviewer, packages", `{ repository(owner:"acme", name:"web") { pullRequest(number:1) { reviewRequests(first:10) { nodes { requestedReviewer { ... on PackageOwner { packages(first:5) { nodes { name id } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a pull request's enterprise-team reviewer, members", `{ repository(owner:"acme", name:"web") { pullRequest(number:1) { reviewRequests(first:10) { nodes { requestedReviewer { ... on EnterpriseTeam { enterpriseTeamMembers(first:5) { nodes { login } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a pull request's enterprise-team reviewer, identity", `{ repository(owner:"acme", name:"web") { pullRequest(number:1) { reviewRequests(first:10) { nodes { requestedReviewer { ... on EnterpriseTeam { id name slug combinedSlug } } } } } } }`, want{repos: web}},
		{"a push-allowance actor, projects", `{ repository(owner:"acme", name:"web") { branchProtectionRules(first:5) { nodes { pushAllowances(first:5) { nodes { actor { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a push-allowance actor, nested via Node", `{ repository(owner:"acme", name:"web") { branchProtectionRules(first:5) { nodes { pushAllowances(first:5) { nodes { actor { ... on Node { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a push-allowance actor, Team via Subscribable", `{ repository(owner:"acme", name:"web") { branchProtectionRules(first:5) { nodes { pushAllowances(first:5) { nodes { actor { ... on Subscribable { viewerSubscription } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a bypass actor, packages", `{ repository(owner:"acme", name:"web") { branchProtectionRules(first:5) { nodes { bypassPullRequestAllowances(first:5) { nodes { actor { ... on PackageOwner { packages(first:5) { nodes { name id } } } } } } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"a push-allowance app stays free", `{ repository(owner:"acme", name:"web") { branchProtectionRules(first:5) { nodes { pushAllowances(first:5) { nodes { actor { ... on App { id name slug url logoUrl } } } } } } } }`, want{repos: web}},
		// Identity fields stay free there, and content stays refused.
		{"identity", `{ viewer { login ... on Node { id } ... on ProjectV2Owner { id } } }`, want{}},
		{"beyond identity", `{ viewer { ... on ProjectV2Owner { projectsV2(first:5) { nodes { items(first:5) { nodes { id } } } } } } }`, want{status: 403}},
		// The same interface on a repository's own object is that object's, as before.
		{"an issue's projects", `{ repository(owner:"acme", name:"web") { issue(number:1) { ... on ProjectV2Owner { projectsV2(first:5) { nodes { title } } } } } }`, want{repos: web}},
		{"a repository's packages", `{ repository(owner:"acme", name:"web") { ... on PackageOwner { packages(first:5) { nodes { name } } } } }`, want{repos: web}},
	} {
		check(t, c.name, gql(c.q, nil, ""), c.w)
		if slices.Equal(c.w.caps, []string{"account"}) {
			n := needOf(t, c.name, gql(c.q, nil, ""))
			g := ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelWrite, Caps: []string{ghaccess.CapGists}}
			if g.Allows(n) {
				t.Errorf("%s: allowed without account", c.name)
			}
			if m := ghaccess.Missing(g, n); m != "--cap account" {
				t.Errorf("%s: missing %q", c.name, m)
			}
		}
	}
}

// The two tables name fields of the embedded schema.
func TestFieldTablesInSchema(t *testing.T) {
	sch, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range fieldCaps {
		keys = append(keys, k)
	}
	for k := range refusedFields {
		keys = append(keys, k)
	}
	for _, k := range keys {
		typ, field, _ := strings.Cut(k, ".")
		d := sch.Types[typ]
		if d == nil || d.Kind != ast.Object || d.Fields.ForName(field) == nil {
			t.Errorf("%s is not a field of an object type of the embedded schema", k)
		}
	}
}

// credentialName matches the name of a field that may answer with a credential.
var credentialName = regexp.MustCompile(`(?i)token|secret|password|passphrase|recoverycode|credential|privatekey|apikey`)

// credentialFieldsJudged are the fields with such a name that were looked at and are not
// refused, each with the reason.
var credentialFieldsJudged = map[string]string{
	// A value to publish in DNS to prove a domain is the organisation's, and facts about it.
	"VerifiableDomain.verificationToken":                       "a DNS challenge, not a GitHub credential",
	"VerifiableDomain.hasFoundVerificationToken":               "a boolean",
	"VerifiableDomain.tokenExpirationTime":                     "a date",
	"RegenerateVerifiableDomainTokenPayload.verificationToken": "the payload of a mutation the table does not forward",
	"GitHubMetadata.isPasswordAuthenticationVerifiable":        "a boolean about GitHub itself",
	// Lookups that take an invitation's token as an argument and answer with the invitation.
	"Query.enterpriseAdministratorInvitationByToken": "takes a token, answers with an invitation",
	"Query.enterpriseMemberInvitationByToken":        "takes a token, answers with an invitation",
}

// Every output field of the embedded schema whose name looks like a credential is either
// refused or was looked at. A schema refresh that adds one fails here until it is judged.
func TestCredentialFieldsJudged(t *testing.T) {
	sch, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for name, d := range sch.Types {
		// Mutations are forwarded from a table (mutationRules), and nothing is read from
		// an introspection type.
		if d.Kind != ast.Object && d.Kind != ast.Interface || name == "Mutation" || strings.HasPrefix(name, "__") {
			continue
		}
		for _, f := range d.Fields {
			if !credentialName.MatchString(f.Name) {
				continue
			}
			key := name + "." + f.Name
			seen[key] = true
			_, refused := refusedFields[key]
			_, judged := credentialFieldsJudged[key]
			switch {
			case refused && judged:
				t.Errorf("%s is both refused and listed as harmless", key)
			case !refused && !judged:
				t.Errorf("%s has a credential's name: refuse it (refusedFields) or say here why it is harmless", key)
			}
		}
	}
	for key := range credentialFieldsJudged {
		if !seen[key] {
			t.Errorf("%s is listed as judged but is not such a field of the embedded schema", key)
		}
	}
	for _, key := range []string{"Repository.tempCloneToken", "EnterpriseIdentityProvider.recoveryCodes"} {
		if !seen[key] || refusedFields[key] == "" {
			t.Errorf("%s must be refused", key)
		}
	}
	if !slices.Contains(ghaccess.CapNames(), fieldCaps["Repository.viewerPossibleCommitEmails"]) {
		t.Error("the e-mail fields name no capability")
	}
}
