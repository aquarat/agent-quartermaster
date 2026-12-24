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
