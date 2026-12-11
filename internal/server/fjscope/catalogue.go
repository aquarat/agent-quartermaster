package fjscope

import (
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// The route catalogue: every operation of Forgejo's API description (testdata/routes.txt, below
// /api/v1), each with the rule that decides what it needs. fjscope_test.go checks that the
// catalogue and routes.txt hold the same operations, apart from /admin and /activitypub, which
// Classify refuses whole before matching.
//
// Parameter names are short and fixed where a rule reads them: {o} and {r} a repository's
// owner and name, {org} an organisation, {owner} a package owner, {u} a user, {id} a team or
// repository ID, {n} an issue or pull request number. A rest parameter ({path...}) takes one
// or more segments, as Forgejo's catch-all routes do.

const (
	get   = http.MethodGet
	post  = http.MethodPost
	put   = http.MethodPut
	patch = http.MethodPatch
	del   = http.MethodDelete
)

const (
	capAccount   = fjaccess.CapAccount
	capForks     = fjaccess.CapForks
	capApprove   = fjaccess.CapApprove
	capActions   = fjaccess.CapActions
	capWorkflows = fjaccess.CapWorkflows
	capSecrets   = fjaccess.CapSecrets
	capAdmin     = fjaccess.CapAdmin
	capDelete    = fjaccess.CapDelete
	capCreate    = fjaccess.CapCreate
	capOrg       = fjaccess.CapOrg
	capPackages  = fjaccess.CapPackages
	capUser      = fjaccess.CapUser
)

// entry is one operation as written in the catalogue.
type entry struct {
	method string
	path   string
	rule   rule
	body   bool
}

func op(method, path string, r rule) entry     { return entry{method, path, r, false} }
func opBody(method, path string, r rule) entry { return entry{method, path, r, true} }

// Refusal reasons for operations aqmas knows and will not forward.
var (
	refuseRunnerRun = refuse("GET /actions/run is the runner protocol: it takes a running job's automatic token, not a user's")
	refuseTokens    = refuse("access tokens are made with basic auth (the bot's password), which aqmas never holds")
	refuseFlags     = refuse("repository flags are site administration")
	refuseSyncFork  = refuse("syncing a fork reads its parent, which aqmas cannot attribute; fetch the parent and push instead")
	refuseGitHooks  = refuse("server-side git hooks run code on the Forgejo host; aqmas never changes them")
	refuseNewOrg    = refuse("no capability covers creating an organisation; the owner creates it")
	refuseFederate  = refuse("ActivityPub federation is never proxied")
)

var catalogue = []entry{
	// Instance information: any live grant.
	op(get, "/version", free),
	op(get, "/settings/api", free),
	op(get, "/settings/attachment", free),
	op(get, "/settings/repository", free),
	op(get, "/settings/ui", free),
	op(get, "/gitignore/templates", free),
	op(get, "/gitignore/templates/{name}", free),
	op(get, "/label/templates", free),
	op(get, "/label/templates/{name}", free),
	op(get, "/licenses", free),
	op(get, "/licenses/{name}", free),
	op(get, "/nodeinfo", free),
	op(get, "/signing-key.gpg", free),
	op(get, "/signing-key.ssh", free),
	op(get, "/user", free),

	// Rendering: reads, with account.
	op(post, "/markdown", render),
	op(post, "/markdown/raw", render),
	op(post, "/markup", render),

	op(get, "/actions/run", refuseRunnerRun),

	// Notifications across the bot's repositories.
	op(get, "/notifications", account),
	op(put, "/notifications", account),
	op(get, "/notifications/new", account),
	op(get, "/notifications/threads/{id}", account),
	op(patch, "/notifications/threads/{id}", account),

	// Organisations.
	opBody(post, "/org/{org}/repos", createInOrg),
	op(get, "/orgs", account),
	op(post, "/orgs", refuseNewOrg),
	op(del, "/orgs/{org}", org()),
	op(get, "/orgs/{org}", account),
	op(patch, "/orgs/{org}", org()),
	op(get, "/orgs/{org}/actions/runners", org()),
	op(post, "/orgs/{org}/actions/runners", org()),
	op(get, "/orgs/{org}/actions/runners/jobs", org()),
	op(get, "/orgs/{org}/actions/runners/registration-token", asWrite(org())),
	op(del, "/orgs/{org}/actions/runners/{runner}", org()),
	op(get, "/orgs/{org}/actions/runners/{runner}", org()),
	op(get, "/orgs/{org}/actions/secrets", org(capSecrets)),
	op(del, "/orgs/{org}/actions/secrets/{secret}", org(capSecrets)),
	op(put, "/orgs/{org}/actions/secrets/{secret}", org(capSecrets)),
	op(get, "/orgs/{org}/actions/variables", org(capSecrets)),
	op(del, "/orgs/{org}/actions/variables/{variable}", org(capSecrets)),
	op(get, "/orgs/{org}/actions/variables/{variable}", org(capSecrets)),
	op(post, "/orgs/{org}/actions/variables/{variable}", org(capSecrets)),
	op(put, "/orgs/{org}/actions/variables/{variable}", org(capSecrets)),
	op(get, "/orgs/{org}/activities/feeds", org()),
	op(del, "/orgs/{org}/avatar", org()),
	op(post, "/orgs/{org}/avatar", org()),
	op(put, "/orgs/{org}/block/{u}", org()),
	op(get, "/orgs/{org}/hooks", org()),
	op(post, "/orgs/{org}/hooks", org()),
	op(del, "/orgs/{org}/hooks/{hook}", org()),
	op(get, "/orgs/{org}/hooks/{hook}", org()),
	op(patch, "/orgs/{org}/hooks/{hook}", org()),
	op(get, "/orgs/{org}/labels", account),
	op(post, "/orgs/{org}/labels", org()),
	op(del, "/orgs/{org}/labels/{label}", org()),
	op(get, "/orgs/{org}/labels/{label}", account),
	op(patch, "/orgs/{org}/labels/{label}", org()),
	op(get, "/orgs/{org}/list_blocked", org()),
	op(get, "/orgs/{org}/members", account),
	op(del, "/orgs/{org}/members/{u}", org()),
	op(get, "/orgs/{org}/members/{u}", account),
	op(get, "/orgs/{org}/public_members", account),
	op(del, "/orgs/{org}/public_members/{u}", org()),
	op(get, "/orgs/{org}/public_members/{u}", account),
	op(put, "/orgs/{org}/public_members/{u}", org()),
	op(get, "/orgs/{org}/quota", org()),
	op(get, "/orgs/{org}/quota/artifacts", org()),
	op(get, "/orgs/{org}/quota/attachments", org()),
	op(get, "/orgs/{org}/quota/check", org()),
	op(get, "/orgs/{org}/quota/packages", org()),
	// Renaming an organisation renames every repository in it.
	op(post, "/orgs/{org}/rename", org(capDelete)),
	op(get, "/orgs/{org}/repos", account),
	opBody(post, "/orgs/{org}/repos", createInOrg),
	op(get, "/orgs/{org}/teams", org()),
	op(post, "/orgs/{org}/teams", org()),
	op(get, "/orgs/{org}/teams/search", org()),
	op(put, "/orgs/{org}/unblock/{u}", org()),

	// Packages.
	op(get, "/packages/{owner}", account),
	op(post, "/packages/{owner}/{type}/{name}/-/link/{r}", packageLink),
	op(post, "/packages/{owner}/{type}/{name}/-/unlink", packages),
	op(del, "/packages/{owner}/{type}/{name}/{version}", packages),
	op(get, "/packages/{owner}/{type}/{name}/{version}", account),
	op(get, "/packages/{owner}/{type}/{name}/{version}/files", account),

	// Searches and repositories by ID.
	op(get, "/repos/issues/search", account),
	opBody(post, "/repos/migrate", migrate),
	op(get, "/repos/search", account),
	op(get, "/topics/search", account),
	op(get, "/users/search", account),
	op(get, "/repositories/{id}", repoByID),

	// A repository.
	op(del, "/repos/{o}/{r}", repo(capDelete)),
	op(get, "/repos/{o}/{r}", repo()),
	opBody(patch, "/repos/{o}/{r}", editRepo),

	// Actions: runs, jobs and artifacts read at read; changing them is actions; runners admin;
	// secrets and variables secrets.
	op(get, "/repos/{o}/{r}/actions/artifacts", repo()),
	op(del, "/repos/{o}/{r}/actions/artifacts/{artifact}", repo(capActions)),
	op(get, "/repos/{o}/{r}/actions/artifacts/{artifact}", repo()),
	op(get, "/repos/{o}/{r}/actions/artifacts/{artifact}/zip", repo()),
	op(get, "/repos/{o}/{r}/actions/jobs/{job}", repo()),
	op(get, "/repos/{o}/{r}/actions/jobs/{job}/logs", repo()),
	op(post, "/repos/{o}/{r}/actions/jobs/{job}/rerun", repo(capActions)),
	op(get, "/repos/{o}/{r}/actions/runners", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/actions/runners", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/actions/runners/jobs", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/actions/runners/registration-token", asWrite(repo(capAdmin))),
	op(del, "/repos/{o}/{r}/actions/runners/{runner}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/actions/runners/{runner}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/actions/runs", repo()),
	op(del, "/repos/{o}/{r}/actions/runs/{run}", repo(capActions)),
	op(get, "/repos/{o}/{r}/actions/runs/{run}", repo()),
	op(get, "/repos/{o}/{r}/actions/runs/{run}/artifacts", repo()),
	op(post, "/repos/{o}/{r}/actions/runs/{run}/cancel", repo(capActions)),
	op(get, "/repos/{o}/{r}/actions/runs/{run}/jobs", repo()),
	op(get, "/repos/{o}/{r}/actions/runs/{run}/logs", repo()),
	op(post, "/repos/{o}/{r}/actions/runs/{run}/rerun", repo(capActions)),
	op(get, "/repos/{o}/{r}/actions/secrets", repo(capSecrets)),
	op(del, "/repos/{o}/{r}/actions/secrets/{secret}", repo(capSecrets)),
	op(put, "/repos/{o}/{r}/actions/secrets/{secret}", repo(capSecrets)),
	op(get, "/repos/{o}/{r}/actions/tasks", repo()),
	op(get, "/repos/{o}/{r}/actions/variables", repo(capSecrets)),
	op(del, "/repos/{o}/{r}/actions/variables/{variable}", repo(capSecrets)),
	op(get, "/repos/{o}/{r}/actions/variables/{variable}", repo(capSecrets)),
	op(post, "/repos/{o}/{r}/actions/variables/{variable}", repo(capSecrets)),
	op(put, "/repos/{o}/{r}/actions/variables/{variable}", repo(capSecrets)),
	op(post, "/repos/{o}/{r}/actions/workflows/{workflow}/dispatches", repo(capActions)),

	op(get, "/repos/{o}/{r}/activities/feeds", repo()),
	op(get, "/repos/{o}/{r}/archive/{archive...}", repo()),
	op(get, "/repos/{o}/{r}/assignees", repo()),
	op(del, "/repos/{o}/{r}/avatar", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/avatar", repo(capAdmin)),

	op(get, "/repos/{o}/{r}/branch_protections", repo()),
	op(post, "/repos/{o}/{r}/branch_protections", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/branch_protections/{rule}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/branch_protections/{rule}", repo()),
	op(patch, "/repos/{o}/{r}/branch_protections/{rule}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/branches", repo()),
	opBody(post, "/repos/{o}/{r}/branches", fromRef("old_ref_name", "old_branch_name")),
	op(del, "/repos/{o}/{r}/branches/{branch...}", repo()),
	op(get, "/repos/{o}/{r}/branches/{branch...}", repo()),
	op(patch, "/repos/{o}/{r}/branches/{branch...}", repo()),

	op(get, "/repos/{o}/{r}/collaborators", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/collaborators/{u}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/collaborators/{u}", repo(capAdmin)),
	op(put, "/repos/{o}/{r}/collaborators/{u}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/collaborators/{u}/permission", repo(capAdmin)),

	op(get, "/repos/{o}/{r}/commits", repo()),
	op(get, "/repos/{o}/{r}/commits/{ref}/status", repo()),
	op(get, "/repos/{o}/{r}/commits/{ref}/statuses", repo()),
	op(get, "/repos/{o}/{r}/commits/{sha}/pull", repo()),
	op(get, "/repos/{o}/{r}/compare/{basehead...}", compare),

	// Contents: workflow files need workflows.
	op(get, "/repos/{o}/{r}/contents", repo()),
	opBody(post, "/repos/{o}/{r}/contents", changeFiles),
	op(del, "/repos/{o}/{r}/contents/{path...}", contentsPath),
	op(get, "/repos/{o}/{r}/contents/{path...}", repo()),
	op(post, "/repos/{o}/{r}/contents/{path...}", contentsPath),
	opBody(put, "/repos/{o}/{r}/contents/{path...}", updateFile),
	op(post, "/repos/{o}/{r}/convert", repo(capAdmin)),
	// A patch can touch any file, workflows included.
	op(post, "/repos/{o}/{r}/diffpatch", repo(capWorkflows)),
	op(get, "/repos/{o}/{r}/editorconfig/{path...}", repo()),

	op(del, "/repos/{o}/{r}/flags", refuseFlags),
	op(get, "/repos/{o}/{r}/flags", refuseFlags),
	op(put, "/repos/{o}/{r}/flags", refuseFlags),
	op(del, "/repos/{o}/{r}/flags/{flag}", refuseFlags),
	op(get, "/repos/{o}/{r}/flags/{flag}", refuseFlags),
	op(put, "/repos/{o}/{r}/flags/{flag}", refuseFlags),

	op(get, "/repos/{o}/{r}/forks", repo()),
	opBody(post, "/repos/{o}/{r}/forks", fork),

	op(get, "/repos/{o}/{r}/git/blobs", repo()),
	op(get, "/repos/{o}/{r}/git/blobs/{sha}", repo()),
	op(get, "/repos/{o}/{r}/git/commits/{sha}", repo()),
	op(get, "/repos/{o}/{r}/git/commits/{sha}.{diffType}", repo()),
	op(del, "/repos/{o}/{r}/git/notes/{sha}", repo()),
	op(get, "/repos/{o}/{r}/git/notes/{sha}", repo()),
	op(post, "/repos/{o}/{r}/git/notes/{sha}", repo()),
	op(get, "/repos/{o}/{r}/git/refs", repo()),
	op(get, "/repos/{o}/{r}/git/refs/{ref...}", repo()),
	op(get, "/repos/{o}/{r}/git/tags/{sha}", repo()),
	op(get, "/repos/{o}/{r}/git/trees/{sha}", repo()),

	// Webhooks and git hooks: admin even to read; git hooks are never changed.
	op(get, "/repos/{o}/{r}/hooks", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/hooks", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/hooks/git", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/hooks/git/{hook}", refuseGitHooks),
	op(get, "/repos/{o}/{r}/hooks/git/{hook}", repo(capAdmin)),
	op(patch, "/repos/{o}/{r}/hooks/git/{hook}", refuseGitHooks),
	op(del, "/repos/{o}/{r}/hooks/{hook}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/hooks/{hook}", repo(capAdmin)),
	op(patch, "/repos/{o}/{r}/hooks/{hook}", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/hooks/{hook}/tests", repo(capAdmin)),

	op(get, "/repos/{o}/{r}/issue_config", repo()),
	op(get, "/repos/{o}/{r}/issue_config/validate", repo()),
	op(get, "/repos/{o}/{r}/issue_templates", repo()),

	// Issues.
	op(get, "/repos/{o}/{r}/issues", repo()),
	op(post, "/repos/{o}/{r}/issues", repo()),
	op(get, "/repos/{o}/{r}/issues/comments", repo()),
	op(del, "/repos/{o}/{r}/issues/comments/{comment}", repo()),
	op(get, "/repos/{o}/{r}/issues/comments/{comment}", repo()),
	op(patch, "/repos/{o}/{r}/issues/comments/{comment}", repo()),
	op(get, "/repos/{o}/{r}/issues/comments/{comment}/assets", repo()),
	op(post, "/repos/{o}/{r}/issues/comments/{comment}/assets", repo()),
	op(del, "/repos/{o}/{r}/issues/comments/{comment}/assets/{asset}", repo()),
	op(get, "/repos/{o}/{r}/issues/comments/{comment}/assets/{asset}", repo()),
	op(patch, "/repos/{o}/{r}/issues/comments/{comment}/assets/{asset}", repo()),
	op(del, "/repos/{o}/{r}/issues/comments/{comment}/reactions", repo()),
	op(get, "/repos/{o}/{r}/issues/comments/{comment}/reactions", repo()),
	op(post, "/repos/{o}/{r}/issues/comments/{comment}/reactions", repo()),
	op(get, "/repos/{o}/{r}/issues/pinned", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}", repo()),
	op(patch, "/repos/{o}/{r}/issues/{n}", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/assets", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/assets", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/assets/{asset}", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/assets/{asset}", repo()),
	op(patch, "/repos/{o}/{r}/issues/{n}/assets/{asset}", repo()),
	opBody(del, "/repos/{o}/{r}/issues/{n}/blocks", issueLink),
	op(get, "/repos/{o}/{r}/issues/{n}/blocks", repo()),
	opBody(post, "/repos/{o}/{r}/issues/{n}/blocks", issueLink),
	op(get, "/repos/{o}/{r}/issues/{n}/comments", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/comments", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/comments/{comment}", repo()),
	op(patch, "/repos/{o}/{r}/issues/{n}/comments/{comment}", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/deadline", repo()),
	opBody(del, "/repos/{o}/{r}/issues/{n}/dependencies", issueLink),
	op(get, "/repos/{o}/{r}/issues/{n}/dependencies", repo()),
	opBody(post, "/repos/{o}/{r}/issues/{n}/dependencies", issueLink),
	op(del, "/repos/{o}/{r}/issues/{n}/labels", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/labels", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/labels", repo()),
	op(put, "/repos/{o}/{r}/issues/{n}/labels", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/labels/{label}", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/lock", repo()),
	op(put, "/repos/{o}/{r}/issues/{n}/lock", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/pin", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/pin", repo()),
	op(patch, "/repos/{o}/{r}/issues/{n}/pin/{position}", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/reactions", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/reactions", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/reactions", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/stopwatch/delete", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/stopwatch/start", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/stopwatch/stop", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/subscriptions", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/subscriptions/check", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/subscriptions/{u}", repo()),
	op(put, "/repos/{o}/{r}/issues/{n}/subscriptions/{u}", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/timeline", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/times", repo()),
	op(get, "/repos/{o}/{r}/issues/{n}/times", repo()),
	op(post, "/repos/{o}/{r}/issues/{n}/times", repo()),
	op(del, "/repos/{o}/{r}/issues/{n}/times/{time}", repo()),

	// Deploy keys: admin even to read.
	op(get, "/repos/{o}/{r}/keys", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/keys", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/keys/{key}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/keys/{key}", repo(capAdmin)),

	op(get, "/repos/{o}/{r}/labels", repo()),
	op(post, "/repos/{o}/{r}/labels", repo()),
	op(del, "/repos/{o}/{r}/labels/{label}", repo()),
	op(get, "/repos/{o}/{r}/labels/{label}", repo()),
	op(patch, "/repos/{o}/{r}/labels/{label}", repo()),
	op(get, "/repos/{o}/{r}/languages", repo()),
	op(get, "/repos/{o}/{r}/media/{path...}", repo()),
	op(get, "/repos/{o}/{r}/milestones", repo()),
	op(post, "/repos/{o}/{r}/milestones", repo()),
	op(del, "/repos/{o}/{r}/milestones/{milestone}", repo()),
	op(get, "/repos/{o}/{r}/milestones/{milestone}", repo()),
	op(patch, "/repos/{o}/{r}/milestones/{milestone}", repo()),
	op(post, "/repos/{o}/{r}/mirror-sync", repo()),
	op(get, "/repos/{o}/{r}/new_pin_allowed", repo()),
	op(get, "/repos/{o}/{r}/notifications", repo()),
	op(put, "/repos/{o}/{r}/notifications", repo()),

	// Pull requests.
	op(get, "/repos/{o}/{r}/pulls", repo()),
	opBody(post, "/repos/{o}/{r}/pulls", newPull),
	op(get, "/repos/{o}/{r}/pulls/pinned", repo()),
	op(get, "/repos/{o}/{r}/pulls/{base}/{head...}", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}", repo()),
	op(patch, "/repos/{o}/{r}/pulls/{n}", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}.{diffType}", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/commits", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/files", repo()),
	op(del, "/repos/{o}/{r}/pulls/{n}/merge", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/merge", repo()),
	op(post, "/repos/{o}/{r}/pulls/{n}/merge", mergePull),
	op(del, "/repos/{o}/{r}/pulls/{n}/requested_reviewers", repo()),
	op(post, "/repos/{o}/{r}/pulls/{n}/requested_reviewers", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/reviews", repo()),
	opBody(post, "/repos/{o}/{r}/pulls/{n}/reviews", review),
	op(del, "/repos/{o}/{r}/pulls/{n}/reviews/{review}", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/reviews/{review}", repo()),
	opBody(post, "/repos/{o}/{r}/pulls/{n}/reviews/{review}", review),
	op(get, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/comments", repo()),
	op(post, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/comments", repo()),
	op(del, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/comments/{comment}", repo()),
	op(get, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/comments/{comment}", repo()),
	// Dismissing a review (a blocking one lets the pull request merge) is a repository
	// administrator's action in Forgejo.
	op(post, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/dismissals", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/pulls/{n}/reviews/{review}/undismissals", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/pulls/{n}/update", mergePull),

	// Push mirrors send the repository elsewhere: admin even to read or sync.
	op(get, "/repos/{o}/{r}/push_mirrors", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/push_mirrors", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/push_mirrors-sync", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/push_mirrors/{mirror}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/push_mirrors/{mirror}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/raw/{path...}", repo()),

	// Releases.
	op(get, "/repos/{o}/{r}/releases", repo()),
	opBody(post, "/repos/{o}/{r}/releases", fromRef("target_commitish")),
	op(get, "/repos/{o}/{r}/releases/latest", repo()),
	op(del, "/repos/{o}/{r}/releases/tags/{tag}", repo()),
	op(get, "/repos/{o}/{r}/releases/tags/{tag}", repo()),
	op(del, "/repos/{o}/{r}/releases/{release}", repo()),
	op(get, "/repos/{o}/{r}/releases/{release}", repo()),
	opBody(patch, "/repos/{o}/{r}/releases/{release}", fromRef("target_commitish")),
	op(get, "/repos/{o}/{r}/releases/{release}/assets", repo()),
	op(post, "/repos/{o}/{r}/releases/{release}/assets", repo()),
	op(del, "/repos/{o}/{r}/releases/{release}/assets/{asset}", repo()),
	op(get, "/repos/{o}/{r}/releases/{release}/assets/{asset}", repo()),
	op(patch, "/repos/{o}/{r}/releases/{release}/assets/{asset}", repo()),

	op(get, "/repos/{o}/{r}/reviewers", repo()),
	op(get, "/repos/{o}/{r}/signing-key.gpg", repo()),
	op(get, "/repos/{o}/{r}/stargazers", repo()),
	op(get, "/repos/{o}/{r}/statuses/{sha}", repo()),
	op(post, "/repos/{o}/{r}/statuses/{sha}", repo()),
	op(get, "/repos/{o}/{r}/subscribers", repo()),
	op(del, "/repos/{o}/{r}/subscription", repo()),
	op(get, "/repos/{o}/{r}/subscription", repo()),
	op(put, "/repos/{o}/{r}/subscription", repo()),
	op(get, "/repos/{o}/{r}/sync_fork", repo()),
	op(post, "/repos/{o}/{r}/sync_fork", refuseSyncFork),
	op(get, "/repos/{o}/{r}/sync_fork/{branch...}", repo()),
	op(post, "/repos/{o}/{r}/sync_fork/{branch...}", refuseSyncFork),

	op(get, "/repos/{o}/{r}/tag_protections", repo()),
	op(post, "/repos/{o}/{r}/tag_protections", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/tag_protections/{rule}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/tag_protections/{rule}", repo()),
	op(patch, "/repos/{o}/{r}/tag_protections/{rule}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/tags", repo()),
	opBody(post, "/repos/{o}/{r}/tags", fromRef("target")),
	op(del, "/repos/{o}/{r}/tags/{tag...}", repo()),
	op(get, "/repos/{o}/{r}/tags/{tag...}", repo()),

	// Teams with access: admin even to read.
	op(get, "/repos/{o}/{r}/teams", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/teams/{team}", repo(capAdmin)),
	op(get, "/repos/{o}/{r}/teams/{team}", repo(capAdmin)),
	op(put, "/repos/{o}/{r}/teams/{team}", repo(capAdmin)),

	op(get, "/repos/{o}/{r}/times", repo()),
	op(get, "/repos/{o}/{r}/times/{u}", repo()),
	op(get, "/repos/{o}/{r}/topics", repo()),
	op(put, "/repos/{o}/{r}/topics", repo(capAdmin)),
	op(del, "/repos/{o}/{r}/topics/{topic}", repo(capAdmin)),
	op(put, "/repos/{o}/{r}/topics/{topic}", repo(capAdmin)),
	op(post, "/repos/{o}/{r}/transfer", repo(capDelete)),
	op(post, "/repos/{o}/{r}/transfer/accept", repo(capDelete)),
	op(post, "/repos/{o}/{r}/transfer/reject", repo(capDelete)),

	op(post, "/repos/{o}/{r}/wiki/new", repo()),
	op(del, "/repos/{o}/{r}/wiki/page/{page}", repo()),
	op(get, "/repos/{o}/{r}/wiki/page/{page}", repo()),
	op(patch, "/repos/{o}/{r}/wiki/page/{page}", repo()),
	op(get, "/repos/{o}/{r}/wiki/pages", repo()),
	op(get, "/repos/{o}/{r}/wiki/revisions/{page}", repo()),
	opBody(post, "/repos/{o}/{r}/generate", generate),

	// Teams, by ID: reads are account, changes org for the team's organisation.
	op(del, "/teams/{id}", team),
	op(get, "/teams/{id}", account),
	op(patch, "/teams/{id}", team),
	op(get, "/teams/{id}/activities/feeds", account),
	op(get, "/teams/{id}/members", account),
	op(del, "/teams/{id}/members/{u}", team),
	op(get, "/teams/{id}/members/{u}", account),
	op(put, "/teams/{id}/members/{u}", team),
	op(get, "/teams/{id}/repos", account),
	op(del, "/teams/{id}/repos/{o}/{r}", teamRepo),
	op(get, "/teams/{id}/repos/{o}/{r}", account),
	op(put, "/teams/{id}/repos/{o}/{r}", teamRepo),

	// The bot's own account.
	op(get, "/user/actions/runners", user()),
	op(post, "/user/actions/runners", user()),
	op(get, "/user/actions/runners/jobs", user()),
	op(get, "/user/actions/runners/registration-token", asWrite(user())),
	op(del, "/user/actions/runners/{runner}", user()),
	op(get, "/user/actions/runners/{runner}", user()),
	op(get, "/user/actions/secrets", user(capSecrets)),
	op(del, "/user/actions/secrets/{secret}", user(capSecrets)),
	op(put, "/user/actions/secrets/{secret}", user(capSecrets)),
	op(get, "/user/actions/variables", user(capSecrets)),
	op(del, "/user/actions/variables/{variable}", user(capSecrets)),
	op(get, "/user/actions/variables/{variable}", user(capSecrets)),
	op(post, "/user/actions/variables/{variable}", user(capSecrets)),
	op(put, "/user/actions/variables/{variable}", user(capSecrets)),
	op(post, "/user/activitypub/follow", refuseFederate),
	op(get, "/user/applications/oauth2", user()),
	op(post, "/user/applications/oauth2", user()),
	op(del, "/user/applications/oauth2/{app}", user()),
	op(get, "/user/applications/oauth2/{app}", user()),
	op(patch, "/user/applications/oauth2/{app}", user()),
	op(del, "/user/avatar", user()),
	op(post, "/user/avatar", user()),
	op(put, "/user/block/{u}", user()),
	op(del, "/user/emails", user()),
	op(get, "/user/emails", user()),
	op(post, "/user/emails", user()),
	op(get, "/user/followers", account),
	op(get, "/user/following", account),
	op(del, "/user/following/{u}", account),
	op(get, "/user/following/{u}", account),
	op(put, "/user/following/{u}", account),
	op(get, "/user/gpg_key_token", user()),
	op(post, "/user/gpg_key_verify", user()),
	op(get, "/user/gpg_keys", user()),
	op(post, "/user/gpg_keys", user()),
	op(del, "/user/gpg_keys/{key}", user()),
	op(get, "/user/gpg_keys/{key}", user()),
	op(get, "/user/hooks", user()),
	op(post, "/user/hooks", user()),
	op(del, "/user/hooks/{hook}", user()),
	op(get, "/user/hooks/{hook}", user()),
	op(patch, "/user/hooks/{hook}", user()),
	op(get, "/user/keys", user()),
	op(post, "/user/keys", user()),
	op(del, "/user/keys/{key}", user()),
	op(get, "/user/keys/{key}", user()),
	op(get, "/user/list_blocked", user()),
	op(get, "/user/orgs", account),
	op(get, "/user/quota", user()),
	op(get, "/user/quota/artifacts", user()),
	op(get, "/user/quota/attachments", user()),
	op(get, "/user/quota/check", user()),
	op(get, "/user/quota/packages", user()),
	op(get, "/user/repos", account),
	opBody(post, "/user/repos", createForBot),
	op(get, "/user/settings", user()),
	op(patch, "/user/settings", user()),
	op(get, "/user/starred", account),
	op(del, "/user/starred/{o}/{r}", starred),
	op(get, "/user/starred/{o}/{r}", starred),
	op(put, "/user/starred/{o}/{r}", starred),
	op(get, "/user/stopwatches", account),
	op(get, "/user/subscriptions", account),
	op(get, "/user/teams", account),
	op(get, "/user/times", account),
	op(put, "/user/unblock/{u}", user()),

	// Other users' public data.
	op(get, "/users/{u}", users),
	op(get, "/users/{u}/activities/feeds", users),
	op(get, "/users/{u}/followers", users),
	op(get, "/users/{u}/following", users),
	op(get, "/users/{u}/following/{target}", users),
	op(get, "/users/{u}/gpg_keys", users),
	op(get, "/users/{u}/heatmap", users),
	op(get, "/users/{u}/keys", users),
	op(get, "/users/{u}/orgs", users),
	op(get, "/users/{u}/orgs/{org}/permissions", users),
	op(get, "/users/{u}/repos", users),
	op(get, "/users/{u}/starred", users),
	op(get, "/users/{u}/subscriptions", users),
	op(get, "/users/{u}/tokens", refuseTokens),
	op(post, "/users/{u}/tokens", refuseTokens),
	op(del, "/users/{u}/tokens/{token}", refuseTokens),
}
