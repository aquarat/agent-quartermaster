package fjscope

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// free is a call any live grant allows.
func free(c *call) (Need, error) {
	return Need{Level: fjaccess.LevelRead, Route: c.route()}, nil
}

// render is a rendering call (POST /markdown, /markdown/raw, /markup): a read, with account.
func render(c *call) (Need, error) {
	return Need{Level: fjaccess.LevelRead, Caps: []string{capAccount}, Route: c.route()}, nil
}

// account is an account-wide call: account at the call's level.
func account(c *call) (Need, error) { return c.need(nil, capAccount), nil }

// refuse is an operation aqmas knows and never forwards.
func refuse(msg string) rule {
	return func(*call) (Need, error) { return Need{}, refused(msg) }
}

// repo is a call on the repository in {o}/{r}, at the call's level, with caps.
func repo(caps ...string) rule {
	return func(c *call) (Need, error) {
		name, err := c.pathRepo()
		if err != nil {
			return Need{}, err
		}
		return c.need([]string{name}, caps...), nil
	}
}

// repoByID: GET /repositories/{id} is the repository with that ID, as /repos/{o}/{r}.
func repoByID(c *call) (Need, error) {
	id, err := positiveID(c.p["id"])
	if err != nil {
		return Need{}, badPath("not a repository ID")
	}
	name, err := c.res.RepoByID(c.ctx, id)
	if err != nil {
		return Need{}, refused("repository " + c.p["id"] + " could not be resolved, or the grant does not cover it")
	}
	name = strings.ToLower(name)
	if !fjaccess.ValidName(name) {
		return Need{}, refused("repository " + c.p["id"] + " could not be resolved, or the grant does not cover it")
	}
	return c.need([]string{name}), nil
}

// org administers the organisation in {org}: org (and caps) for that owner.
func org(caps ...string) rule {
	return func(c *call) (Need, error) {
		o, err := c.ownerParam("org")
		if err != nil {
			return Need{}, err
		}
		n := c.need(nil, append([]string{capOrg}, caps...)...)
		n.Owners = []string{o}
		return n, nil
	}
}

// teamOrg is the organisation owning the team in {id}.
func (c *call) teamOrg() (string, error) {
	id, err := positiveID(c.p["id"])
	if err != nil {
		return "", badPath("not a team ID")
	}
	o, err := c.res.TeamOrg(c.ctx, id)
	if err != nil {
		return "", refused("team " + c.p["id"] + " could not be resolved, or the grant covers no repository of its organisation")
	}
	o = strings.ToLower(o)
	if !fjaccess.ValidOwner(o) {
		return "", refused("team " + c.p["id"] + " could not be resolved, or the grant covers no repository of its organisation")
	}
	return o, nil
}

// team changes the team in {id}: org for its organisation.
func team(c *call) (Need, error) {
	o, err := c.teamOrg()
	if err != nil {
		return Need{}, err
	}
	n := c.need(nil, capOrg)
	n.Owners = []string{o}
	return n, nil
}

// teamRepo adds a repository to a team or removes it: org for the team's organisation, and
// admin on the repository, whose access it changes (Forgejo asks the same of the caller).
func teamRepo(c *call) (Need, error) {
	o, err := c.teamOrg()
	if err != nil {
		return Need{}, err
	}
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	n := c.need([]string{name}, capOrg, capAdmin)
	n.Owners = []string{o}
	return n, nil
}

// user is the bot's own account: user (and caps).
func user(caps ...string) rule {
	return func(c *call) (Need, error) {
		return c.need(nil, append([]string{capUser}, caps...)...), nil
	}
}

// users reads another user's public data: account.
func users(c *call) (Need, error) {
	if _, err := c.ownerParam("u"); err != nil {
		return Need{}, err
	}
	return account(c)
}

// starred stars, unstars or checks a repository for the bot: account (the name is checked,
// not resolved: a star is the bot's, not the repository's).
func starred(c *call) (Need, error) {
	if _, err := repoName(c.p["o"], c.p["r"]); err != nil {
		return Need{}, err
	}
	return account(c)
}

// packages deletes or unlinks a package of {owner}: packages for that owner.
func packages(c *call) (Need, error) {
	o, err := c.ownerParam("owner")
	if err != nil {
		return Need{}, err
	}
	n := c.need(nil, capPackages)
	n.Owners = []string{o}
	return n, nil
}

// packageLink links a package of {owner} to the owner's repository {r}, which it touches.
func packageLink(c *call) (Need, error) {
	n, err := packages(c)
	if err != nil {
		return Need{}, err
	}
	name, err := repoName(c.p["owner"], c.p["r"])
	if err != nil {
		return Need{}, err
	}
	if name, err = c.canonical(name); err != nil {
		return Need{}, err
	}
	n.Repositories = []string{name}
	return n, nil
}

func positiveID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != s {
		return 0, strconv.ErrSyntax
	}
	return id, nil
}

// editRepo: PATCH /repos/{o}/{r} changes settings (admin); a name other than the current one
// moves the repository (delete too). A case-only change keeps the lower-case name a grant
// holds.
func editRepo(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(true)
	if err != nil {
		return Need{}, err
	}
	n := c.need([]string{name}, capAdmin)
	newName, present, err := str(body, "name")
	if err != nil {
		return Need{}, err
	}
	if present && !strings.EqualFold(newName, name[strings.IndexByte(name, '/')+1:]) {
		n.Caps = append(n.Caps, capDelete)
	}
	return withBody(n, body)
}

// review: creating or submitting a pull request review. An APPROVED event needs approve.
// Forgejo upper-cases the event before comparing it; aqmas treats anything that upper-cases or
// folds to a form of "approve" as an approval.
func review(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(true)
	if err != nil {
		return Need{}, err
	}
	ev, _, err := str(body, "event")
	if err != nil {
		return Need{}, err
	}
	n := c.need([]string{name})
	if isApproval(ev) {
		n.Caps = []string{capApprove}
	}
	return withBody(n, body)
}

func isApproval(ev string) bool {
	return strings.Contains(strings.ToUpper(ev), "APPROV") || strings.Contains(foldKey(ev), "APPROV")
}

// Workflow directories: a change under any of them needs workflows.
var workflowDirs = []string{".forgejo/workflows", ".gitea/workflows", ".github/workflows"}

// cleanFilePath cleans a repository file path the way Forgejo does before using it (a leading
// "/", "." segments and repeated slashes do not matter) and refuses one with a ".." segment, a
// backslash, a control character or invalid UTF-8.
func cleanFilePath(p string) (string, error) {
	if !utf8.ValidString(p) || strings.ContainsRune(p, '\\') || hasControl(p) {
		return "", badReq("file path with a backslash, a control character or invalid UTF-8")
	}
	var out []string
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
			continue
		case "..":
			return "", badReq("file path with a .. segment")
		}
		out = append(out, s)
	}
	return strings.Join(out, "/"), nil
}

// isWorkflowPath reports whether a clean file path is a workflow directory or inside one,
// ignoring case.
func isWorkflowPath(p string) bool {
	p = strings.ToLower(p)
	for _, d := range workflowDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// pathNeeds adds workflows to n when any of paths is a workflow file.
func pathNeeds(n Need, paths ...string) (Need, error) {
	for _, p := range paths {
		cp, err := cleanFilePath(p)
		if err != nil {
			return Need{}, err
		}
		if isWorkflowPath(cp) {
			n.Caps = []string{capWorkflows}
			break
		}
	}
	return n, nil
}

// contentsPath: POST or DELETE /contents/{path}: the file is in the path.
func contentsPath(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	return pathNeeds(c.need([]string{name}), c.p["path"])
}

// updateFile: PUT /contents/{path} updates the file in the path and, with from_path, moves it
// from there: both count.
func updateFile(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	from, _, err := str(body, "from_path")
	if err != nil {
		return Need{}, err
	}
	paths := []string{c.p["path"]}
	if from != "" {
		paths = append(paths, from)
	}
	n, err := pathNeeds(c.need([]string{name}), paths...)
	if err != nil {
		return Need{}, err
	}
	return withBody(n, body)
}

// changeFiles: POST /contents changes several files: each files[].path and files[].from_path
// counts.
func changeFiles(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	fv, ok := field(body, "files")
	files, isList := fv.([]any)
	if !ok || !isList || len(files) == 0 {
		return Need{}, badReq("files must be a non-empty list")
	}
	var paths []string
	for _, f := range files {
		m, isObj := f.(map[string]any)
		if !isObj {
			return Need{}, badReq("each of files must be an object")
		}
		p, _, err := str(m, "path")
		if err != nil {
			return Need{}, err
		}
		if cp, err := cleanFilePath(p); err != nil {
			return Need{}, err
		} else if cp == "" {
			return Need{}, badReq("each of files needs a path")
		}
		from, _, err := str(m, "from_path")
		if err != nil {
			return Need{}, err
		}
		paths = append(paths, p)
		if from != "" {
			paths = append(paths, from)
		}
	}
	n, err := pathNeeds(c.need([]string{name}), paths...)
	if err != nil {
		return Need{}, err
	}
	return withBody(n, body)
}

// headOwnerOK checks one side of a comparison or a pull request head: a branch of this
// repository, or OWNER:BRANCH with this repository's owner. Forgejo reads OWNER:BRANCH of
// another owner as that owner's fork, which aqmas cannot attribute.
func headOwnerOK(name, side string) error {
	o, rest, has := strings.Cut(side, ":")
	if !has {
		return nil
	}
	if strings.Contains(rest, ":") {
		return badReq("a branch is BRANCH or OWNER:BRANCH")
	}
	if !strings.EqualFold(o, name[:strings.IndexByte(name, '/')]) {
		return refused("OWNER:BRANCH of another owner names a fork aqmas cannot attribute")
	}
	return nil
}

// compare: GET /compare/{base...head}; a side in another owner's fork is refused.
func compare(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	spec := c.p["basehead"]
	sides := strings.SplitN(spec, "...", 2)
	if len(sides) != 2 {
		sides = strings.SplitN(spec, "..", 2)
	}
	for _, s := range sides {
		if err := headOwnerOK(name, s); err != nil {
			return Need{}, err
		}
	}
	return c.need([]string{name}), nil
}

// newPull: POST /pulls. The base is a branch of this repository; a head in another owner's
// fork is refused (Forgejo finds the fork itself, so aqmas cannot attribute it).
func newPull(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	head, _, err := str(body, "head")
	if err != nil {
		return Need{}, err
	}
	base, _, err := str(body, "base")
	if err != nil {
		return Need{}, err
	}
	if strings.Contains(base, ":") {
		return Need{}, badReq("base is a branch of this repository")
	}
	if err := headOwnerOK(name, head); err != nil {
		return Need{}, err
	}
	return withBody(c.need([]string{name}), body)
}

// issueLink: adding or removing an issue dependency or block. The body names the other issue
// by owner, repo and index; another repository is touched too.
func issueLink(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	owner, _, err := str(body, "owner")
	if err != nil {
		return Need{}, err
	}
	rname, _, err := str(body, "repo")
	if err != nil {
		return Need{}, err
	}
	repos := []string{name}
	switch {
	case owner == "" && rname == "":
	case owner == "" || rname == "":
		return Need{}, badReq("name the other issue's repository by owner and repo, or by neither")
	default:
		other, err := repoName(owner, rname)
		if err != nil {
			return Need{}, badReq("owner and repo are not a repository name")
		}
		if other, err = c.canonical(other); err != nil {
			return Need{}, err
		}
		repos = append(repos, other)
	}
	return withBody(c.need(repos), body)
}

// fork: POST /forks needs forks at read on the repository; the fork (the body's organization
// or the bot, and its name or the repository's) is a repository the call touches, so the grant
// must name it too (GitHub's rule, docs/GITHUB.md §3.3).
func fork(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(true)
	if err != nil {
		return Need{}, err
	}
	orgName, _, err := str(body, "organization")
	if err != nil {
		return Need{}, err
	}
	fname, _, err := str(body, "name")
	if err != nil {
		return Need{}, err
	}
	owner := orgName
	if owner == "" {
		owner = c.login
	}
	if fname == "" {
		fname = name[strings.IndexByte(name, '/')+1:]
	}
	target, err := repoName(owner, fname)
	if err != nil {
		return Need{}, badReq("the fork's owner and name are not a repository name")
	}
	n := Need{Repositories: []string{name, target}, Level: fjaccess.LevelRead, Caps: []string{capForks}, Write: true, Route: c.route()}
	return withBody(n, body)
}

// created is a repository creation: create, with the new repository named.
func (c *call) created(repos []string, body map[string]any) (Need, error) {
	return withBody(c.need(repos, capCreate), body)
}

// newRepo reads the new repository's name from the body (key) for owner.
func newRepo(owner string, body map[string]any, key string) (string, error) {
	n, _, err := str(body, key)
	if err != nil {
		return "", err
	}
	if n == "" {
		return "", badReq(key + " is required")
	}
	name, err := repoName(owner, n)
	if err != nil {
		return "", badReq("the new repository's owner and name are not a repository name")
	}
	return name, nil
}

// createForBot: POST /user/repos creates a repository owned by the bot.
func createForBot(c *call) (Need, error) {
	if !fjaccess.ValidOwner(c.login) {
		return Need{}, refused("the bot's login is unknown")
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	name, err := newRepo(c.login, body, "name")
	if err != nil {
		return Need{}, err
	}
	return c.created([]string{name}, body)
}

// createInOrg: POST /orgs/{org}/repos (and the older /org/{org}/repos).
func createInOrg(c *call) (Need, error) {
	o, err := c.ownerParam("org")
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	name, err := newRepo(o, body, "name")
	if err != nil {
		return Need{}, err
	}
	return c.created([]string{name}, body)
}

// migrate: POST /repos/migrate creates repo_owner/repo_name (repo_owner the bot when empty).
// Forgejo would take the owner from uid when repo_owner is empty; aqmas cannot resolve a user
// ID, so a non-zero uid is refused.
func migrate(c *call) (Need, error) {
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	if v, ok := field(body, "uid"); ok {
		num, isNum := v.(json.Number)
		if !isNum {
			return Need{}, badReq("uid must be a number")
		}
		if id, err := num.Int64(); err != nil || id != 0 {
			return Need{}, refused("name the owner by repo_owner, not uid")
		}
	}
	owner, _, err := str(body, "repo_owner")
	if err != nil {
		return Need{}, err
	}
	if owner == "" {
		owner = c.login
	}
	if !fjaccess.ValidOwner(strings.ToLower(owner)) {
		return Need{}, badReq("repo_owner is not a user or organisation name")
	}
	name, err := newRepo(owner, body, "repo_name")
	if err != nil {
		return Need{}, err
	}
	return c.created([]string{name}, body)
}

// generate: POST /repos/{o}/{r}/generate creates owner/name from the template in the path,
// which the call touches too.
func generate(c *call) (Need, error) {
	tmpl, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	owner, _, err := str(body, "owner")
	if err != nil {
		return Need{}, err
	}
	if owner == "" {
		return Need{}, badReq("owner is required")
	}
	name, err := newRepo(owner, body, "name")
	if err != nil {
		return Need{}, err
	}
	return c.created([]string{tmpl, name}, body)
}

// asWrite makes a read that creates a lasting credential (a runner registration token, which
// Forgejo makes on first use) a write: write level, audited as one.
func asWrite(r rule) rule {
	return func(c *call) (Need, error) {
		n, err := r(c)
		if err != nil {
			return n, err
		}
		n.Level, n.Write = fjaccess.LevelWrite, true
		return n, nil
	}
}

// refOK checks the form of a ref a branch, tag or release is made from: a branch or tag of this
// repository, by name (plain, refs/heads/ or refs/tags/), or the default branch when empty. A
// pull request's refs (refs/pull/, AGit refs/for/) and commit IDs are refused: they can carry
// workflow files no check has seen, and a branch or tag made from them is a push in this
// repository, which runs its workflows with its secrets. A name git could read as a commit ID
// is refused whether or not a branch or tag has it (hexLike, describeLike).
func refOK(field, ref string) error {
	r := ref
	for _, p := range []string{"refs/heads/", "refs/tags/"} {
		if strings.HasPrefix(r, p) {
			r = strings.TrimPrefix(r, p)
			break
		}
	}
	switch {
	case r == "" && ref == "":
		return nil
	case r == "" || strings.HasPrefix(r, "refs/") || strings.HasPrefix(r, "pull/") || strings.HasPrefix(r, "for/"):
		return refused(field + ": name a branch or tag of this repository (pull request refs are not accepted)")
	case strings.ContainsAny(r, "~^:@{}\\ ") || strings.Contains(r, "..") || !utf8.ValidString(r):
		return refused(field + ": name a branch or tag of this repository, not a revision expression")
	case hexLike(r) || describeLike(r):
		return refused(field + ": name a branch or tag of this repository, not a commit ID (a name of 4 or more hex digits, or ending in -g and hex digits, is read as one)")
	case badRefName(r):
		return refused(field + ": not the name of a branch or tag")
	}
	return nil
}

// badRefName reports a name no branch or tag has and that must not reach a lookup's path: an
// empty, "." or ".." segment, or a control character.
func badRefName(s string) bool {
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return hasControl(s)
}

// describeLike reports a string git reads as git-describe output: whatever ends in "-g" and an
// abbreviated commit ID names that commit, after refs/heads/ or refs/tags/ too when no ref has
// the name.
func describeLike(s string) bool {
	i := strings.LastIndex(s, "-g")
	return i >= 0 && hexLike(s[i+2:])
}

// hexLike reports a string that git could read as a commit ID: 4 or more hex digits, git's
// shortest abbreviation.
func hexLike(s string) bool {
	if len(s) < 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// sourceRef is the full name (refs/heads/NAME or refs/tags/NAME; a branch only unless tags) of
// the branch or tag of repo that field names in ref, or "" for an empty ref (the default
// branch). The form is checked (refOK) and Forgejo is asked whether the repository has that
// branch or tag: git reads a plain name in several ways (a ref of the same name outside
// refs/heads and refs/tags comes first) and a full name in one, so the full name is what the
// proxy forwards. A plain name is the branch when there is one, else the tag.
func (c *call) sourceRef(repo, field, ref string, tags bool) (string, error) {
	if err := refOK(field, ref); err != nil || ref == "" {
		return "", err
	}
	try := []string{"refs/heads/" + ref, "refs/tags/" + ref}
	if strings.HasPrefix(ref, "refs/") {
		try = []string{ref}
	}
	for _, full := range try {
		if !tags && strings.HasPrefix(full, "refs/tags/") {
			continue
		}
		ok, err := c.res.RefExists(c.ctx, repo, full)
		var rf *Refusal
		if errors.As(err, &rf) {
			return "", rf
		}
		if err != nil {
			return "", refused(field + ": the branch or tag could not be looked up, so what the call starts from cannot be checked")
		}
		if ok {
			return full, nil
		}
	}
	if !tags {
		return "", refused(field + ": the repository has no branch of that name")
	}
	return "", refused(field + ": the repository has no branch or tag of that name")
}

// setField puts v under name, in place of the member field finds there.
func setField(m map[string]any, name string, v any) {
	dropField(m, name)
	m[name] = v
}

// dropField removes the member field finds under name, null or not.
func dropField(m map[string]any, name string) {
	want := foldKey(name)
	for k := range m {
		if foldKey(k) == want || strings.ToLower(k) == name {
			delete(m, k)
		}
	}
}

// fromRef: creating a tag or a release, whose body names what it starts from (field). The
// body goes on with the branch's or tag's full name there.
func fromRef(field string) rule {
	return func(c *call) (Need, error) {
		name, err := c.pathRepo()
		if err != nil {
			return Need{}, err
		}
		body, err := c.object(false)
		if err != nil {
			return Need{}, err
		}
		v, _, err := str(body, field)
		if err != nil {
			return Need{}, err
		}
		full, err := c.sourceRef(name, field, v, true)
		if err != nil {
			return Need{}, err
		}
		if full != "" {
			setField(body, field, full)
		}
		return withBody(c.need([]string{name}), body)
	}
}

// newBranch: POST /branches starts from old_ref_name (a branch or tag) or the older
// old_branch_name (a branch), not both. Either goes on as old_ref_name with the full name, so
// the decision does not rest on how Forgejo reads the older field.
func newBranch(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	body, err := c.object(false)
	if err != nil {
		return Need{}, err
	}
	ref, _, err := str(body, "old_ref_name")
	if err != nil {
		return Need{}, err
	}
	old, _, err := str(body, "old_branch_name")
	if err != nil {
		return Need{}, err
	}
	field, tags := "old_ref_name", true
	switch {
	case ref != "" && old != "":
		return Need{}, badReq("name what the branch starts from in old_ref_name or old_branch_name, not both")
	case old != "":
		field, ref, tags = "old_branch_name", old, false
	}
	full, err := c.sourceRef(name, field, ref, tags)
	if err != nil {
		return Need{}, err
	}
	if full != "" {
		dropField(body, "old_branch_name")
		setField(body, "old_ref_name", full)
	}
	return withBody(c.need([]string{name}), body)
}

// mergePull: merging a pull request, or updating its head from its base, lands its changes in
// this repository as a push. When they touch a workflow file the call also needs workflows.
func mergePull(c *call) (Need, error) {
	name, err := c.pathRepo()
	if err != nil {
		return Need{}, err
	}
	n, err := positiveID(c.p["n"])
	if err != nil {
		return Need{}, badPath("not a pull request number")
	}
	files, err := c.res.PullFiles(c.ctx, name, n)
	if err != nil {
		return Need{}, refused("the pull request's changed files could not be read, so its workflow files cannot be checked")
	}
	return pathNeeds(c.need([]string{name}), files...)
}
