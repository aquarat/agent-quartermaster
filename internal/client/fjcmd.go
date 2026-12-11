package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// The curated `aqmas fj` commands (docs/FORGEJO.md §4): issues, pull requests and Actions
// runs, through a grant on one repository. Each prints plain text, or with --json what
// Forgejo answered.

// fjOne opens a session on exactly one repository.
func (e *Env) fjOne(ctx context.Context, o FJOptions, level string) (*fjSession, string, error) {
	_, c, err := e.authedClient()
	if err != nil {
		return nil, "", err
	}
	b, err := e.fjBinding(ctx, c, o.Item)
	if err != nil {
		return nil, "", err
	}
	repos := e.fjRepos(ctx, o, b, "")
	if len(repos) != 1 {
		return nil, "", &UsageError{Msg: "name one repository with --repo OWNER/NAME (or run in a clone of it)"}
	}
	ask, err := fjAsk(o, b, repos, level)
	if err != nil {
		return nil, "", err
	}
	g, err := e.fjGrant(ctx, c, b, ask, o)
	if err != nil {
		return nil, "", err
	}
	o2, n, _ := strings.Cut(repos[0], "/")
	return &fjSession{c: c, b: b, grant: g.ID}, "/repos/" + url.PathEscape(o2) + "/" + url.PathEscape(n), nil
}

// printJSON prints v indented (the --json output).
func (e *Env) printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.Stdout, string(b))
	return err
}

type fjUser struct {
	Login string `json:"login"`
}
type fjLabel struct {
	Name string `json:"name"`
}
type fjIssue struct {
	Number    int64     `json:"number"`
	Title     string    `json:"title"`
	State     string    `json:"state"`
	Body      string    `json:"body"`
	HTMLURL   string    `json:"html_url"`
	User      fjUser    `json:"user"`
	Labels    []fjLabel `json:"labels"`
	Comments  int       `json:"comments"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Pull requests
	Head *struct {
		Ref string `json:"ref"`
	} `json:"head,omitempty"`
	Base *struct {
		Ref string `json:"ref"`
	} `json:"base,omitempty"`
	Merged bool `json:"merged"`
}

func labelNames(ls []fjLabel) string {
	if len(ls) == 0 {
		return ""
	}
	n := make([]string, len(ls))
	for i, l := range ls {
		n[i] = sanitize(l.Name)
	}
	return " [" + strings.Join(n, ", ") + "]"
}

// FJListOptions filter a list.
type FJListOptions struct {
	State  string // open, closed, all
	Labels []string
	Limit  int
}

func (l FJListOptions) query(kind string) (string, error) {
	q := url.Values{}
	switch l.State {
	case "", "open", "closed", "all":
		if l.State != "" {
			q.Set("state", l.State)
		}
	default:
		return "", &UsageError{Msg: "--state is open, closed or all"}
	}
	limit := l.Limit
	if limit == 0 {
		limit = 30
	}
	if limit < 1 || limit > 50 {
		return "", &UsageError{Msg: "--limit is 1 to 50"}
	}
	q.Set("limit", strconv.Itoa(limit))
	if kind != "" {
		q.Set("type", kind)
	}
	if len(l.Labels) > 0 {
		q.Set("labels", strings.Join(l.Labels, ","))
	}
	return q.Encode(), nil
}

// ForgejoIssueList runs `aqmas fj issue list`.
func (e *Env) ForgejoIssueList(ctx context.Context, o FJOptions, l FJListOptions) error {
	query, err := l.query("issues")
	if err != nil {
		return err
	}
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var list []fjIssue
	if err := s.getJSON(ctx, base+"/issues", query, &list); err != nil {
		return err
	}
	if o.JSON {
		return e.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(e.Stdout, "no issues")
	}
	for _, i := range list {
		fmt.Fprintf(e.Stdout, "#%-5d %-6s %s%s\n", i.Number, i.State, sanitize(i.Title), labelNames(i.Labels))
	}
	return nil
}

// ForgejoIssueView runs `aqmas fj issue view N`.
func (e *Env) ForgejoIssueView(ctx context.Context, o FJOptions, n int64, comments bool) error {
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var i fjIssue
	if err := s.getJSON(ctx, base+"/issues/"+strconv.FormatInt(n, 10), "", &i); err != nil {
		return err
	}
	var cs []struct {
		User      fjUser    `json:"user"`
		Body      string    `json:"body"`
		CreatedAt time.Time `json:"created_at"`
	}
	if comments && i.Comments > 0 {
		if err := s.getJSON(ctx, base+"/issues/"+strconv.FormatInt(n, 10)+"/comments", "", &cs); err != nil {
			return err
		}
	}
	if o.JSON {
		return e.printJSON(map[string]any{"issue": i, "comments": cs})
	}
	fmt.Fprintf(e.Stdout, "#%d %s\nstate    %s\nauthor   %s\ncreated  %s\nlabels   %s\nurl      %s\n\n%s\n", i.Number, sanitizeLine(i.Title), i.State, sanitize(i.User.Login), i.CreatedAt.Local().Format(time.RFC3339), strings.Trim(labelNames(i.Labels), " []"), sanitize(i.HTMLURL), sanitizeText(i.Body))
	for _, c := range cs {
		fmt.Fprintf(e.Stdout, "\n--- %s, %s\n%s\n", sanitize(c.User.Login), c.CreatedAt.Local().Format(time.RFC3339), sanitizeText(c.Body))
	}
	if !comments && i.Comments > 0 {
		e.logf("%d comment(s): add --comments to read them", i.Comments)
	}
	return nil
}

// ForgejoIssueComment runs `aqmas fj issue comment N`.
func (e *Env) ForgejoIssueComment(ctx context.Context, o FJOptions, n int64, body string) error {
	if strings.TrimSpace(body) == "" {
		return &UsageError{Msg: "the comment is empty"}
	}
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelWrite)
	if err != nil {
		return err
	}
	var out struct {
		HTMLURL string `json:"html_url"`
	}
	if err := s.sendJSON(ctx, http.MethodPost, base+"/issues/"+strconv.FormatInt(n, 10)+"/comments", map[string]string{"body": body}, &out); err != nil {
		return err
	}
	fmt.Fprintln(e.Stdout, sanitize(out.HTMLURL))
	return nil
}

// ForgejoIssueState runs `aqmas fj issue close|reopen N`.
func (e *Env) ForgejoIssueState(ctx context.Context, o FJOptions, n int64, state string) error {
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelWrite)
	if err != nil {
		return err
	}
	var i fjIssue
	if err := s.sendJSON(ctx, http.MethodPatch, base+"/issues/"+strconv.FormatInt(n, 10), map[string]string{"state": state}, &i); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "#%d %s: %s\n", i.Number, i.State, sanitize(i.HTMLURL))
	return nil
}

// ForgejoPRList runs `aqmas fj pr list`.
func (e *Env) ForgejoPRList(ctx context.Context, o FJOptions, l FJListOptions) error {
	query, err := l.query("")
	if err != nil {
		return err
	}
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var list []fjIssue
	if err := s.getJSON(ctx, base+"/pulls", query, &list); err != nil {
		return err
	}
	if o.JSON {
		return e.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(e.Stdout, "no pull requests")
	}
	for _, p := range list {
		state := p.State
		if p.Merged {
			state = "merged"
		}
		head, base := "", ""
		if p.Head != nil && p.Base != nil {
			head, base = p.Head.Ref, p.Base.Ref
		}
		fmt.Fprintf(e.Stdout, "#%-5d %-6s %s (%s → %s)%s\n", p.Number, state, sanitize(p.Title), sanitize(head), sanitize(base), labelNames(p.Labels))
	}
	return nil
}

// ForgejoPRView runs `aqmas fj pr view N`.
func (e *Env) ForgejoPRView(ctx context.Context, o FJOptions, n int64) error {
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var p fjIssue
	if err := s.getJSON(ctx, base+"/pulls/"+strconv.FormatInt(n, 10), "", &p); err != nil {
		return err
	}
	if o.JSON {
		return e.printJSON(p)
	}
	state := p.State
	if p.Merged {
		state = "merged"
	}
	head, b := "", ""
	if p.Head != nil && p.Base != nil {
		head, b = p.Head.Ref, p.Base.Ref
	}
	fmt.Fprintf(e.Stdout, "#%d %s\nstate    %s\nbranches %s → %s\nauthor   %s\nurl      %s\n\n%s\n", p.Number, sanitizeLine(p.Title), state, sanitize(head), sanitize(b), sanitize(p.User.Login), sanitize(p.HTMLURL), sanitizeText(p.Body))
	return nil
}

// ForgejoPRCreate runs `aqmas fj pr create`.
func (e *Env) ForgejoPRCreate(ctx context.Context, o FJOptions, head, base, title, body string) error {
	if head == "" || base == "" || strings.TrimSpace(title) == "" {
		return &UsageError{Msg: "--head, --base and --title are required"}
	}
	s, repo, err := e.fjOne(ctx, o, fjaccess.LevelWrite)
	if err != nil {
		return err
	}
	var p fjIssue
	if err := s.sendJSON(ctx, http.MethodPost, repo+"/pulls", map[string]string{"head": head, "base": base, "title": title, "body": body}, &p); err != nil {
		return err
	}
	fmt.Fprintln(e.Stdout, sanitize(p.HTMLURL))
	return nil
}

type fjRun struct {
	ID         int64     `json:"id"`
	Index      int64     `json:"index_in_repo"`
	Title      string    `json:"title"`
	Status     string    `json:"status"`
	Event      string    `json:"event"`
	PrettyRef  string    `json:"prettyref"`
	CommitSHA  string    `json:"commit_sha"`
	HTMLURL    string    `json:"html_url"`
	WorkflowID string    `json:"workflow_id"`
	Created    time.Time `json:"created"`
	Duration   int64     `json:"duration"`
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// ForgejoRunList runs `aqmas fj run list`.
func (e *Env) ForgejoRunList(ctx context.Context, o FJOptions, limit int) error {
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 50 {
		return &UsageError{Msg: "--limit is 1 to 50"}
	}
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var out struct {
		Runs []fjRun `json:"workflow_runs"`
	}
	if err := s.getJSON(ctx, base+"/actions/runs", "limit="+strconv.Itoa(limit), &out); err != nil {
		return err
	}
	if o.JSON {
		return e.printJSON(out.Runs)
	}
	if len(out.Runs) == 0 {
		fmt.Fprintln(e.Stdout, "no runs")
	}
	for _, r := range out.Runs {
		fmt.Fprintf(e.Stdout, "%-8d %-9s %-18s %-12s %s  %s\n", r.ID, sanitize(r.Status), sanitize(r.WorkflowID), sanitize(r.PrettyRef), shortSHA(sanitize(r.CommitSHA)), sanitize(r.Title))
	}
	return nil
}

// ForgejoRunView runs `aqmas fj run view ID`: the run and its jobs.
func (e *Env) ForgejoRunView(ctx context.Context, o FJOptions, id int64) error {
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	var r fjRun
	if err := s.getJSON(ctx, base+"/actions/runs/"+strconv.FormatInt(id, 10), "", &r); err != nil {
		return err
	}
	var jobs []struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := s.getJSON(ctx, base+"/actions/runs/"+strconv.FormatInt(id, 10)+"/jobs", "", &jobs); err != nil {
		return err
	}
	if o.JSON {
		return e.printJSON(map[string]any{"run": r, "jobs": jobs})
	}
	fmt.Fprintf(e.Stdout, "run      %d (#%d) %s\nstatus   %s\nworkflow %s\nevent    %s on %s at %s\nurl      %s\n", r.ID, r.Index, sanitizeLine(r.Title), sanitize(r.Status), sanitize(r.WorkflowID), sanitize(r.Event), sanitize(r.PrettyRef), shortSHA(sanitize(r.CommitSHA)), sanitize(r.HTMLURL))
	for _, j := range jobs {
		fmt.Fprintf(e.Stdout, "job      %-8d %-9s %s\n", j.ID, sanitize(j.Status), sanitize(j.Name))
	}
	if len(jobs) > 0 {
		e.logf("a job's log: aqmas fj run log JOB_ID")
	}
	return nil
}

// ForgejoRunLog runs `aqmas fj run log JOB`: the job's log as plain text.
func (e *Env) ForgejoRunLog(ctx context.Context, o FJOptions, job int64) error {
	s, base, err := e.fjOne(ctx, o, fjaccess.LevelRead)
	if err != nil {
		return err
	}
	_, _, data, err := s.call(ctx, http.MethodGet, base+"/actions/jobs/"+strconv.FormatInt(job, 10)+"/logs", "", http.Header{"Accept": {"text/plain"}}, nil)
	if err != nil {
		return err
	}
	_, err = e.Stdout.Write([]byte(sanitizeText(string(data))))
	return err
}

// sanitizeLine is sanitize for one line of text.
func sanitizeLine(s string) string { return sanitize(strings.ReplaceAll(s, "\n", " ")) }

// sanitizeText keeps newlines and tabs and replaces other control and bidirectional
// characters, for multi-line text from Forgejo (issue bodies, logs).
func sanitizeText(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = sanitizeKeepTabs(strings.TrimSuffix(l, "\r"))
	}
	return strings.Join(lines, "\n")
}

func sanitizeKeepTabs(s string) string {
	parts := strings.Split(s, "\t")
	for i, p := range parts {
		parts[i] = sanitizeUnlimited(p)
	}
	return strings.Join(parts, "\t")
}

// sanitizeUnlimited is sanitize without its length cut.
func sanitizeUnlimited(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == ' ' || r == ' ' || (r >= '‪' && r <= '‮') || (r >= '⁦' && r <= '⁩'):
			b.WriteRune('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
