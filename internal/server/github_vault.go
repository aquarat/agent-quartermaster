package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The owner's side of GitHub items (docs/API.md "GitHub proxy"): the token check, the Vault
// actions github-create, -replace, -bounds, -approve, -deny, -revoke and -standing-revoke.

func (s *Server) githubWebRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/github/check", s.ghCheck)
	s.sealedEndpoint(m, "POST /api/ui/github/recheck", s.ghRecheck)
}

// ghCheck opens the pasted tokens (sealed to a vault attempt), asks GitHub who they are, and
// keeps the answer with the attempt for the tap that names it.
func (s *Server) ghCheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set        string `json:"set_id"`
		Attempt    string `json:"attempt_id"`
		Enc        string `json:"enc"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !catalogueID.MatchString(in.Set) {
		return nil, errBad("invalid set id")
	}
	if err := s.store.Tx(ctx, func(q *store.Q) error { _, err := s.vaultOwner(ctx, q, sess); return err }); err != nil {
		return nil, err
	}
	p, err := s.submit(sess, vaultChoice{Attempt: in.Attempt, Enc: in.Enc, Ciphertext: in.Ciphertext}, "github-pat", in.Set)
	if err != nil {
		return nil, err
	}
	toks, err := s.openGHPacket(p, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { toks.Main, toks.Workflow = "", "" }()
	out := api.GHCheck{Workflow: api.GHTokenRecord{Scopes: []string{}}, Warnings: []string{}}
	if out.Login, out.UserID, out.Main, err = s.ghCheckToken(ctx, toks.Main); err != nil {
		return nil, err
	}
	if toks.Workflow != "" {
		login, id, rec, err := s.ghCheckToken(ctx, toks.Workflow)
		if err != nil {
			return nil, err
		}
		if id != out.UserID || login != out.Login {
			return nil, errBad("the two tokens belong to different GitHub users")
		}
		if !slices.Contains(rec.Scopes, "workflow") {
			out.Warnings = append(out.Warnings, "the workflow token has no workflow scope: it adds nothing")
		}
		out.Workflow = rec
	}
	if len(out.Main.Scopes) == 0 {
		out.Warnings = append(out.Warnings, "GitHub reported no scopes for the main token: a fine-grained token, or a classic one made without scopes; aqmas needs a classic token with the recommended scopes")
	}
	if slices.Contains(out.Main.Scopes, "workflow") {
		out.Warnings = append(out.Warnings, "the main token has the workflow scope: ordinary write grants can then change workflow files; prefer a main token without it and a separate workflow token")
	}
	for _, rec := range []api.GHTokenRecord{out.Main, out.Workflow} {
		if t, err := time.Parse(time.RFC3339, rec.ExpiresAt); err == nil && t.Before(s.now().Add(ghaccess.TokenExpiryWarnDays*24*time.Hour)) {
			out.Warnings = append(out.Warnings, "a token expires on "+rec.ExpiresAt)
		}
	}
	if !s.seal.vault.setGH(s.now(), sess, in.Attempt, &out) {
		return nil, errConflict("upload attempt expired; start again")
	}
	return out, nil
}

func (s *Server) openGHPacket(p *vaultPending, attempt, set string) (ghTokens, error) {
	var t ghTokens
	aad, err := s.vaultUploadAAD(attempt, set)
	if err != nil {
		return t, err
	}
	b, err := p.recipient.Open(s.vaultInfo("github-pat"), aad, p.enc, p.ct)
	if err != nil {
		return t, errBad("the sealed tokens could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Main     *string `json:"main"`
		Workflow *string `json:"workflow"`
	}
	if json.Unmarshal(b, &in) != nil || in.Main == nil || in.Workflow == nil {
		return t, errBad("invalid token packet")
	}
	t.Main, t.Workflow = strings.TrimSpace(*in.Main), strings.TrimSpace(*in.Workflow)
	for _, x := range []string{t.Main, t.Workflow} {
		if len(x) > 255 || strings.ContainsFunc(x, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return ghTokens{}, errBad("a token is one line of printable ASCII")
		}
	}
	if t.Main == "" {
		return ghTokens{}, errBad("the main token is required")
	}
	return t, nil
}

// asSorted turns a struct into nested maps, so that the review JSON sorts its keys.
func asSorted(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func ghTokenMeta(r api.GHTokenRecord) any {
	if r.Scopes == nil {
		r.Scopes = []string{}
	}
	return asSorted(r)
}

// ghBoundsChoice validates bounds an owner chose.
func ghBoundsChoice(b *ghaccess.Bounds, workflows bool) (ghaccess.Bounds, error) {
	if b == nil {
		return ghaccess.Bounds{}, errBad("bounds required")
	}
	x := *b
	if x.Repositories == nil || x.Levels == nil || x.Caps == nil {
		return x, errBad("bounds need repositories, levels and caps")
	}
	if err := x.Validate(workflows); err != nil {
		return x, errBad(err.Error())
	}
	return x, nil
}

// reviewGitHub builds the signed metadata of the github-* Vault actions.
func (s *Server) reviewGitHub(ctx context.Context, q *store.Q, sess string, owner func(string) error, c *vaultChoice, begin bool) (map[string]any, error) {
	now := s.now()
	switch c.Action {
	case "github-create":
		t, err := q.VaultService(ctx, c.Service)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if !catalogueID.MatchString(c.ID) || !config.ValidName(c.Slug) || !catalogueTitle.MatchString(c.Title) || strings.TrimSpace(c.Title) != c.Title {
			return nil, errBad("invalid GitHub item")
		}
		if free, err := q.SetSlugFree(ctx, t.ServiceID, c.ID, c.Slug); err != nil || !free {
			return nil, errConflict("a set with that name or ID exists; reload")
		}
		if err = s.canWrite(ctx, q, "signer", c.ID, t.OrgID); err != nil {
			return nil, err
		}
		p := s.seal.vault.get(now, sess, c.Attempt, false)
		if p == nil || p.purpose != "github-pat" || p.target != c.ID || p.gh == nil {
			return nil, errConflict("the token check expired; paste the tokens again")
		}
		chk := p.gh
		wf := chk.Workflow.Digest != "" || slices.Contains(chk.Main.Scopes, "workflow")
		bounds, err := ghBoundsChoice(c.Bounds, wf)
		if err != nil {
			return nil, err
		}
		if err = s.itemCapWithin(bounds.StandingCap, 0); err != nil {
			return nil, err
		}
		t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Revision = c.ID, c.Slug, c.Title, api.KindGitHub, 0
		m := targetFields(t)
		m["attempt_id"], m["recipient"], m["login"], m["user_id"] = c.Attempt, encodeID(p.recipient.Public()), chk.Login, chk.UserID
		m["main"], m["workflow"], m["bounds"], m["result_revision"] = ghTokenMeta(chk.Main), ghTokenMeta(chk.Workflow), asSorted(bounds), 0
		return m, nil
	case "github-replace", "github-bounds":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if t.Kind != api.KindGitHub {
			return nil, errBad("not a GitHub item")
		}
		g, err := q.GitHubItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		m := targetFields(t)
		m["login"] = g.Login
		if c.Action == "github-bounds" {
			bounds, err := ghBoundsChoice(c.Bounds, g.WorkflowCapable())
			if err != nil {
				return nil, err
			}
			if err = s.itemCapWithin(bounds.StandingCap, g.Bounds.StandingCap); err != nil {
				return nil, err
			}
			m["old_bounds"], m["bounds"], m["result_revision"] = asSorted(g.Bounds), asSorted(bounds), t.Revision+1
			return m, nil
		}
		p := s.seal.vault.get(now, sess, c.Attempt, false)
		if p == nil || p.purpose != "github-pat" || p.target != t.SetID || p.gh == nil {
			return nil, errConflict("the token check expired; paste the tokens again")
		}
		chk := p.gh
		if chk.UserID != g.UserID {
			return nil, errBad("the new tokens belong to another GitHub user: make a new item for them")
		}
		wf := chk.Workflow.Digest != "" || slices.Contains(chk.Main.Scopes, "workflow")
		if slices.Contains(g.Bounds.Caps, ghaccess.CapWorkflows) && !wf {
			return nil, errBad("the new tokens cannot change workflow files: remove the workflows capability from the bounds first")
		}
		m["attempt_id"], m["recipient"], m["user_id"] = c.Attempt, encodeID(p.recipient.Public()), g.UserID
		m["old_main_digest"], m["old_workflow_digest"] = g.Main.Digest, g.Workflow.Digest
		m["main"], m["workflow"], m["result_revision"] = ghTokenMeta(chk.Main), ghTokenMeta(chk.Workflow), t.Revision+1
		return m, nil
	case "github-approve", "github-deny", "github-revoke", "github-standing-revoke":
		v, err := q.GHRequest(ctx, c.ID, false)
		if err != nil {
			return nil, err
		}
		if err = owner(v.Binding.Org); err != nil {
			return nil, err
		}
		t, err := q.VaultSet(ctx, v.Binding.Set)
		if err != nil || t.Kind != api.KindGitHub {
			return nil, errConflict("the GitHub item is no longer available")
		}
		g, err := q.GitHubItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		nowMS := now.UnixMilli()
		switch c.Action {
		case "github-approve", "github-deny":
			if v.Status != "pending" || v.Deadline <= nowMS {
				return nil, errConflict("decision no longer available")
			}
			// Only an approval needs the binding the request was made under; a denial stays
			// possible when the item, its bounds or the host's admission changed meanwhile
			// (it grants nothing, and it removes the card).
			if c.Action == "github-approve" {
				b, err := q.GitHubBinding(ctx, v.HostID, v.Binding.Path, now)
				if err != nil || !ghBindingEqual(b, v.Binding) {
					return nil, errConflict("the item, its bounds or the host's admission changed; the request must be made again")
				}
			}
		case "github-revoke":
			if v.Status != "approved" || v.Until <= nowMS && v.StandingUntil <= nowMS {
				return nil, errConflict("nothing left to revoke")
			}
		case "github-standing-revoke":
			if v.Status != "approved" || v.StandingUntil <= nowMS {
				return nil, errConflict("no live don't-ask-again rule")
			}
		}
		m := targetFields(t)
		m["request_id"], m["host"], m["enrollment"], m["address"], m["class"] = v.ID, v.Binding.Host, v.Binding.Enrollment, v.Peer, v.Binding.Class
		m["admission_generation"], m["policy_revision"], m["service_revision"], m["login"] = v.Binding.AdmissionGeneration, v.Binding.PolicyRevision, v.Binding.ServiceRevision, v.Binding.Login
		m["requested_repositories"], m["requested_level"], m["requested_caps"], m["requested_ttl_seconds"] = v.Ask.Repositories, v.Ask.Level, v.Ask.Caps, v.TTL
		m["soft_cap_seconds"] = v.Binding.SoftCapSeconds
		var a ghaccess.Access
		ttl, standing := 0, 0
		switch c.Action {
		case "github-approve":
			a = ghaccess.Access{Repositories: ghaccess.SortedSet(c.Repositories), Level: c.Level, Caps: ghaccess.SortedSet(c.Caps)}
			if !slices.Equal(a.Repositories, c.Repositories) || !slices.Equal(a.Caps, c.Caps) {
				return nil, errBad("repositories and capabilities must be sorted and distinct")
			}
			for _, r := range a.Repositories {
				if !slices.Contains(v.Ask.Repositories, r) {
					return nil, errBad("approve only repositories the host asked for")
				}
			}
			for _, x := range a.Caps {
				if !slices.Contains(v.Ask.Caps, x) {
					return nil, errBad("approve only capabilities the host asked for")
				}
			}
			if r := ghaccess.LevelRank(a.Level); r < 0 || r > ghaccess.LevelRank(v.Ask.Level) {
				return nil, errBad("the level can only be lowered")
			}
			if len(a.Repositories) == 0 && len(a.Caps) == 0 {
				return nil, errBad("leave at least one repository or capability, or deny")
			}
			ttl, standing = c.TTL, c.StandingSeconds
			maxTTL := v.TTL
			if a.HighRisk() {
				maxTTL = min(maxTTL, ghaccess.HighRiskMaxSeconds)
			}
			if ttl < ghaccess.MinTTLSeconds || ttl > maxTTL {
				return nil, errBad(fmt.Sprintf("the TTL is 60 to %d seconds", maxTTL))
			}
			if standing != 0 && (a.HighRisk() || standing < 60 || standing > g.Bounds.StandingCap || !s.standingWithinCeiling(standing) || standing%60 != 0) {
				return nil, errBad("don't ask again is not available for this request at that length")
			}
		case "github-deny":
			a = ghaccess.Access{Repositories: []string{}, Level: "", Caps: []string{}}
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Repositories) != 0 || len(c.Caps) != 0 || c.Level != "" {
				return nil, errBad("a denial carries no choices")
			}
		default:
			a, ttl = v.Granted, v.GTTL
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Repositories) != 0 || len(c.Caps) != 0 || c.Level != "" {
				return nil, errBad("a revocation carries no choices")
			}
			if c.Action == "github-standing-revoke" {
				m["standing_until"] = v.StandingUntil
			}
		}
		if a.Repositories == nil {
			a.Repositories = []string{}
		}
		if a.Caps == nil {
			a.Caps = []string{}
		}
		m["repositories"], m["level"], m["caps"], m["high_risk"] = a.Repositories, a.Level, a.Caps, a.HighRisk()
		m["ttl_seconds"], m["standing_seconds"], m["beyond_soft_cap"] = ttl, standing, ttl > v.Binding.SoftCapSeconds
		return m, nil
	}
	return nil, errBad("unknown vault action")
}

// ghNeeds: approving opens the item's bucket for the grant, a new rule, and re-arms the
// item's live rules.
func (s *Server) ghNeeds(ctx context.Context, q *store.Q, c vaultChoice) ([]bucketNeed, error) {
	if c.Action != "github-approve" {
		return nil, nil
	}
	v, err := q.GHRequest(ctx, c.ID, false)
	if err != nil {
		return nil, err
	}
	row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
	if err != nil {
		return nil, err
	}
	now := s.now()
	holds := []bucketHold{ghGrantHold(v.ID, now.Add(secs(c.TTL)))}
	if c.StandingSeconds > 0 {
		holds = append(holds, ghStandingHold(v.ID, now.Add(secs(c.StandingSeconds))))
	}
	rules, err := q.GHRules(ctx, v.Binding.Set, now)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		h := ghStandingHold(r.ID, time.UnixMilli(r.StandingUntil))
		h.Reason = "re-arms GitHub don't-ask-again rule " + ref(r.ID)
		h.Many = "re-arms %d GitHub don't-ask-again rules"
		holds = append(holds, h)
	}
	return []bucketNeed{s.need(row, holds...)}, nil
}

// applyGitHub applies a github-* action inside the finish transaction.
func (s *Server) applyGitHub(ctx context.Context, q *store.Q, sess, action, id string, f vaultFinishFields, now time.Time) (out any, object, detail, note string, err error) {
	out = api.OK{OK: true}
	switch action {
	case "github-create", "github-replace":
		p := s.seal.vault.get(now, sess, f.Attempt, false)
		if p == nil || p.gh == nil {
			return nil, "", "", "", errConflict("the token check expired; paste the tokens again")
		}
		toks, err := s.openGHPacket(p, f.Attempt, id)
		if err != nil {
			return nil, "", "", "", err
		}
		defer func() { toks.Main, toks.Workflow = "", "" }()
		if ghDigest(toks.Main) != p.gh.Main.Digest || ghDigest(toks.Workflow) != p.gh.Workflow.Digest {
			return nil, "", "", "", errConflict("the tokens changed; check them again")
		}
		inner, _ := json.Marshal(toks)
		defer clear(inner)
		if action == "github-create" {
			t, err := q.VaultService(ctx, f.Service)
			if err != nil {
				return nil, "", "", "", err
			}
			pub := seal.RandomID()
			t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Scheme, t.PublicKey, t.Origin = id, f.Slug, f.Title, api.KindGitHub, store.GitHubScheme, pub[:], "imported"
			row, err := s.ensureSetBucket(ctx, q, "signer", t.SetID, t.OrgID)
			if err != nil {
				return nil, "", "", "", err
			}
			plain, err := json.Marshal(signerSecret{Scheme: store.GitHubScheme, Private: inner})
			if err != nil {
				return nil, "", "", "", err
			}
			rec, err := s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
			clear(plain)
			if err != nil {
				return nil, "", "", "", err
			}
			blob := seal.RandomID()
			g := store.GHItem{Login: p.gh.Login, UserID: p.gh.UserID, Main: p.gh.Main, Workflow: p.gh.Workflow, Bounds: *f.Bounds}
			if err = q.CreateGitHubItem(ctx, t, store.CipherRecord{Blob: blob[:], Payload: rec, Wrap: row.ID}, g, now); err != nil {
				return nil, "", "", "", errConflict("a set with that name or ID exists; reload")
			}
			out = map[string]any{"set_id": t.SetID, "path": t.Path(), "login": g.Login}
			return out, "set:" + t.SetID, fmt.Sprintf("%s login=%s main=%s workflow=%s", t.Path(), g.Login, g.Main.Digest, g.Workflow.Digest), fmt.Sprintf("Created GitHub item %s (%s)", t.Path(), g.Login), nil
		}
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		g, err := q.GitHubItem(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		scheme, public, crec, err := q.SignerKey(ctx, id)
		if err != nil || scheme != store.GitHubScheme {
			return nil, "", "", "", errConflict("the GitHub item changed; reload")
		}
		row, err := s.setRow(ctx, q, "signer", id)
		if err != nil || string(crec.Wrap) != string(row.ID) {
			return nil, "", "", "", errConflict("the GitHub item is not sealed to its bucket")
		}
		t.Scheme, t.PublicKey = scheme, public
		plain, err := json.Marshal(signerSecret{Scheme: store.GitHubScheme, Private: inner})
		if err != nil {
			return nil, "", "", "", err
		}
		rec, err := s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
		clear(plain)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.ReplaceGitHubTokens(ctx, id, t.Revision, rec, p.gh.Main, p.gh.Workflow, g.Bounds, now); err != nil {
			return nil, "", "", "", errConflict("the GitHub item changed; reload")
		}
		return out, "set:" + id, fmt.Sprintf("%s login=%s main=%s workflow=%s was=%s,%s", t.Path(), g.Login, p.gh.Main.Digest, p.gh.Workflow.Digest, g.Main.Digest, g.Workflow.Digest), fmt.Sprintf("Replaced the tokens of %s", t.Path()), nil
	case "github-bounds":
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.SetGitHubBounds(ctx, id, t.Revision, *f.Bounds); err != nil {
			return nil, "", "", "", errConflict("the GitHub item changed; reload")
		}
		b, _ := json.Marshal(f.Bounds)
		return out, "set:" + id, fmt.Sprintf("%s bounds=%s", t.Path(), b), fmt.Sprintf("Changed the bounds of %s", t.Path()), nil
	case "github-approve":
		v, err := q.GHRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		a := ghaccess.Access{Repositories: f.Repositories, Level: f.Level, Caps: f.Caps}
		standing := int64(0)
		if f.StandingSeconds > 0 {
			standing = now.Add(secs(f.StandingSeconds)).UnixMilli()
		}
		if err = q.DecideGH(ctx, id, "approved", ids.New(), a, f.TTL, now.Add(secs(f.TTL)).UnixMilli(), standing); err != nil {
			return nil, "", "", "", err
		}
		return out, "request:" + id, fmt.Sprintf("%s host=%s ttl=%d standing=%d %s", v.Binding.Path, v.Binding.Host, f.TTL, f.StandingSeconds, ghAccessText(a)), fmt.Sprintf("Approved GitHub %s for %s", ghAccessText(a), v.Binding.Host), nil
	case "github-deny", "github-revoke", "github-standing-revoke":
		v, err := q.GHRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		ended := ""
		switch action {
		case "github-deny":
			err = q.DecideGH(ctx, id, "denied", "", ghaccess.Access{}, 0, 0, 0)
		case "github-revoke":
			err = q.EndGH(ctx, id)
			s.seal.pool.release("gh:"+id, "ghstanding:"+id)
			if err == nil && v.Rule != "" {
				// The rule that approved this grant ends with it, as the rule its own approval
				// made does: otherwise the host's next request would be approved again at once.
				if err = q.StopGHStanding(ctx, v.Rule, now); err == nil {
					ended = " rule_ended=" + v.Rule
				} else if errors.Is(err, store.ErrConflict) {
					err = nil // that rule had ended already
				}
				s.seal.pool.release("ghstanding:" + v.Rule)
			}
		default:
			err = q.StopGHStanding(ctx, id, now)
			s.seal.pool.release("ghstanding:" + id)
		}
		if err != nil {
			return nil, "", "", "", errConflict("the request changed; reload")
		}
		return out, "request:" + id, v.Binding.Path + " host=" + v.Binding.Host + ended, fmt.Sprintf("GitHub for %s: %s", v.Binding.Host, strings.TrimPrefix(action, "github-")), nil
	}
	return nil, "", "", "", errBad("unknown vault action")
}

// vaultFinishFields are the signed metadata fields a finish rebuilds a choice from.
type vaultFinishFields struct {
	Attempt         string           `json:"attempt_id"`
	Service         string           `json:"service_id"`
	Slug            string           `json:"set_slug"`
	Title           string           `json:"set_title"`
	TTL             int              `json:"ttl_seconds"`
	Bounds          *ghaccess.Bounds `json:"bounds"`
	Repositories    []string         `json:"repositories"`
	Level           string           `json:"level"`
	Caps            []string         `json:"caps"`
	StandingSeconds int              `json:"standing_seconds"`
	// StandingPerHour is a signing rule's signed hourly cap on signatures (sign-approve).
	StandingPerHour int `json:"standing_signatures_per_hour"`
}

// ghChoice rebuilds a github-* choice from signed metadata.
func ghChoice(action, id string, f vaultFinishFields) vaultChoice {
	c := vaultChoice{Action: action, ID: id, Attempt: f.Attempt}
	switch action {
	case "github-create":
		c.Service, c.Slug, c.Title, c.Bounds = f.Service, f.Slug, f.Title, f.Bounds
	case "github-bounds":
		c.Bounds = f.Bounds
	case "github-approve":
		c.Repositories, c.Level, c.Caps, c.TTL, c.StandingSeconds = f.Repositories, f.Level, f.Caps, f.TTL, f.StandingSeconds
	}
	return c
}

// ghOwnerList is the Vault state's GitHub requests, grants and rules.
func (s *Server) ghOwnerList(ctx context.Context, q *store.Q) ([]api.GHOwnerRequest, error) {
	now := s.now()
	if err := q.SweepGitHub(ctx, now); err != nil {
		return nil, err
	}
	rs, err := q.GHLive(ctx, now)
	if err != nil {
		return nil, err
	}
	items, err := q.GitHubItems(ctx)
	if err != nil {
		return nil, err
	}
	out := []api.GHOwnerRequest{}
	for _, v := range rs {
		g := items[v.Binding.Set]
		o := api.GHOwnerRequest{ID: v.ID, Ref: ref(v.ID), Kind: api.KindGitHub, Status: v.Status, Path: v.Binding.Path, SetID: v.Binding.Set, Host: v.Binding.Host, Address: v.Peer, Reason: v.Reason,
			Enrollment: v.Binding.Enrollment, Class: v.Binding.Class, AdmissionGeneration: v.Binding.AdmissionGeneration, PolicyRevision: v.Binding.PolicyRevision, ServiceRevision: v.Binding.ServiceRevision, Login: v.Binding.Login,
			CreatedAt: v.Created, ExpiresAt: v.Deadline, Repositories: v.Ask.Repositories, Level: v.Ask.Level, Caps: v.Ask.Caps, TTLSeconds: v.TTL, HighRisk: v.Ask.HighRisk(),
			SoftCapSeconds: v.Binding.SoftCapSeconds, StandingCapSeconds: s.itemCapOffered(g.Bounds.StandingCap), Calls: v.Calls, Writes: v.Writes, ApprovedByRule: v.Rule,
			MainHasWorkflowScope: slices.Contains(g.Main.Scopes, "workflow")}
		if v.Status == "approved" {
			o.GrantRepositories, o.GrantLevel, o.GrantCaps, o.GrantTTLSeconds, o.Until = v.Granted.Repositories, v.Granted.Level, v.Granted.Caps, v.GTTL, v.Until
			if v.StandingUntil > now.UnixMilli() {
				o.StandingUntil = v.StandingUntil
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// ghLiveHolds are the holds the live grants and rules of an item's bucket need.
func (s *Server) ghLiveHolds(ctx context.Context, q *store.Q, set string) ([]bucketHold, error) {
	now := s.now()
	rs, err := q.GHLive(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []bucketHold
	for _, v := range rs {
		if v.Binding.Set != set || v.Status != "approved" {
			continue
		}
		if v.Until > now.UnixMilli() {
			out = append(out, ghGrantHold(v.ID, time.UnixMilli(v.Until)))
		}
		if v.StandingUntil > now.UnixMilli() {
			out = append(out, ghStandingHold(v.ID, time.UnixMilli(v.StandingUntil)))
		}
	}
	return out, nil
}

// ghHoldLive reports whether a gh: or ghstanding: hold is still justified.
func (s *Server) ghHoldLive(ctx context.Context, q *store.Q, kind, id string) bool {
	v, err := q.GHRequest(ctx, id, false)
	if err != nil {
		return false
	}
	now := s.now().UnixMilli()
	if kind == "gh" {
		return v.Status == "approved" && v.Until > now
	}
	return v.Status == "approved" && v.StandingUntil > now
}

// ghItemView is the GitHub part of a Vault set view.
type ghItemView struct {
	Login     string            `json:"login"`
	UserID    int64             `json:"user_id"`
	Main      api.GHTokenRecord `json:"main"`
	Workflow  api.GHTokenRecord `json:"workflow"`
	Bounds    ghaccess.Bounds   `json:"bounds"`
	CheckedAt int64             `json:"checked_at"`
}
