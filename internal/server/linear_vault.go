package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The owner's side of Linear items (docs/LINEAR.md): the key check, "check again", and the
// Vault actions linear-create, -key, -bounds, -approve, -deny, -revoke and -standing-revoke.

// linPurpose is the upload purpose (and HPKE info) of a pasted Linear key.
const linPurpose = "linear-key"

// linCheckQuery is the one query the broker makes to learn who a key acts as, the workspace
// and the teams it reaches.
const linCheckQuery = `query AqmasCheck { viewer { id name admin } organization { id name urlKey } teams(first: 250) { nodes { id key name } pageInfo { hasNextPage } } }`

// linRecheckEvery is the shortest interval between two "Check again" of one item.
const linRecheckEvery = 10 * time.Second

var (
	linIDRE      = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)
	linTeamKeyRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,20}$`)
	linURLKeyRE  = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

func (s *Server) linearWebRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/linear/check", s.linCheck)
	s.sealedEndpoint(m, "POST /api/ui/linear/recheck", s.linRecheck)
}

// linName is a name Linear gave, fit for a card: one line, printable, at most 200 characters.
func linName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 200 || hasControl(s, false) {
		return "", false
	}
	return s, true
}

// linProbeError is a failed probe: why (refused, linear_error, unreachable) and the
// owner-facing message.
type linProbeError struct {
	Status string
	Msg    string
}

func (e *linProbeError) Error() string { return e.Msg }

// linProbe asks Linear who a key is: the user it acts as, the workspace and the teams it
// reaches.
func (s *Server) linProbe(ctx context.Context, key string) (api.LinCheck, error) {
	out := api.LinCheck{Digest: linDigest(key), Teams: []linaccess.Team{}, Warnings: []string{}}
	var data struct {
		Viewer struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Admin bool   `json:"admin"`
		} `json:"viewer"`
		Organization struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			URLKey string `json:"urlKey"`
		} `json:"organization"`
		Teams struct {
			Nodes []linaccess.Team `json:"nodes"`
			Page  struct {
				More bool `json:"hasNextPage"`
			} `json:"pageInfo"`
		} `json:"teams"`
	}
	if err := s.linGraphQL(ctx, key, linCheckQuery, &data); err != nil {
		var le *linError
		status := "linear_error"
		if errors.As(err, &le) {
			switch {
			case le.Status == 0:
				status = "unreachable"
			case le.Auth:
				status = "refused"
			}
		}
		msg := "Linear did not accept the key: " + err.Error()
		if status == "unreachable" {
			msg = "Linear could not be reached; try again"
		}
		return out, &linProbeError{Status: status, Msg: msg}
	}
	name, ok1 := linName(data.Viewer.Name)
	ws, ok2 := linName(data.Organization.Name)
	if !linIDRE.MatchString(data.Viewer.ID) || !ok1 || !linIDRE.MatchString(data.Organization.ID) || !ok2 || !linURLKeyRE.MatchString(data.Organization.URLKey) {
		return out, &linProbeError{Status: "linear_error", Msg: "Linear's answer names no usable account or workspace"}
	}
	out.ViewerID, out.ViewerName, out.Admin = data.Viewer.ID, name, data.Viewer.Admin
	out.WorkspaceID, out.Workspace, out.WorkspaceKey = data.Organization.ID, ws, data.Organization.URLKey
	for _, t := range data.Teams.Nodes {
		n, ok := linName(t.Name)
		if !linIDRE.MatchString(t.ID) || !linTeamKeyRE.MatchString(t.Key) || !ok {
			return out, &linProbeError{Status: "linear_error", Msg: "Linear's answer names a team aqmas cannot show"}
		}
		out.Teams = append(out.Teams, linaccess.Team{ID: t.ID, Key: t.Key, Name: n})
	}
	slices.SortFunc(out.Teams, func(a, b linaccess.Team) int { return strings.Compare(a.Key, b.Key) })
	if data.Teams.Page.More {
		out.Warnings = append(out.Warnings, "the key reaches more than 250 teams; only the first 250 are listed")
	}
	if len(out.Teams) == 0 {
		out.Warnings = append(out.Warnings, "the key reaches no team: agents will see nothing but the workspace")
	}
	if out.Admin {
		out.Warnings = append(out.Warnings, name+" is a workspace admin: make sure the key itself has no Admin permission in Linear (Settings, Account, Security & access). aqmas never proxies administration, but a key with it could do it if it left the bastion")
	}
	return out, nil
}

// linKeyProblem refuses a pasted value that is not a personal API key.
func linKeyProblem(k string) string {
	switch {
	case k == "" || len(k) > 255 || strings.ContainsFunc(k, func(r rune) bool { return r <= ' ' || r > '~' }):
		return "the key is one line of printable ASCII"
	case strings.HasPrefix(k, "lin_oauth_"):
		return "this is an OAuth access token; aqmas holds a personal API key (lin_api_...)"
	}
	return ""
}

// linCheck opens the pasted key (sealed to a vault attempt), asks Linear who it is, and keeps
// the answer with the attempt for the tap that names it.
func (s *Server) linCheck(ctx context.Context, r *http.Request, sess string) (any, error) {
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
	p, err := s.submit(sess, vaultChoice{Attempt: in.Attempt, Enc: in.Enc, Ciphertext: in.Ciphertext}, linPurpose, in.Set)
	if err != nil {
		return nil, err
	}
	key, err := s.openLinPacket(p, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { key = "" }()
	out, err := s.linProbe(ctx, key)
	if pe, ok := err.(*linProbeError); ok {
		return nil, errBad(pe.Msg)
	}
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(key, "lin_api_") {
		out.Warnings = append(out.Warnings, "the key does not start with lin_api_, as Linear's personal API keys do")
	}
	if !s.seal.vault.setLin(s.now(), sess, in.Attempt, &out) {
		return nil, errConflict("upload attempt expired; start again")
	}
	return out, nil
}

func (s *Server) openLinPacket(p *vaultPending, attempt, set string) (string, error) {
	aad, err := s.vaultUploadAAD(attempt, set)
	if err != nil {
		return "", err
	}
	b, err := p.recipient.Open(s.vaultInfo(linPurpose), aad, p.enc, p.ct)
	if err != nil {
		return "", errBad("the sealed key could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Key *string `json:"key"`
	}
	if json.Unmarshal(b, &in) != nil || in.Key == nil {
		return "", errBad("invalid key packet")
	}
	k := strings.TrimSpace(*in.Key)
	if why := linKeyProblem(k); why != "" {
		return "", errBad(why)
	}
	return k, nil
}

// linRecheck asks Linear about an item's sealed key now (its bucket must be open). It changes
// nothing signed; only the time of a good check is recorded. A change in the teams the key
// reaches is reported (recording it needs Replace, a tap).
func (s *Server) linRecheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set string `json:"set_id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !catalogueID.MatchString(in.Set) {
		return nil, errBad("invalid set id")
	}
	var g store.LinItem
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		t, err := q.VaultSet(ctx, in.Set)
		if err != nil {
			return err
		}
		if t.Kind != api.KindLinear {
			return errBad("not a Linear item")
		}
		g, err = q.LinearItem(ctx, in.Set)
		return err
	}); err != nil {
		return nil, err
	}
	key, err := s.linKey(ctx, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { key = "" }()
	s.lin.mu.Lock()
	last, now := s.lin.checkAt[in.Set], time.Now()
	if now.Sub(last) < linRecheckEvery {
		s.lin.mu.Unlock()
		return nil, &apiErr{429, "rate_limited", "checked moments ago; try again in a few seconds"}
	}
	s.lin.checkAt[in.Set] = now
	s.lin.mu.Unlock()
	at := s.now()
	out := api.LinRecheck{SetID: in.Set, CheckedAt: at.UnixMilli(), Status: "ok", Problems: []string{}, Teams: []linaccess.Team{}}
	chk, err := s.linProbe(ctx, key)
	var pe *linProbeError
	switch {
	case errors.As(err, &pe):
		out.Status = pe.Status
		out.Problems = append(out.Problems, pe.Msg)
	case err != nil:
		return nil, err
	case chk.ViewerID != g.ViewerID:
		out.Status = "other_user"
		out.Problems = append(out.Problems, "the key now acts as "+chk.ViewerName+", not "+g.ViewerName)
	case chk.WorkspaceID != g.WorkspaceID:
		out.Status = "other_workspace"
		out.Problems = append(out.Problems, "the key now belongs to the workspace "+chk.Workspace+", not "+g.Workspace)
	default:
		out.Teams = chk.Teams
		out.Problems = append(out.Problems, chk.Warnings...)
		if added, gone := linTeamDiff(g.Teams, chk.Teams); len(added)+len(gone) > 0 {
			msg := "the teams the key reaches changed in Linear"
			if len(added) > 0 {
				msg += "; now also " + strings.Join(added, ", ")
			}
			if len(gone) > 0 {
				msg += "; no longer " + strings.Join(gone, ", ")
			}
			out.Problems = append(out.Problems, msg+". Replace the key (the same one will do) to record what it reaches now")
		}
	}
	out.OK = out.Status == "ok"
	if out.OK {
		if err := s.store.Tx(ctx, func(q *store.Q) error { return q.TouchLinearChecked(ctx, in.Set, at) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// linTeamDiff lists the team keys in b but not in a (added) and in a but not in b (gone).
func linTeamDiff(a, b []linaccess.Team) (added, gone []string) {
	has := func(l []linaccess.Team, t linaccess.Team) bool {
		return slices.ContainsFunc(l, func(x linaccess.Team) bool { return x.ID == t.ID && x.Key == t.Key })
	}
	for _, t := range b {
		if !has(a, t) {
			added = append(added, t.Key)
		}
	}
	for _, t := range a {
		if !has(b, t) {
			gone = append(gone, t.Key)
		}
	}
	return
}

// linBoundsChoice validates bounds an owner chose.
func linBoundsChoice(b *linaccess.Bounds) (linaccess.Bounds, error) {
	if b == nil {
		return linaccess.Bounds{}, errBad("bounds required")
	}
	x := *b
	if x.Levels == nil || x.Caps == nil {
		return x, errBad("bounds need levels and caps")
	}
	if err := x.Validate(); err != nil {
		return x, errBad(err.Error())
	}
	return x, nil
}

// linRequestFields are the signed fields naming who asked and what the grant acts as.
func linRequestFields(m map[string]any, id, peer string, b api.LinBinding) {
	m["request_id"], m["host"], m["enrollment"], m["address"], m["class"] = id, b.Host, b.Enrollment, peer, b.Class
	m["admission_generation"], m["policy_revision"], m["service_revision"] = b.AdmissionGeneration, b.PolicyRevision, b.ServiceRevision
	m["viewer_id"], m["viewer_name"], m["workspace"] = b.ViewerID, b.ViewerName, b.Workspace
}

// reviewLinear builds the signed metadata of the linear-* Vault actions.
func (s *Server) reviewLinear(ctx context.Context, q *store.Q, sess string, owner func(string) error, c *vaultChoice) (map[string]any, error) {
	now := s.now()
	switch c.Action {
	case "linear-create":
		t, err := q.VaultService(ctx, c.Service)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if !catalogueID.MatchString(c.ID) || !config.ValidName(c.Slug) || !catalogueTitle.MatchString(c.Title) || strings.TrimSpace(c.Title) != c.Title {
			return nil, errBad("invalid Linear item")
		}
		if free, err := q.SetSlugFree(ctx, t.ServiceID, c.ID, c.Slug); err != nil || !free {
			return nil, errConflict("a set with that name or ID exists; reload")
		}
		if err = s.canWrite(ctx, q, "signer", c.ID, t.OrgID); err != nil {
			return nil, err
		}
		p := s.seal.vault.get(now, sess, c.Attempt, false)
		if p == nil || p.purpose != linPurpose || p.target != c.ID || p.lin == nil {
			return nil, errConflict("the key check expired; paste the key again")
		}
		bounds, err := linBoundsChoice(c.LinBounds)
		if err != nil {
			return nil, err
		}
		if err = s.itemCapWithin(bounds.StandingCap, 0); err != nil {
			return nil, err
		}
		chk := p.lin
		t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Revision = c.ID, c.Slug, c.Title, api.KindLinear, 0
		m := targetFields(t)
		m["attempt_id"], m["recipient"], m["viewer_id"], m["viewer_name"], m["admin"] = c.Attempt, encodeID(p.recipient.Public()), chk.ViewerID, chk.ViewerName, chk.Admin
		m["workspace"], m["workspace_id"], m["workspace_key"], m["teams"] = chk.Workspace, chk.WorkspaceID, chk.WorkspaceKey, chk.Teams
		m["digest"], m["bounds"], m["result_revision"] = chk.Digest, asSorted(bounds), 0
		return m, nil
	case "linear-key", "linear-bounds":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if t.Kind != api.KindLinear {
			return nil, errBad("not a Linear item")
		}
		g, err := q.LinearItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		m := targetFields(t)
		m["viewer_id"], m["viewer_name"], m["workspace_id"], m["workspace"] = g.ViewerID, g.ViewerName, g.WorkspaceID, g.Workspace
		if c.Action == "linear-bounds" {
			bounds, err := linBoundsChoice(c.LinBounds)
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
		if p == nil || p.purpose != linPurpose || p.target != t.SetID || p.lin == nil {
			return nil, errConflict("the key check expired; paste the key again")
		}
		if p.lin.ViewerID != g.ViewerID || p.lin.WorkspaceID != g.WorkspaceID {
			return nil, errBad("the new key acts as another user or in another workspace: make a new item for it")
		}
		m["attempt_id"], m["recipient"], m["old_digest"], m["digest"] = c.Attempt, encodeID(p.recipient.Public()), g.Digest, p.lin.Digest
		m["new_viewer_name"], m["admin"], m["new_workspace"], m["workspace_key"] = p.lin.ViewerName, p.lin.Admin, p.lin.Workspace, p.lin.WorkspaceKey
		m["old_teams"], m["teams"], m["result_revision"] = g.Teams, p.lin.Teams, t.Revision+1
		return m, nil
	case "linear-approve", "linear-deny", "linear-revoke", "linear-standing-revoke":
		v, err := q.LinRequest(ctx, c.ID, false)
		if err != nil {
			return nil, err
		}
		if err = owner(v.Binding.Org); err != nil {
			return nil, err
		}
		t, err := q.VaultSet(ctx, v.Binding.Set)
		if err != nil || t.Kind != api.KindLinear {
			return nil, errConflict("the Linear item is no longer available")
		}
		g, err := q.LinearItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		nowMS := now.UnixMilli()
		switch c.Action {
		case "linear-approve", "linear-deny":
			if v.Status != "pending" || v.Deadline <= nowMS {
				return nil, errConflict("decision no longer available")
			}
			if c.Action == "linear-approve" {
				b, err := q.LinearBinding(ctx, v.HostID, v.Binding.Path, now)
				if err != nil || !linBindingEqual(b, v.Binding) {
					return nil, errConflict("the item, its bounds or the host's admission changed; the request must be made again")
				}
			}
		case "linear-revoke":
			if v.Status != "approved" || v.Until <= nowMS && v.StandingUntil <= nowMS {
				return nil, errConflict("nothing left to revoke")
			}
		case "linear-standing-revoke":
			if v.Status != "approved" || v.StandingUntil <= nowMS {
				return nil, errConflict("no live don't-ask-again rule")
			}
		}
		m := targetFields(t)
		linRequestFields(m, v.ID, v.Peer, v.Binding)
		askCaps := v.Ask.Caps
		if askCaps == nil {
			askCaps = []string{}
		}
		m["requested_level"], m["requested_caps"], m["requested_ttl_seconds"] = v.Ask.Level, askCaps, v.TTL
		m["soft_cap_seconds"] = v.Binding.SoftCapSeconds
		var a linaccess.Access
		ttl, standing := 0, 0
		switch c.Action {
		case "linear-approve":
			a = linaccess.Access{Level: c.Level, Caps: linaccess.SortedSet(c.Caps)}
			if !slices.Equal(a.Caps, c.Caps) {
				return nil, errBad("capabilities must be sorted and distinct")
			}
			for _, x := range a.Caps {
				if !slices.Contains(v.Ask.Caps, x) {
					return nil, errBad("approve only capabilities the host asked for")
				}
			}
			if r := linaccess.LevelRank(a.Level); r < 0 || r > linaccess.LevelRank(v.Ask.Level) {
				return nil, errBad("the level can only be lowered")
			}
			ttl, standing = c.TTL, c.StandingSeconds
			maxTTL := v.TTL
			if a.HighRisk() {
				maxTTL = min(maxTTL, linaccess.HighRiskMaxSeconds)
			}
			if ttl < linaccess.MinTTLSeconds || ttl > maxTTL {
				return nil, errBad(fmt.Sprintf("the TTL is 60 to %d seconds", maxTTL))
			}
			if standing != 0 && (a.HighRisk() || standing < 60 || standing > g.Bounds.StandingCap || !s.standingWithinCeiling(standing) || standing%60 != 0) {
				return nil, errBad("don't ask again is not available for this request at that length")
			}
		case "linear-deny":
			a = linaccess.Access{Caps: []string{}}
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Caps) != 0 || c.Level != "" || len(c.Repositories) != 0 {
				return nil, errBad("a denial carries no choices")
			}
		default:
			a, ttl = v.Granted, v.GTTL
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Caps) != 0 || c.Level != "" || len(c.Repositories) != 0 {
				return nil, errBad("a revocation carries no choices")
			}
			if c.Action == "linear-standing-revoke" {
				m["standing_until"] = v.StandingUntil
			}
		}
		if len(c.Repositories) != 0 {
			return nil, errBad("a Linear grant names no repositories")
		}
		if a.Caps == nil {
			a.Caps = []string{}
		}
		m["level"], m["caps"], m["high_risk"] = a.Level, a.Caps, a.HighRisk()
		m["ttl_seconds"], m["standing_seconds"], m["beyond_soft_cap"] = ttl, standing, ttl > v.Binding.SoftCapSeconds
		return m, nil
	}
	return nil, errBad("unknown vault action")
}

// linNeeds: approving a grant opens the item's bucket for it (and a new rule, and re-arms the
// item's live rules).
func (s *Server) linNeeds(ctx context.Context, q *store.Q, c vaultChoice) ([]bucketNeed, error) {
	if c.Action != "linear-approve" {
		return nil, nil
	}
	now := s.now()
	v, err := q.LinRequest(ctx, c.ID, false)
	if err != nil {
		return nil, err
	}
	row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
	if err != nil {
		return nil, err
	}
	holds := []bucketHold{linGrantHold(v.ID, now.Add(secs(c.TTL)))}
	if c.StandingSeconds > 0 {
		holds = append(holds, linStandingHold(v.ID, now.Add(secs(c.StandingSeconds))))
	}
	rules, err := q.LinRules(ctx, v.Binding.Set, now)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		h := linStandingHold(r.ID, time.UnixMilli(r.StandingUntil))
		h.Reason = "re-arms Linear don't-ask-again rule " + ref(r.ID)
		h.Many = "re-arms %d Linear don't-ask-again rules"
		holds = append(holds, h)
	}
	return []bucketNeed{s.need(row, holds...)}, nil
}

// linFinishFields are the signed metadata fields a finish rebuilds a linear-* choice from.
type linFinishFields struct {
	Attempt         string            `json:"attempt_id"`
	Service         string            `json:"service_id"`
	Slug            string            `json:"set_slug"`
	Title           string            `json:"set_title"`
	TTL             int               `json:"ttl_seconds"`
	Bounds          *linaccess.Bounds `json:"bounds"`
	Level           string            `json:"level"`
	Caps            []string          `json:"caps"`
	StandingSeconds int               `json:"standing_seconds"`
}

// linChoice rebuilds a linear-* choice from signed metadata.
func linChoice(action, id string, f linFinishFields) vaultChoice {
	c := vaultChoice{Action: action, ID: id, Attempt: f.Attempt}
	switch action {
	case "linear-create":
		c.Service, c.Slug, c.Title, c.LinBounds = f.Service, f.Slug, f.Title, f.Bounds
	case "linear-bounds":
		c.LinBounds = f.Bounds
	case "linear-approve":
		c.Level, c.Caps, c.TTL, c.StandingSeconds = f.Level, f.Caps, f.TTL, f.StandingSeconds
		if c.Caps == nil {
			c.Caps = []string{}
		}
	}
	return c
}

// linSealKey seals a key record to a set's bucket.
func (s *Server) linSealKey(row store.BucketRow, t store.VaultTarget, key string) ([]byte, error) {
	inner, _ := json.Marshal(linKeyRecord{Key: key})
	defer clear(inner)
	plain, err := json.Marshal(signerSecret{Scheme: store.LinearScheme, Private: inner})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
}

// applyLinear applies a linear-* action inside the finish transaction.
func (s *Server) applyLinear(ctx context.Context, q *store.Q, sess, action, id string, f linFinishFields, now time.Time) (out any, object, detail, note string, err error) {
	out = api.OK{OK: true}
	switch action {
	case "linear-create", "linear-key":
		p := s.seal.vault.get(now, sess, f.Attempt, false)
		if p == nil || p.lin == nil {
			return nil, "", "", "", errConflict("the key check expired; paste the key again")
		}
		key, err := s.openLinPacket(p, f.Attempt, id)
		if err != nil {
			return nil, "", "", "", err
		}
		defer func() { key = "" }()
		if linDigest(key) != p.lin.Digest {
			return nil, "", "", "", errConflict("the key changed; check it again")
		}
		chk := p.lin
		g := store.LinItem{ViewerID: chk.ViewerID, ViewerName: chk.ViewerName, Admin: chk.Admin, Workspace: chk.Workspace, WorkspaceID: chk.WorkspaceID, WorkspaceKey: chk.WorkspaceKey, Teams: chk.Teams, Digest: chk.Digest}
		if action == "linear-create" {
			t, err := q.VaultService(ctx, f.Service)
			if err != nil {
				return nil, "", "", "", err
			}
			pub := seal.RandomID()
			t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Scheme, t.PublicKey, t.Origin = id, f.Slug, f.Title, api.KindLinear, store.LinearScheme, pub[:], "imported"
			row, err := s.ensureSetBucket(ctx, q, "signer", t.SetID, t.OrgID)
			if err != nil {
				return nil, "", "", "", err
			}
			rec, err := s.linSealKey(row, t, key)
			if err != nil {
				return nil, "", "", "", err
			}
			blob := seal.RandomID()
			g.Bounds = *f.Bounds
			if err = q.CreateLinearItem(ctx, t, store.CipherRecord{Blob: blob[:], Payload: rec, Wrap: row.ID}, g, now); err != nil {
				return nil, "", "", "", errConflict("a set with that name or ID exists; reload")
			}
			out = map[string]any{"set_id": t.SetID, "path": t.Path(), "viewer_name": g.ViewerName, "workspace": g.Workspace}
			return out, "set:" + t.SetID, fmt.Sprintf("%s viewer=%s workspace=%s teams=%s digest=%s", t.Path(), g.ViewerID, g.WorkspaceKey, linTeamKeys(g.Teams), g.Digest), fmt.Sprintf("Created Linear item %s (%s in %s)", t.Path(), g.ViewerName, g.Workspace), nil
		}
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		old, err := q.LinearItem(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		if old.ViewerID != g.ViewerID || old.WorkspaceID != g.WorkspaceID {
			return nil, "", "", "", errConflict("the Linear item changed; reload")
		}
		scheme, public, crec, err := q.SignerKey(ctx, id)
		if err != nil || scheme != store.LinearScheme {
			return nil, "", "", "", errConflict("the Linear item changed; reload")
		}
		row, err := s.setRow(ctx, q, "signer", id)
		if err != nil || string(crec.Wrap) != string(row.ID) {
			return nil, "", "", "", errConflict("the Linear item is not sealed to its bucket")
		}
		t.Scheme, t.PublicKey = scheme, public
		rec, err := s.linSealKey(row, t, key)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.ReplaceLinearKey(ctx, id, t.Revision, rec, g, now); err != nil {
			return nil, "", "", "", errConflict("the Linear item changed; reload")
		}
		return out, "set:" + id, fmt.Sprintf("%s viewer=%s digest=%s was=%s teams=%s", t.Path(), g.ViewerID, g.Digest, old.Digest, linTeamKeys(g.Teams)), fmt.Sprintf("Replaced the key of %s", t.Path()), nil
	case "linear-bounds":
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.SetLinearBounds(ctx, id, t.Revision, *f.Bounds); err != nil {
			return nil, "", "", "", errConflict("the Linear item changed; reload")
		}
		b, _ := json.Marshal(f.Bounds)
		return out, "set:" + id, fmt.Sprintf("%s bounds=%s", t.Path(), b), fmt.Sprintf("Changed the bounds of %s", t.Path()), nil
	case "linear-approve":
		v, err := q.LinRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		a := linaccess.Access{Level: f.Level, Caps: linaccess.SortedSet(f.Caps)}
		standing := int64(0)
		if f.StandingSeconds > 0 {
			standing = now.Add(secs(f.StandingSeconds)).UnixMilli()
		}
		if err = q.DecideLin(ctx, id, "approved", ids.New(), a, f.TTL, now.Add(secs(f.TTL)).UnixMilli(), standing); err != nil {
			return nil, "", "", "", err
		}
		return out, "request:" + id, fmt.Sprintf("%s host=%s ttl=%d standing=%d %s", v.Binding.Path, v.Binding.Host, f.TTL, f.StandingSeconds, linAccessText(a)), fmt.Sprintf("Approved Linear %s for %s", linAccessText(a), v.Binding.Host), nil
	case "linear-deny", "linear-revoke", "linear-standing-revoke":
		v, err := q.LinRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		ended := ""
		switch action {
		case "linear-deny":
			err = q.DecideLin(ctx, id, "denied", "", linaccess.Access{}, 0, 0, 0)
		case "linear-revoke":
			err = q.EndLin(ctx, id)
			s.seal.pool.release("lin:"+id, "linstanding:"+id)
			if err == nil && v.Rule != "" {
				// The rule that approved this grant ends with it, as the rule its own approval
				// made does: otherwise the host's next request would be approved again at once.
				if err = q.StopLinStanding(ctx, v.Rule, now); err == nil {
					ended = " rule_ended=" + v.Rule
				} else if errors.Is(err, store.ErrConflict) {
					err = nil // that rule had ended already
				}
				s.seal.pool.release("linstanding:" + v.Rule)
			}
		default:
			err = q.StopLinStanding(ctx, id, now)
			s.seal.pool.release("linstanding:" + id)
		}
		if err != nil {
			return nil, "", "", "", errConflict("the request changed; reload")
		}
		return out, "request:" + id, v.Binding.Path + " host=" + v.Binding.Host + ended, fmt.Sprintf("Linear for %s: %s", v.Binding.Host, strings.TrimPrefix(action, "linear-")), nil
	}
	return nil, "", "", "", errBad("unknown vault action")
}

func linTeamKeys(t []linaccess.Team) string {
	keys := make([]string, len(t))
	for i, x := range t {
		keys[i] = x.Key
	}
	return strings.Join(keys, ",")
}

// linOwnerList is the Vault state's Linear grant requests, grants and rules.
func (s *Server) linOwnerList(ctx context.Context, q *store.Q) ([]api.LinOwnerRequest, error) {
	now := s.now()
	if err := q.SweepLinear(ctx, now); err != nil {
		return nil, err
	}
	items, err := q.LinearItems(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := q.LinLive(ctx, now)
	if err != nil {
		return nil, err
	}
	out := []api.LinOwnerRequest{}
	usage := map[string]api.LinHostUsage{}
	for _, v := range rs {
		g := items[v.Binding.Set]
		u, ok := usage[v.Binding.Host]
		if !ok {
			u = s.linHostUsage(v.Binding.Host)
			usage[v.Binding.Host] = u
		}
		caps := v.Ask.Caps
		if caps == nil {
			caps = []string{}
		}
		o := api.LinOwnerRequest{ID: v.ID, Ref: ref(v.ID), Kind: api.KindLinear, Status: v.Status, Path: v.Binding.Path, SetID: v.Binding.Set, Host: v.Binding.Host, Address: v.Peer, Reason: v.Reason,
			Enrollment: v.Binding.Enrollment, Class: v.Binding.Class, AdmissionGeneration: v.Binding.AdmissionGeneration, PolicyRevision: v.Binding.PolicyRevision, ServiceRevision: v.Binding.ServiceRevision,
			ViewerID: v.Binding.ViewerID, ViewerName: v.Binding.ViewerName, Workspace: v.Binding.Workspace, CreatedAt: v.Created, ExpiresAt: v.Deadline, Level: v.Ask.Level, Caps: caps, TTLSeconds: v.TTL,
			HighRisk: v.Ask.HighRisk(), SoftCapSeconds: v.Binding.SoftCapSeconds, StandingCapSeconds: s.itemCapOffered(g.Bounds.StandingCap), Calls: v.Calls, Writes: v.Writes, ApprovedByRule: v.Rule, HostUsage: u}
		if v.Status == "approved" {
			gc := v.Granted.Caps
			if gc == nil {
				gc = []string{}
			}
			o.GrantLevel, o.GrantCaps, o.GrantTTLSeconds, o.Until, o.StandingUntil = v.Granted.Level, gc, v.GTTL, v.Until, v.StandingUntil
		}
		out = append(out, o)
	}
	return out, nil
}

func (s *Server) linLiveHolds(ctx context.Context, q *store.Q, set string) ([]bucketHold, error) {
	now := s.now()
	rs, err := q.LinLive(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []bucketHold
	for _, v := range rs {
		if v.Binding.Set != set || v.Status != "approved" {
			continue
		}
		if v.Until > now.UnixMilli() {
			out = append(out, linGrantHold(v.ID, time.UnixMilli(v.Until)))
		}
		if v.StandingUntil > now.UnixMilli() {
			out = append(out, linStandingHold(v.ID, time.UnixMilli(v.StandingUntil)))
		}
	}
	return out, nil
}

// linHoldLive reports whether a lin: or linstanding: hold is still justified.
func (s *Server) linHoldLive(ctx context.Context, q *store.Q, kind, id string) bool {
	now := s.now().UnixMilli()
	v, err := q.LinRequest(ctx, id, false)
	if err != nil {
		return false
	}
	if kind == "lin" {
		return v.Status == "approved" && v.Until > now
	}
	return v.Status == "approved" && v.StandingUntil > now
}

// linItemView is the Linear part of a Vault set view.
type linItemView struct {
	ViewerID     string           `json:"viewer_id"`
	ViewerName   string           `json:"viewer_name"`
	Admin        bool             `json:"admin"`
	Workspace    string           `json:"workspace"`
	WorkspaceID  string           `json:"workspace_id"`
	WorkspaceKey string           `json:"workspace_key"`
	Teams        []linaccess.Team `json:"teams"`
	Digest       string           `json:"digest"`
	Bounds       linaccess.Bounds `json:"bounds"`
	CheckedAt    int64            `json:"checked_at"`
}

func linItemViewOf(g store.LinItem) *linItemView {
	teams := g.Teams
	if teams == nil {
		teams = []linaccess.Team{}
	}
	return &linItemView{ViewerID: g.ViewerID, ViewerName: g.ViewerName, Admin: g.Admin, Workspace: g.Workspace, WorkspaceID: g.WorkspaceID, WorkspaceKey: g.WorkspaceKey, Teams: teams, Digest: g.Digest, Bounds: g.Bounds, CheckedAt: g.Checked}
}
