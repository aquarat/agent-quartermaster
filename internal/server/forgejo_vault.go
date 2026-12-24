package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The owner's side of Forgejo items (docs/FORGEJO.md): the token check, "check again", and the
// Vault actions forgejo-create, -token, -bounds, -approve, -deny, -revoke, -standing-revoke,
// -issue-approve and -issue-deny.

// fjPurpose is the upload purpose (and HPKE info) of a pasted Forgejo token.
const fjPurpose = "forgejo-token"

func (s *Server) forgejoWebRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/forgejo/check", s.fjCheck)
	s.sealedEndpoint(m, "POST /api/ui/forgejo/recheck", s.fjRecheck)
}

// fjBaseURL validates and normalises the base URL an owner typed: https, a host, no user,
// query or fragment; a path prefix kept without its trailing slash.
func fjBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errBad("the Forgejo address is https://HOST (no user, query or fragment)")
	}
	if strings.ContainsAny(u.Path, "?#%\\") || strings.Contains(u.Path, "/api/") || hasControl(raw, false) {
		return "", errBad("the Forgejo address is the site's address, not an API path")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// fjCloneHost is the host name of a clone URL (ssh://git@h:2222/o/r.git, git@h:o/r.git,
// https://h/o/r.git), lower case; "" when there is none.
func fjCloneHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	if at := strings.Index(raw, "@"); at >= 0 {
		if colon := strings.Index(raw[at:], ":"); colon > 0 {
			return strings.ToLower(raw[at+1 : at+colon])
		}
	}
	return ""
}

// fjProbeError is a failed probe: why (admin, refused, unreachable, forgejo_error) and the
// owner-facing message.
type fjProbeError struct {
	Status string
	Msg    string
}

func (e *fjProbeError) Error() string { return e.Msg }

// fjProbeFail classifies a failed call of the probe.
func fjProbeFail(err error, msg string) error {
	status := "forgejo_error"
	if fe, ok := err.(*fjError); ok {
		switch {
		case fe.Status == 0:
			status = "unreachable"
		case fe.Status == http.StatusUnauthorized || fe.Status == http.StatusForbidden:
			status = "refused"
		}
	}
	return &fjProbeError{Status: status, Msg: msg + ": " + err.Error()}
}

// fjProbe asks Forgejo who a token is: its version, the bot's login and id, and the hosts its
// clone URLs use. A site administrator is refused.
func (s *Server) fjProbe(ctx context.Context, base, tok string) (api.FJCheck, error) {
	out := api.FJCheck{BaseURL: base, Digest: fjDigest(tok), CloneHosts: []string{}, Warnings: []string{}}
	var ver struct {
		Version string `json:"version"`
	}
	if err := s.fjDo(ctx, base, tok, http.MethodGet, "/version", nil, &ver); err != nil {
		return out, fjProbeFail(err, "this does not answer as Forgejo")
	}
	out.Version = ver.Version
	var me struct {
		ID      int64  `json:"id"`
		Login   string `json:"login"`
		IsAdmin bool   `json:"is_admin"`
	}
	if err := s.fjDo(ctx, base, tok, http.MethodGet, "/user", nil, &me); err != nil {
		return out, fjProbeFail(err, "Forgejo did not accept the token (it needs the read:user scope)")
	}
	login := strings.ToLower(me.Login)
	if !fjaccess.ValidOwner(login) || me.ID <= 0 {
		return out, &fjProbeError{Status: "forgejo_error", Msg: "Forgejo named no usable account for this token"}
	}
	if me.IsAdmin {
		return out, &fjProbeError{Status: "admin", Msg: "the token's account " + login + " is a site administrator: make a dedicated account for agents that is not one"}
	}
	out.Login, out.UserID = login, me.ID
	if u, err := url.Parse(base); err == nil {
		out.CloneHosts = append(out.CloneHosts, strings.ToLower(u.Hostname()))
	}
	var found struct {
		Data []struct {
			SSHURL   string `json:"ssh_url"`
			CloneURL string `json:"clone_url"`
		} `json:"data"`
	}
	if err := s.fjDo(ctx, base, tok, http.MethodGet, "/repos/search?limit=1", nil, &found); err == nil && len(found.Data) > 0 {
		for _, c := range []string{found.Data[0].SSHURL, found.Data[0].CloneURL} {
			if h := fjCloneHost(c); h != "" && !slices.Contains(out.CloneHosts, h) {
				out.CloneHosts = append(out.CloneHosts, h)
			}
		}
	} else if err == nil {
		out.Warnings = append(out.Warnings, "the account "+login+" sees no repository yet: add it as a collaborator on the repositories agents may use")
	}
	out.CloneHosts = fjaccess.SortedSet(out.CloneHosts)
	return out, nil
}

// fjCheck opens the pasted token (sealed to a vault attempt), asks Forgejo who it is, and keeps
// the answer with the attempt for the tap that names it.
func (s *Server) fjCheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set        string `json:"set_id"`
		Attempt    string `json:"attempt_id"`
		Enc        string `json:"enc"`
		Ciphertext string `json:"ciphertext"`
		BaseURL    string `json:"base_url"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !catalogueID.MatchString(in.Set) {
		return nil, errBad("invalid set id")
	}
	base, err := fjBaseURL(in.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := s.store.Tx(ctx, func(q *store.Q) error { _, err := s.vaultOwner(ctx, q, sess); return err }); err != nil {
		return nil, err
	}
	p, err := s.submit(sess, vaultChoice{Attempt: in.Attempt, Enc: in.Enc, Ciphertext: in.Ciphertext}, fjPurpose, in.Set)
	if err != nil {
		return nil, err
	}
	tok, err := s.openFJPacket(p, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { tok = "" }()
	out, err := s.fjProbe(ctx, base, tok)
	if pe, ok := err.(*fjProbeError); ok {
		return nil, errBad(pe.Msg)
	}
	if err != nil {
		return nil, err
	}
	if !s.seal.vault.setFJ(s.now(), sess, in.Attempt, &out) {
		return nil, errConflict("upload attempt expired; start again")
	}
	return out, nil
}

func (s *Server) openFJPacket(p *vaultPending, attempt, set string) (string, error) {
	aad, err := s.vaultUploadAAD(attempt, set)
	if err != nil {
		return "", err
	}
	b, err := p.recipient.Open(s.vaultInfo(fjPurpose), aad, p.enc, p.ct)
	if err != nil {
		return "", errBad("the sealed token could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Token *string `json:"token"`
	}
	if json.Unmarshal(b, &in) != nil || in.Token == nil {
		return "", errBad("invalid token packet")
	}
	t := strings.TrimSpace(*in.Token)
	if t == "" || len(t) > 255 || strings.ContainsFunc(t, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errBad("the token is one line of printable ASCII")
	}
	return t, nil
}

// fjRecheck asks Forgejo about an item's sealed token now (its bucket must be open). It
// changes nothing signed; only the time of a good check is recorded.
func (s *Server) fjRecheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set string `json:"set_id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !catalogueID.MatchString(in.Set) {
		return nil, errBad("invalid set id")
	}
	var g store.FJItem
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		t, err := q.VaultSet(ctx, in.Set)
		if err != nil {
			return err
		}
		if t.Kind != api.KindForgejo {
			return errBad("not a Forgejo item")
		}
		g, err = q.ForgejoItem(ctx, in.Set)
		return err
	}); err != nil {
		return nil, err
	}
	tok, err := s.fjToken(ctx, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { tok = "" }()
	now := s.now()
	out := api.FJRecheck{SetID: in.Set, CheckedAt: now.UnixMilli(), Status: "ok", Problems: []string{}}
	chk, err := s.fjProbe(ctx, g.BaseURL, tok)
	var pe *fjProbeError
	switch {
	case errors.As(err, &pe):
		out.Status = pe.Status
	case err != nil:
		return nil, err
	case chk.UserID != g.UserID:
		out.Status = "other_user"
	}
	if err != nil {
		out.Problems = append(out.Problems, err.Error())
	} else if out.Status == "other_user" {
		out.Problems = append(out.Problems, "the token now answers as "+chk.Login+", not "+g.Login)
	} else {
		out.Problems = append(out.Problems, chk.Warnings...)
	}
	out.OK = out.Status == "ok"
	if out.OK {
		if err := s.store.Tx(ctx, func(q *store.Q) error { return q.TouchForgejoChecked(ctx, in.Set, now) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// fjBoundsChoice validates bounds an owner chose.
func fjBoundsChoice(b *fjaccess.Bounds) (fjaccess.Bounds, error) {
	if b == nil {
		return fjaccess.Bounds{}, errBad("bounds required")
	}
	x := *b
	if x.Repositories == nil || x.Levels == nil || x.Caps == nil {
		return x, errBad("bounds need repositories, levels and caps")
	}
	if err := x.Validate(); err != nil {
		return x, errBad(err.Error())
	}
	return x, nil
}

func fjBodySHA(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// fjRequestFields are the signed fields naming who asked: the binding the request was made
// under and the address it came from.
func fjRequestFields(m map[string]any, id, peer string, b api.FJBinding) {
	m["request_id"], m["host"], m["enrollment"], m["address"], m["class"] = id, b.Host, b.Enrollment, peer, b.Class
	m["admission_generation"], m["policy_revision"], m["service_revision"], m["login"] = b.AdmissionGeneration, b.PolicyRevision, b.ServiceRevision, b.Login
}

// reviewForgejo builds the signed metadata of the forgejo-* Vault actions.
func (s *Server) reviewForgejo(ctx context.Context, q *store.Q, sess string, owner func(string) error, c *vaultChoice) (map[string]any, error) {
	now := s.now()
	switch c.Action {
	case "forgejo-create":
		t, err := q.VaultService(ctx, c.Service)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if !catalogueID.MatchString(c.ID) || !config.ValidName(c.Slug) || !catalogueTitle.MatchString(c.Title) || strings.TrimSpace(c.Title) != c.Title {
			return nil, errBad("invalid Forgejo item")
		}
		if free, err := q.SetSlugFree(ctx, t.ServiceID, c.ID, c.Slug); err != nil || !free {
			return nil, errConflict("a set with that name or ID exists; reload")
		}
		if err = s.canWrite(ctx, q, "signer", c.ID, t.OrgID); err != nil {
			return nil, err
		}
		p := s.seal.vault.get(now, sess, c.Attempt, false)
		if p == nil || p.purpose != fjPurpose || p.target != c.ID || p.fj == nil {
			return nil, errConflict("the token check expired; paste the token again")
		}
		bounds, err := fjBoundsChoice(c.FJBounds)
		if err != nil {
			return nil, err
		}
		if err = s.itemCapWithin(bounds.StandingCap, 0); err != nil {
			return nil, err
		}
		chk := p.fj
		t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Revision = c.ID, c.Slug, c.Title, api.KindForgejo, 0
		m := targetFields(t)
		m["attempt_id"], m["recipient"], m["base_url"], m["login"], m["user_id"] = c.Attempt, encodeID(p.recipient.Public()), chk.BaseURL, chk.Login, chk.UserID
		m["digest"], m["clone_hosts"], m["bounds"], m["result_revision"] = chk.Digest, chk.CloneHosts, asSorted(bounds), 0
		return m, nil
	case "forgejo-token", "forgejo-bounds":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return nil, err
		}
		if t.Kind != api.KindForgejo {
			return nil, errBad("not a Forgejo item")
		}
		g, err := q.ForgejoItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		m := targetFields(t)
		m["base_url"], m["login"] = g.BaseURL, g.Login
		if c.Action == "forgejo-bounds" {
			bounds, err := fjBoundsChoice(c.FJBounds)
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
		if p == nil || p.purpose != fjPurpose || p.target != t.SetID || p.fj == nil {
			return nil, errConflict("the token check expired; paste the token again")
		}
		if p.fj.UserID != g.UserID || p.fj.BaseURL != g.BaseURL {
			return nil, errBad("the new token is another account's or another Forgejo's: make a new item for it")
		}
		m["attempt_id"], m["recipient"], m["user_id"] = c.Attempt, encodeID(p.recipient.Public()), g.UserID
		m["old_digest"], m["digest"], m["clone_hosts"], m["result_revision"] = g.Digest, p.fj.Digest, p.fj.CloneHosts, t.Revision+1
		return m, nil
	case "forgejo-approve", "forgejo-deny", "forgejo-revoke", "forgejo-standing-revoke":
		v, err := q.FJRequest(ctx, c.ID, false)
		if err != nil {
			return nil, err
		}
		if err = owner(v.Binding.Org); err != nil {
			return nil, err
		}
		t, err := q.VaultSet(ctx, v.Binding.Set)
		if err != nil || t.Kind != api.KindForgejo {
			return nil, errConflict("the Forgejo item is no longer available")
		}
		g, err := q.ForgejoItem(ctx, t.SetID)
		if err != nil {
			return nil, err
		}
		nowMS := now.UnixMilli()
		switch c.Action {
		case "forgejo-approve", "forgejo-deny":
			if v.Status != "pending" || v.Deadline <= nowMS {
				return nil, errConflict("decision no longer available")
			}
			if c.Action == "forgejo-approve" {
				b, err := q.ForgejoBinding(ctx, v.HostID, v.Binding.Path, now)
				if err != nil || !fjBindingEqual(b, v.Binding) {
					return nil, errConflict("the item, its bounds or the host's admission changed; the request must be made again")
				}
			}
		case "forgejo-revoke":
			if v.Status != "approved" || v.Until <= nowMS && v.StandingUntil <= nowMS {
				return nil, errConflict("nothing left to revoke")
			}
		case "forgejo-standing-revoke":
			if v.Status != "approved" || v.StandingUntil <= nowMS {
				return nil, errConflict("no live don't-ask-again rule")
			}
		}
		m := targetFields(t)
		fjRequestFields(m, v.ID, v.Peer, v.Binding)
		m["requested_repositories"], m["requested_level"], m["requested_caps"], m["requested_ttl_seconds"] = v.Ask.Repositories, v.Ask.Level, v.Ask.Caps, v.TTL
		// The registry owners are signed only when the request named some, so every other
		// grant's record is as before (docs/FORGEJO.md §6).
		withRegistry := len(v.Ask.Registry) > 0
		if withRegistry {
			m["requested_registry"] = v.Ask.Registry
		}
		m["soft_cap_seconds"] = v.Binding.SoftCapSeconds
		var a fjaccess.Access
		ttl, standing := 0, 0
		switch c.Action {
		case "forgejo-approve":
			a = fjaccess.Access{Repositories: fjaccess.SortedSet(c.Repositories), Level: c.Level, Caps: fjaccess.SortedSet(c.Caps)}
			if !slices.Equal(a.Repositories, c.Repositories) || !slices.Equal(a.Caps, c.Caps) {
				return nil, errBad("repositories and capabilities must be sorted and distinct")
			}
			if len(c.Registry) > 0 {
				a.Registry = fjaccess.SortedSet(c.Registry)
				if !slices.Equal(a.Registry, c.Registry) {
					return nil, errBad("registry owners must be sorted and distinct")
				}
			}
			for _, o := range a.Registry {
				if !slices.Contains(v.Ask.Registry, o) {
					return nil, errBad("approve only registry owners the host asked for")
				}
			}
			if slices.Contains(a.Caps, fjaccess.CapRegistry) != (len(a.Registry) > 0) {
				return nil, errBad("keep the registry capability with at least one owner, or drop both")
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
			if r := fjaccess.LevelRank(a.Level); r < 0 || r > fjaccess.LevelRank(v.Ask.Level) {
				return nil, errBad("the level can only be lowered")
			}
			if len(a.Repositories) == 0 && len(a.Caps) == 0 {
				return nil, errBad("leave at least one repository or capability, or deny")
			}
			ttl, standing = c.TTL, c.StandingSeconds
			maxTTL := v.TTL
			if a.HighRisk() {
				maxTTL = min(maxTTL, fjaccess.HighRiskMaxSeconds)
			}
			if ttl < fjaccess.MinTTLSeconds || ttl > maxTTL {
				return nil, errBad(fmt.Sprintf("the TTL is 60 to %d seconds", maxTTL))
			}
			if standing != 0 && (a.HighRisk() || standing < 60 || standing > g.Bounds.StandingCap || !s.standingWithinCeiling(standing) || standing%60 != 0) {
				return nil, errBad("don't ask again is not available for this request at that length")
			}
		case "forgejo-deny":
			a = fjaccess.Access{Repositories: []string{}, Caps: []string{}}
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Repositories) != 0 || len(c.Caps) != 0 || len(c.Registry) != 0 || c.Level != "" {
				return nil, errBad("a denial carries no choices")
			}
		default:
			a, ttl = v.Granted, v.GTTL
			if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Repositories) != 0 || len(c.Caps) != 0 || len(c.Registry) != 0 || c.Level != "" {
				return nil, errBad("a revocation carries no choices")
			}
			if c.Action == "forgejo-standing-revoke" {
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
		if withRegistry {
			reg := a.Registry
			if reg == nil {
				reg = []string{}
			}
			m["registry"] = reg
		}
		m["ttl_seconds"], m["standing_seconds"], m["beyond_soft_cap"] = ttl, standing, ttl > v.Binding.SoftCapSeconds
		return m, nil
	case "forgejo-issue-approve", "forgejo-issue-deny":
		v, err := q.FJIssue(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		if err = owner(v.Binding.Org); err != nil {
			return nil, err
		}
		t, err := q.VaultSet(ctx, v.Binding.Set)
		if err != nil || t.Kind != api.KindForgejo {
			return nil, errConflict("the Forgejo item is no longer available")
		}
		if v.Status != "pending" || v.Deadline <= now.UnixMilli() {
			return nil, errConflict("decision no longer available")
		}
		if c.Action == "forgejo-issue-approve" {
			b, err := q.ForgejoBinding(ctx, v.HostID, v.Binding.Path, now)
			if err != nil || !fjBindingEqual(b, v.Binding) {
				return nil, errConflict("the item, its bounds or the host's admission changed; the request must be made again")
			}
		}
		if c.TTL != 0 || c.StandingSeconds != 0 || len(c.Repositories) != 0 || len(c.Caps) != 0 || c.Level != "" {
			return nil, errBad("an issue is approved or denied as it is")
		}
		m := targetFields(t)
		fjRequestFields(m, v.ID, v.Peer, v.Binding)
		m["base_url"], m["repository"], m["title"], m["labels"], m["body_sha256"] = v.Binding.BaseURL, v.Issue.Repository, v.Issue.Title, fjaccess.SortedSet(v.Issue.Labels), fjBodySHA(v.Issue.Body)
		return m, nil
	}
	return nil, errBad("unknown vault action")
}

// fjNeeds: approving a grant opens the item's bucket for it (and a new rule, and re-arms the
// item's live rules); approving an issue opens it while the issue is filed.
func (s *Server) fjNeeds(ctx context.Context, q *store.Q, c vaultChoice) ([]bucketNeed, error) {
	now := s.now()
	switch c.Action {
	case "forgejo-approve":
		v, err := q.FJRequest(ctx, c.ID, false)
		if err != nil {
			return nil, err
		}
		row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
		if err != nil {
			return nil, err
		}
		holds := []bucketHold{fjGrantHold(v.ID, now.Add(secs(c.TTL)))}
		if c.StandingSeconds > 0 {
			holds = append(holds, fjStandingHold(v.ID, now.Add(secs(c.StandingSeconds))))
		}
		rules, err := q.FJRules(ctx, v.Binding.Set, now)
		if err != nil {
			return nil, err
		}
		for _, r := range rules {
			h := fjStandingHold(r.ID, time.UnixMilli(r.StandingUntil))
			h.Reason = "re-arms Forgejo don't-ask-again rule " + ref(r.ID)
			h.Many = "re-arms %d Forgejo don't-ask-again rules"
			holds = append(holds, h)
		}
		return []bucketNeed{s.need(row, holds...)}, nil
	case "forgejo-issue-approve":
		v, err := q.FJIssue(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
		if err != nil {
			return nil, err
		}
		return []bucketNeed{s.need(row, fjIssueHold(v.ID, now))}, nil
	}
	return nil, nil
}

// fjFinishFields are the signed metadata fields a finish rebuilds a forgejo-* choice from.
type fjFinishFields struct {
	Attempt         string           `json:"attempt_id"`
	Service         string           `json:"service_id"`
	Slug            string           `json:"set_slug"`
	Title           string           `json:"set_title"`
	TTL             int              `json:"ttl_seconds"`
	Bounds          *fjaccess.Bounds `json:"bounds"`
	Repositories    []string         `json:"repositories"`
	Level           string           `json:"level"`
	Caps            []string         `json:"caps"`
	Registry        []string         `json:"registry"`
	StandingSeconds int              `json:"standing_seconds"`
}

// fjChoice rebuilds a forgejo-* choice from signed metadata.
func fjChoice(action, id string, f fjFinishFields) vaultChoice {
	c := vaultChoice{Action: action, ID: id, Attempt: f.Attempt}
	switch action {
	case "forgejo-create":
		c.Service, c.Slug, c.Title, c.FJBounds = f.Service, f.Slug, f.Title, f.Bounds
	case "forgejo-bounds":
		c.FJBounds = f.Bounds
	case "forgejo-approve":
		c.Repositories, c.Level, c.Caps, c.TTL, c.StandingSeconds, c.Registry = f.Repositories, f.Level, f.Caps, f.TTL, f.StandingSeconds, f.Registry
	}
	return c
}

// applyForgejo applies a forgejo-* action inside the finish transaction. An approved issue is
// filed after the commit (vaultFinish calls fileFJIssue).
func (s *Server) applyForgejo(ctx context.Context, q *store.Q, sess, action, id string, f fjFinishFields, now time.Time) (out any, object, detail, note string, err error) {
	out = api.OK{OK: true}
	switch action {
	case "forgejo-create", "forgejo-token":
		p := s.seal.vault.get(now, sess, f.Attempt, false)
		if p == nil || p.fj == nil {
			return nil, "", "", "", errConflict("the token check expired; paste the token again")
		}
		tok, err := s.openFJPacket(p, f.Attempt, id)
		if err != nil {
			return nil, "", "", "", err
		}
		defer func() { tok = "" }()
		if fjDigest(tok) != p.fj.Digest {
			return nil, "", "", "", errConflict("the token changed; check it again")
		}
		inner, _ := json.Marshal(fjTokenRecord{Token: tok})
		defer clear(inner)
		if action == "forgejo-create" {
			t, err := q.VaultService(ctx, f.Service)
			if err != nil {
				return nil, "", "", "", err
			}
			pub := seal.RandomID()
			t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Scheme, t.PublicKey, t.Origin = id, f.Slug, f.Title, api.KindForgejo, store.ForgejoScheme, pub[:], "imported"
			row, err := s.ensureSetBucket(ctx, q, "signer", t.SetID, t.OrgID)
			if err != nil {
				return nil, "", "", "", err
			}
			plain, err := json.Marshal(signerSecret{Scheme: store.ForgejoScheme, Private: inner})
			if err != nil {
				return nil, "", "", "", err
			}
			rec, err := s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
			clear(plain)
			if err != nil {
				return nil, "", "", "", err
			}
			blob := seal.RandomID()
			g := store.FJItem{BaseURL: p.fj.BaseURL, Login: p.fj.Login, UserID: p.fj.UserID, Digest: p.fj.Digest, CloneHosts: p.fj.CloneHosts, Bounds: *f.Bounds}
			if err = q.CreateForgejoItem(ctx, t, store.CipherRecord{Blob: blob[:], Payload: rec, Wrap: row.ID}, g, now); err != nil {
				return nil, "", "", "", errConflict("a set with that name or ID exists; reload")
			}
			out = map[string]any{"set_id": t.SetID, "path": t.Path(), "login": g.Login}
			return out, "set:" + t.SetID, fmt.Sprintf("%s base=%s login=%s digest=%s", t.Path(), g.BaseURL, g.Login, g.Digest), fmt.Sprintf("Created Forgejo item %s (%s)", t.Path(), g.Login), nil
		}
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		g, err := q.ForgejoItem(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		scheme, public, crec, err := q.SignerKey(ctx, id)
		if err != nil || scheme != store.ForgejoScheme {
			return nil, "", "", "", errConflict("the Forgejo item changed; reload")
		}
		row, err := s.setRow(ctx, q, "signer", id)
		if err != nil || string(crec.Wrap) != string(row.ID) {
			return nil, "", "", "", errConflict("the Forgejo item is not sealed to its bucket")
		}
		t.Scheme, t.PublicKey = scheme, public
		plain, err := json.Marshal(signerSecret{Scheme: store.ForgejoScheme, Private: inner})
		if err != nil {
			return nil, "", "", "", err
		}
		rec, err := s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
		clear(plain)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.ReplaceForgejoToken(ctx, id, t.Revision, rec, p.fj.Digest, p.fj.CloneHosts, now); err != nil {
			return nil, "", "", "", errConflict("the Forgejo item changed; reload")
		}
		return out, "set:" + id, fmt.Sprintf("%s login=%s digest=%s was=%s", t.Path(), g.Login, p.fj.Digest, g.Digest), fmt.Sprintf("Replaced the token of %s", t.Path()), nil
	case "forgejo-bounds":
		t, err := q.VaultSet(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		if err = q.SetForgejoBounds(ctx, id, t.Revision, *f.Bounds); err != nil {
			return nil, "", "", "", errConflict("the Forgejo item changed; reload")
		}
		b, _ := json.Marshal(f.Bounds)
		return out, "set:" + id, fmt.Sprintf("%s bounds=%s", t.Path(), b), fmt.Sprintf("Changed the bounds of %s", t.Path()), nil
	case "forgejo-approve":
		v, err := q.FJRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		a := fjaccess.Access{Repositories: f.Repositories, Level: f.Level, Caps: f.Caps}
		if len(f.Registry) > 0 {
			a.Registry = f.Registry
		}
		standing := int64(0)
		if f.StandingSeconds > 0 {
			standing = now.Add(secs(f.StandingSeconds)).UnixMilli()
		}
		if err = q.DecideFJ(ctx, id, "approved", ids.New(), a, f.TTL, now.Add(secs(f.TTL)).UnixMilli(), standing); err != nil {
			return nil, "", "", "", err
		}
		return out, "request:" + id, fmt.Sprintf("%s host=%s ttl=%d standing=%d %s", v.Binding.Path, v.Binding.Host, f.TTL, f.StandingSeconds, fjAccessText(a)), fmt.Sprintf("Approved Forgejo %s for %s", fjAccessText(a), v.Binding.Host), nil
	case "forgejo-deny", "forgejo-revoke", "forgejo-standing-revoke":
		v, err := q.FJRequest(ctx, id, false)
		if err != nil {
			return nil, "", "", "", err
		}
		ended := ""
		switch action {
		case "forgejo-deny":
			err = q.DecideFJ(ctx, id, "denied", "", fjaccess.Access{}, 0, 0, 0)
		case "forgejo-revoke":
			err = q.EndFJ(ctx, id)
			s.seal.pool.release("fj:"+id, "fjstanding:"+id)
			if v.Grant != "" {
				s.fjRegCut(v.Grant) // registry transfers in flight end too (docs/FORGEJO.md §6.4)
			}
			if err == nil && v.Rule != "" {
				// The rule that approved this grant ends with it, as the rule its own approval
				// made does: otherwise the host's next request would be approved again at once.
				if err = q.StopFJStanding(ctx, v.Rule, now); err == nil {
					ended = " rule_ended=" + v.Rule
				} else if errors.Is(err, store.ErrConflict) {
					err = nil // that rule had ended already
				}
				s.seal.pool.release("fjstanding:" + v.Rule)
			}
		default:
			err = q.StopFJStanding(ctx, id, now)
			s.seal.pool.release("fjstanding:" + id)
		}
		if err != nil {
			return nil, "", "", "", errConflict("the request changed; reload")
		}
		return out, "request:" + id, v.Binding.Path + " host=" + v.Binding.Host + ended, fmt.Sprintf("Forgejo for %s: %s", v.Binding.Host, strings.TrimPrefix(action, "forgejo-")), nil
	case "forgejo-issue-approve", "forgejo-issue-deny":
		v, err := q.FJIssue(ctx, id)
		if err != nil {
			return nil, "", "", "", err
		}
		status := "approved"
		if action == "forgejo-issue-deny" {
			status = "denied"
		}
		if err = q.DecideFJIssue(ctx, id, status, now); err != nil {
			return nil, "", "", "", errConflict("the issue request changed; reload")
		}
		detail = fmt.Sprintf("%s host=%s %s title=%q body_sha256=%s", v.Binding.Path, v.Binding.Host, v.Issue.Repository, v.Issue.Title, fjBodySHA(v.Issue.Body))
		return out, "request:" + id, detail, fmt.Sprintf("Forgejo issue in %s for %s: %s", v.Issue.Repository, v.Binding.Host, status), nil
	}
	return nil, "", "", "", errBad("unknown vault action")
}

// fjOwnerLists are the Vault state's Forgejo grant requests, grants and rules, and the issue
// requests waiting for the owner.
func (s *Server) fjOwnerLists(ctx context.Context, q *store.Q) ([]api.FJOwnerRequest, []api.FJOwnerIssue, error) {
	now := s.now()
	if err := q.SweepForgejo(ctx, now); err != nil {
		return nil, nil, err
	}
	items, err := q.ForgejoItems(ctx)
	if err != nil {
		return nil, nil, err
	}
	rs, err := q.FJLive(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	grants := []api.FJOwnerRequest{}
	for _, v := range rs {
		g := items[v.Binding.Set]
		o := api.FJOwnerRequest{ID: v.ID, Ref: ref(v.ID), Kind: api.KindForgejo, Status: v.Status, Path: v.Binding.Path, SetID: v.Binding.Set, Host: v.Binding.Host, Address: v.Peer, Reason: v.Reason,
			Enrollment: v.Binding.Enrollment, Class: v.Binding.Class, AdmissionGeneration: v.Binding.AdmissionGeneration, PolicyRevision: v.Binding.PolicyRevision, ServiceRevision: v.Binding.ServiceRevision,
			Login: v.Binding.Login, CreatedAt: v.Created, ExpiresAt: v.Deadline, Repositories: v.Ask.Repositories, Level: v.Ask.Level, Caps: v.Ask.Caps, Registry: v.Ask.Registry, TTLSeconds: v.TTL,
			HighRisk: v.Ask.HighRisk(), SoftCapSeconds: v.Binding.SoftCapSeconds, StandingCapSeconds: s.itemCapOffered(g.Bounds.StandingCap), Calls: v.Calls, Writes: v.Writes, ApprovedByRule: v.Rule}
		if v.Status == "approved" {
			o.GrantRepositories, o.GrantLevel, o.GrantCaps, o.GrantTTLSeconds, o.Until, o.StandingUntil = v.Granted.Repositories, v.Granted.Level, v.Granted.Caps, v.GTTL, v.Until, v.StandingUntil
			if len(v.Ask.Registry) > 0 {
				o.GrantRegistry = v.Granted.Registry
				if o.GrantRegistry == nil {
					o.GrantRegistry = []string{}
				}
			}
		}
		grants = append(grants, o)
	}
	is, err := q.FJIssuesOpen(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	issues := []api.FJOwnerIssue{}
	for _, v := range is {
		if v.Status != "pending" {
			continue
		}
		labels := v.Issue.Labels
		if labels == nil {
			labels = []string{}
		}
		issues = append(issues, api.FJOwnerIssue{ID: v.ID, Ref: ref(v.ID), Kind: "forgejo-issue", Status: v.Status, Path: v.Binding.Path, SetID: v.Binding.Set, Host: v.Binding.Host, Address: v.Peer,
			Enrollment: v.Binding.Enrollment, Class: v.Binding.Class, AdmissionGeneration: v.Binding.AdmissionGeneration, PolicyRevision: v.Binding.PolicyRevision, ServiceRevision: v.Binding.ServiceRevision,
			Login: v.Binding.Login, BaseURL: v.Binding.BaseURL, Reason: v.Reason, CreatedAt: v.Created, ExpiresAt: v.Deadline, Repository: v.Issue.Repository, Title: v.Issue.Title, Body: v.Issue.Body, BodySHA256: fjBodySHA(v.Issue.Body), Labels: labels})
	}
	return grants, issues, nil
}

func (s *Server) fjLiveHolds(ctx context.Context, q *store.Q, set string) ([]bucketHold, error) {
	now := s.now()
	rs, err := q.FJLive(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []bucketHold
	for _, v := range rs {
		if v.Binding.Set != set || v.Status != "approved" {
			continue
		}
		if v.Until > now.UnixMilli() {
			out = append(out, fjGrantHold(v.ID, time.UnixMilli(v.Until)))
		}
		if v.StandingUntil > now.UnixMilli() {
			out = append(out, fjStandingHold(v.ID, time.UnixMilli(v.StandingUntil)))
		}
	}
	return out, nil
}

// fjHoldLive reports whether an fj:, fjstanding: or fjissue: hold is still justified.
func (s *Server) fjHoldLive(ctx context.Context, q *store.Q, kind, id string) bool {
	now := s.now().UnixMilli()
	if kind == "fjissue" {
		v, err := q.FJIssue(ctx, id)
		return err == nil && v.Status == "approved" && v.Decided > now-2*60*1000
	}
	v, err := q.FJRequest(ctx, id, false)
	if err != nil {
		return false
	}
	if kind == "fj" {
		return v.Status == "approved" && v.Until > now
	}
	return v.Status == "approved" && v.StandingUntil > now
}

// fjItemView is the Forgejo part of a Vault set view.
type fjItemView struct {
	BaseURL    string          `json:"base_url"`
	Login      string          `json:"login"`
	UserID     int64           `json:"user_id"`
	Digest     string          `json:"digest"`
	CloneHosts []string        `json:"clone_hosts"`
	Bounds     fjaccess.Bounds `json:"bounds"`
	CheckedAt  int64           `json:"checked_at"`
}
