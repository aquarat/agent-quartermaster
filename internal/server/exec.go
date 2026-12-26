package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/cmdcheck"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/policy"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/sshcert"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// Command-bound SSH (docs/EXEC.md). A request of kind "exec" names a target, a login user
// and an argv; the certificate's forced command starts the target's own aqmas as the exec
// helper with a ticket the SSH CA signed. Ordinary-tier requests may be approved by a
// command template, an exec "don't ask again" rule or an SSH standing rule; the high tier
// (root, high-risk target, interpreter, privilege, a high finding of the static command
// analysis) only ever by an individual owner tap. A command the analysis refuses is turned
// away when it is asked for (execcheck.go).

func (s *Server) execSpec(e *store.ExecRecord) execspec.Spec {
	return execspec.Spec{Argv: e.Argv, Cwd: e.Cwd, Env: e.Env, Stdin: e.Stdin}
}

// execTarget resolves a configured target that offers exec.
func (s *Server) execTarget(name string) (config.Target, execspec.Helper, error) {
	t, ok := s.cfg.Target(name)
	if !ok {
		return t, execspec.Helper{}, errConflict("target no longer configured")
	}
	h, ok := t.Exec()
	if !ok {
		return t, h, errBad("exec is not available for target " + t.Name + ": the owner has not configured its exec helper (exec_helper), so it cannot run bound commands; use aqmas ssh, or ask the owner")
	}
	return t, h, nil
}

func (s *Server) handleCreateExec(w http.ResponseWriter, r *http.Request, h *store.Host, in *api.AccessRequest) {
	ctx := r.Context()
	if !s.store.Q().Scoped() {
		s.writeErr(w, r, errBad("exec needs a broker that has cut over to organisations"))
		return
	}
	e := in.Exec
	if e == nil || in.SSH != nil || in.Cloudflare != nil || in.TTLSeconds != 0 || in.Indefinite {
		s.writeErr(w, r, errBad(`kind "exec" takes an exec object and no ttl_seconds: the certificate lives one minute`))
		return
	}
	if err := validReason(in.Reason); err != nil {
		s.writeErr(w, r, err)
		return
	}
	// A target held for a configuration review answers with the review error, as for SSH
	// (to admitted hosts only; resolveTarget decides).
	tgt, err := s.resolveTarget(ctx, h.ID, e.TargetHost, e.LoginUser)
	if err != nil {
		if isConfigHeld(err) {
			s.writeErr(w, r, err)
			return
		}
		s.writeErr(w, r, errNotFound())
		return
	}
	pub, err := sshcert.ParseEd25519(e.PublicKey)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	spec := execspec.Spec{Argv: e.Argv, Cwd: e.Cwd, Env: execspec.SortEnv(e.Env), Stdin: e.Stdin}
	if err := spec.Validate(); err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	if n := execspec.TicketSizeFor(tgt.Name, e.LoginUser, spec); n > execspec.MaxTicketBytes {
		s.writeErr(w, r, errBad(fmt.Sprintf("the command, its env and cwd are too large for an exec certificate (%d bytes encoded, at most %d)", n, execspec.MaxTicketBytes)))
		return
	}
	now := s.now()
	// The static analysis (docs/EXEC.md §5.1): a command too dynamic or obfuscated to read is
	// refused before the owner is asked; a high finding makes the request high tier.
	report := execAnalysis(spec)
	if err := commandRefusal(report, spec.Argv, spec.Stdin); err != nil {
		// Each refusal is audited and asks nobody: an hourly bound per host (hostlimit.go).
		if !s.hourly.execRefused.take(h.ID, now, execRefusedPerHour) {
			s.writeErr(w, r, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("the broker refused %d commands of this host in the last hour as too hard to read: stop sending such commands and see `aqmas guide`, \"Writing commands that pass\"", execRefusedPerHour)})
			return
		}
		_ = s.store.Tx(ctx, func(q *store.Q) error {
			return q.Audit(ctx, now, "host:"+h.Name, "exec_refused", "host:"+h.Name, truncUTF8(fmt.Sprintf("exec %s@%s argv=%s stdin=%d findings=%s",
				e.LoginUser, tgt.Name, execspec.EncodeArgv(spec.Argv), len(spec.Stdin), cmdcheck.Encode(report.Findings)), 12<<10))
		})
		s.writeErr(w, r, err)
		return
	}
	flags := execspec.WithAnalysis(execspec.SpecFlags(e.LoginUser, tgt.HighRisk, spec), cmdcheck.AnyHigh(report.Signed()))
	req := &store.Request{
		ID: ids.New(), HostID: h.ID, HostName: h.Name, PeerAddress: peerIP(r), Kind: api.KindExec,
		RequestedTarget: e.TargetHost, TargetHost: tgt.Name, TargetAddress: tgt.Address, TargetPort: tgt.Port,
		LoginUser: e.LoginUser, Principal: tgt.Principal(e.LoginUser),
		PublicKey: string(ssh.MarshalAuthorizedKey(pub)), KeyFingerprint: ssh.FingerprintSHA256(pub),
		Reason: in.Reason, Requester: in.Requester, TTLRequested: execspec.CertSeconds, Status: api.StatusPending,
		CreatedAt: now, ExpiresAt: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)), ScopeParams: execspec.Digest(spec),
	}
	if _, err := sshcert.SourceAddress(req.PeerAddress); err != nil {
		s.writeErr(w, r, errBad("cannot determine peer address"))
		return
	}
	var used *store.Standing
	err = s.store.Tx(ctx, func(q *store.Q) error {
		used = nil
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		b, err := q.PersonalResource(ctx, h.ID, "ssh-ca", tgt.Name, now)
		if err != nil {
			return mapNotFound(err)
		}
		// Root on the bastion itself (decision 261206-160000-01): only hosts on root's own
		// allowlist, from their listed address, as for root sessions.
		if err := s.bastionExecAllowed(ctx, q, tgt, h, req.PeerAddress); err != nil {
			return err
		}
		// Only now, for a target this host may see: say whether it runs exec at all.
		_, helper, err := s.execTarget(tgt.Name)
		if err != nil {
			return err
		}
		rec := &store.ExecRecord{RequestID: req.ID, Argv: spec.Argv, Cwd: spec.Cwd, Env: spec.Env, Stdin: spec.Stdin, Flags: flags, Helper: helper.Path}
		decidedBy := ""
		if !execspec.High(flags) {
			auto, tap, note, err := s.execTemplateMatch(ctx, q, b, h.ID, req.LoginUser, spec, now)
			if err != nil {
				return err
			}
			switch {
			case auto != nil:
				rec.TemplateID, rec.TemplateRevision, decidedBy = auto.ID, auto.rev, "template:"+auto.Name
			case tap != nil:
				rec.TemplateID, rec.TemplateRevision, rec.TemplateNote = tap.ID, tap.rev, note
			}
			if decidedBy == "" && s.caOpen(ctx, q, seal.RoleSSHCA) {
				rules, err := s.execStanding(ctx, q, req)
				if err != nil {
					return err
				}
				if len(rules) > 0 {
					used, decidedBy = rules[0], "standing"
					req.StandingID = used.ID
				}
			}
		}
		if decidedBy == "" {
			if n, err := s.allPending(ctx, q, h.ID, now); err != nil {
				return err
			} else if n >= MaxPendingPerHost {
				return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "too many pending requests from this host"}
			}
			if err := s.requestRoom(ctx, q, h.ID, now); err != nil {
				return err
			}
			if err := q.InsertPersonalRequest(ctx, req); err != nil {
				return err
			}
			if err := q.InsertExecRecord(ctx, rec); err != nil {
				return err
			}
			return q.Audit(ctx, now, "host:"+h.Name, "request", "request:"+req.ID, execAuditLine(req, rec))
		}
		req.Status, req.DecidedAt, req.DecisionNote = api.StatusApproved, &now, "approved by "+decidedBy
		if err := q.InsertPersonalRequest(ctx, req); err != nil {
			return err
		}
		if err := q.InsertExecRecord(ctx, rec); err != nil {
			return err
		}
		if used != nil {
			if err := q.UseStanding(ctx, used.ID, now); err != nil {
				return err
			}
		}
		g, err := s.issueExecGrant(ctx, q, req, rec, decidedBy, now)
		if err != nil {
			if isLocked(err) {
				return errStandingClosed
			}
			return err
		}
		what := "template=" + rec.TemplateID + "@" + fmt.Sprint(rec.TemplateRevision)
		if used != nil {
			what = "standing=" + used.ID
		}
		return q.Audit(ctx, now, "system", "exec_auto_approve", "request:"+req.ID, fmt.Sprintf("%s grant=%s %s", what, g.ID, execAuditLine(req, rec)))
	})
	if errors.Is(err, errStandingClosed) {
		err = errConflict("the SSH CA closed while approving; run the command again")
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if used != nil {
		s.holdCA(ctx, seal.RoleSSHCA, standingHold(used))
	}
	s.bcast.notify()
	// Shadow vote (docs/LLM-VETTING.md): after the commit, never blocks; every exec request,
	// whether it waits for the owner or a template or rule approved it.
	s.vetEnqueue(vetapi.KindExec, req.ID)
	url := s.approveURL(req.ID)
	if req.Status == api.StatusPending {
		// ntfy as before, and a Web Push snapshot (docs/NOTIFICATIONS.md).
		text := fmt.Sprintf("aqmas: %s wants to run on %s as %s: %s", h.Name, req.TargetHost, req.LoginUser, execShort(spec.Argv))
		if tgt.Source == config.SourceBastion {
			text = fmt.Sprintf("aqmas: %s wants to RUN A COMMAND AS ROOT ON AQMAS ITSELF: %s", h.Name, execShort(spec.Argv))
		}
		s.announce(notice{Title: "aqmas: " + h.Name, Text: text, URL: url, ID: req.ID, Host: h.Name, Kind: pkExec})
	}
	writeJSON(w, http.StatusCreated, api.RequestCreated{ID: req.ID, Status: req.Status, ApproveURL: url, PollAfterMS: PollAfterMS, ExpiresAt: req.ExpiresAt})
}

// vetExecLookup is what shadow vetting (vetting.go, docs/LLM-VETTING.md) reads of an exec
// request: target, login user, the exact command (its canonical argv text, as the owner signs
// it), reason and requester, plus the exec kind's own analysis in Parsed: argv, cwd, env (public
// values, signed and shown on the card), the size and SHA-256 of stdin (never its bytes), the
// risk flags and tier, and the template that named or approved it. Installed on the feeder
// when vetting is configured (server.go).
func (s *Server) vetExecLookup(ctx context.Context, id string) (*vetExec, error) {
	q := s.store.Q()
	r, err := q.GetRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Kind != api.KindExec {
		return nil, fmt.Errorf("request %s is of kind %s", id, r.Kind)
	}
	rec, err := q.ExecRecordOf(ctx, id)
	if err != nil {
		return nil, err
	}
	parsed, err := json.Marshal(map[string]any{
		"argv": rec.Argv, "cwd": rec.Cwd, "env": execspec.SortEnv(rec.Env),
		"stdin_bytes": len(rec.Stdin), "stdin_sha256": execspec.StdinSHA256(rec.Stdin),
		"flags": append([]string{}, rec.Flags...), "tier": execspec.Tier(rec.Flags), "analysis": findingsJSON(execAnalysis(s.execSpec(rec)).Signed()),
		"template": rec.TemplateID, "template_revision": rec.TemplateRevision,
	})
	if err != nil {
		return nil, err
	}
	requester, err := json.Marshal(r.Requester)
	if err != nil {
		return nil, err
	}
	return &vetExec{HostID: r.HostID, PeerAddress: r.PeerAddress, Target: r.TargetHost, LoginUser: r.LoginUser,
		Command: execspec.EncodeArgv(rec.Argv), Parsed: parsed, TTLSeconds: execspec.CertSeconds, Reason: r.Reason,
		Requester: requester, Status: r.Status, DecidedBy: rec.DecidedBy, CreatedAt: r.CreatedAt}, nil
}

// truncUTF8 cuts s to at most n bytes without splitting a character.
func truncUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func execShort(argv []string) string {
	t := strings.Join(argv, " ")
	if len(t) > 120 {
		t = truncUTF8(t, 117) + "..."
	}
	return t
}

func execAuditLine(req *store.Request, rec *store.ExecRecord) string {
	line := fmt.Sprintf("exec %s@%s argv=%s cwd=%s env=%s stdin=%d flags=%s key=%s from=%s", req.LoginUser, req.TargetHost, execspec.EncodeArgv(rec.Argv), rec.Cwd,
		execspec.EncodeEnv(rec.Env), len(rec.Stdin), strings.Join(rec.Flags, ","), req.KeyFingerprint, req.PeerAddress)
	if len(line) > 12<<10 {
		line = truncUTF8(line, 12<<10) + "…"
	}
	return line
}

type matchedTemplate struct {
	api.ExecTemplate
	rev int
}

// execTemplateMatch finds the templates of the binding's organisation that cover the request.
// auto is set only when an auto template may decide now (SSH CA open, under the caps); tap is
// the template to name on the card otherwise, with note saying why it did not decide.
func (s *Server) execTemplateMatch(ctx context.Context, q *store.Q, b organisations.Resource, host int64, user string, spec execspec.Spec, now time.Time) (auto, tap *matchedTemplate, note string, err error) {
	list, rev, err := q.ExecTemplates(ctx, b.OrgID)
	if err != nil {
		return nil, nil, "", err
	}
	t, _ := s.cfg.Target(b.SetSlug)
	var autos, taps, lapsed []api.ExecTemplate
	for _, x := range list {
		if !execspec.Match(x, b.SetID, user, spec) {
			continue
		}
		if x.Approval == execspec.ApprovalAuto && !t.HighRisk {
			// An auto template approves only within its time limit (autoapproval.go).
			live, err := s.autoLive(ctx, q, execAutoSetting(b.OrgID, x), now)
			if err != nil {
				return nil, nil, "", err
			}
			if !live {
				lapsed = append(lapsed, x)
				continue
			}
			autos = append(autos, x)
		} else {
			taps = append(taps, x)
		}
	}
	if len(autos) == 0 && len(lapsed) > 0 {
		first := &matchedTemplate{lapsed[0], rev}
		return nil, first, "matches template " + first.Name + "; its automatic approval lapsed (renew it on the Approvals page)", nil
	}
	if len(autos) > 0 {
		first := &matchedTemplate{autos[0], rev}
		if !s.caOpen(ctx, q, seal.RoleSSHCA) {
			return nil, first, "matches template " + first.Name + "; the SSH CA is closed (approving re-arms templates until restart)", nil
		}
		all, err := q.CountExecTemplateUses(ctx, host, "", now.Add(-time.Hour))
		if err != nil {
			return nil, nil, "", err
		}
		if all >= execspec.HostTemplatesPerHr {
			return nil, first, fmt.Sprintf("matches template %s; this host is over %d template approvals an hour", first.Name, execspec.HostTemplatesPerHr), nil
		}
		// The first matching auto template that is under its own hourly cap decides.
		for _, x := range autos {
			n, err := q.CountExecTemplateUses(ctx, host, x.ID, now.Add(-time.Hour))
			if err != nil {
				return nil, nil, "", err
			}
			if n < x.MaxPerHour {
				return &matchedTemplate{x, rev}, nil, "", nil
			}
		}
		return nil, first, fmt.Sprintf("matches template %s; over its limit of %d an hour for this host", first.Name, first.MaxPerHour), nil
	}
	if len(taps) > 0 {
		return nil, &matchedTemplate{taps[0], rev}, "matches template " + taps[0].Name + " (needs a tap)", nil
	}
	return nil, nil, "", nil
}

// execStanding lists the standing rules that approve an ordinary-tier exec request: an exec
// "don't ask again" rule for exactly this command, or an SSH standing rule for the same host,
// address, target and login user (an exec certificate is narrower than that login).
func (s *Server) execStanding(ctx context.Context, q *store.Q, r *store.Request) ([]*store.Standing, error) {
	rec, err := q.ExecRecordOf(ctx, r.ID)
	if err == nil && execspec.High(rec.Flags) {
		return nil, nil
	}
	now := s.now()
	rules, err := q.ActiveStanding(ctx, r.HostID, now)
	if err != nil {
		return nil, err
	}
	var out []*store.Standing
	for _, st := range rules {
		rule := policy.Rule{HostID: st.HostID, PeerAddress: st.PeerAddress, Kind: st.Kind, Target: st.TargetHost, LoginUser: st.LoginUser,
			MaxTTL: st.MaxTTL, ExpiresAt: st.ExpiresAt, Revoked: st.RevokedAt != nil, Scope: st.Scope, ScopeParams: st.ScopeParams, Mode: st.Mode}
		cand := policy.Candidate{HostID: r.HostID, PeerAddress: r.PeerAddress, Kind: api.KindExec, Target: r.TargetHost, LoginUser: r.LoginUser, TTL: execspec.CertSeconds, ScopeParams: r.ScopeParams}
		if st.Kind == api.KindSSH {
			cand.Kind, cand.ScopeParams = api.KindSSH, ""
		}
		if !policy.Matches(rule, cand, now) {
			continue
		}
		source, err := q.GetRequest(ctx, st.SourceRequestID)
		if err != nil || source.Principal != r.Principal || source.TargetAddress != r.TargetAddress || source.TargetPort != r.TargetPort {
			continue
		}
		if t, ok := s.cfg.Target(r.TargetHost); !ok || t.HighRisk || r.LoginUser == "root" {
			continue
		}
		out = append(out, st)
	}
	return out, nil
}

// issueExecGrant signs the ticket and the certificate inside the caller's transaction: one
// minute, source-address, the forced command that starts the target's helper, no extension.
func (s *Server) issueExecGrant(ctx context.Context, q *store.Q, req *store.Request, rec *store.ExecRecord, decidedBy string, now time.Time) (*store.Grant, error) {
	// Never a certificate for a target whose configuration change waits for review.
	if err := s.heldErr(req.TargetHost); err != nil {
		return nil, err
	}
	tgt, helper, err := s.execTarget(req.TargetHost)
	if err != nil {
		return nil, errConflict(err.Error())
	}
	if !tgt.AllowsUser(req.LoginUser) || tgt.Principal(req.LoginUser) != req.Principal || tgt.Address != req.TargetAddress || tgt.Port != req.TargetPort || helper.Path != rec.Helper {
		return nil, errConflict("target, login user or exec helper no longer configured as requested")
	}
	pub, err := sshcert.ParseEd25519(req.PublicKey)
	if err != nil {
		return nil, errConflict("stored public key invalid")
	}
	ttl := secs(execspec.CertSeconds)
	nb, na := sshcert.Validity(now, ttl)
	g := &store.Grant{ID: ids.New(), RequestID: req.ID, HostID: req.HostID, HostName: req.HostName, Kind: api.KindExec, TargetHost: tgt.Name,
		LoginUser: req.LoginUser, Principals: []string{req.Principal}, NotBefore: nb, NotAfter: na, PeerAddress: req.PeerAddress}
	serial, err := q.InsertGrant(ctx, g)
	if err != nil {
		return nil, err
	}
	g.Serial = serial
	tk := execspec.Ticket{V: 1, Grant: g.ID, Target: tgt.Name, User: req.LoginUser, Tier: execspec.Tier(execFlags(req.LoginUser, tgt.HighRisk, s.execSpec(rec))), Argv: rec.Argv, Cwd: rec.Cwd, Env: rec.Env,
		StdinBytes: len(rec.Stdin), StdinSHA256: execspec.StdinSHA256(rec.Stdin), NotAfter: na.Unix(), Nonce: execspec.NewNonce()}
	var cert *ssh.Certificate
	var fc string
	err = s.withCA(ctx, q, seal.RoleSSHCA, func(p *pki.PKI) error {
		tok, err := execspec.SignTicket(tk, p.SSHSigner)
		if err != nil {
			return err
		}
		if fc, err = execspec.ForceCommand(helper, tgt.Name, tok); err != nil {
			return err
		}
		cert, err = sshcert.Sign(p.SSHSigner, sshcert.Params{Serial: uint64(serial), KeyID: fmt.Sprintf("aqmas:%s:%s:%s:exec", g.ID, req.HostName, tgt.Name),
			Principals: g.Principals, SourceAddress: req.PeerAddress, ApprovedAt: now, TTL: ttl, PublicKey: pub,
			Extensions: map[string]string{}, Critical: map[string]string{"force-command": fc}})
		return err
	})
	if err != nil {
		return nil, err
	}
	g.Certificate = sshcert.Marshal(cert)
	if err := q.SetGrantCert(ctx, serial, g.Certificate); err != nil {
		return nil, err
	}
	if err := q.SetExecIssued(ctx, req.ID, decidedBy, fc); err != nil {
		return nil, errConflict("exec request already issued")
	}
	return g, nil
}

// execAction is buildAction for a pending exec request: the owner chooses approve or deny and,
// for the ordinary tier only, "don't ask again for exactly this command" (standing_seconds).
func (s *Server) execAction(ctx context.Context, q *store.Q, r *store.Request, in api.ChallengeRequest, a canon.Action) (canon.Action, error) {
	if in.CloseBuckets != nil || in.StandingHours != 0 || in.Indefinite || in.StandingIndefinite || in.TTLSeconds != 0 && in.TTLSeconds != execspec.CertSeconds {
		return a, errBad("an exec approval takes only standing_seconds: the certificate lives one minute")
	}
	if _, _, err := s.execTarget(r.TargetHost); err != nil && in.Action == canon.ActionApprove {
		return a, errConflict(err.Error())
	}
	if t, ok := s.cfg.Target(r.TargetHost); ok && in.Action == canon.ActionApprove {
		h, err := q.GetHost(ctx, r.HostID)
		if err != nil {
			return a, errConflict("the requesting host's identity was revoked")
		}
		if err := s.bastionExecAllowed(ctx, q, t, h, r.PeerAddress); err != nil {
			return a, errConflict("this host is no longer on the bastion's root allowlist")
		}
	}
	a.Address, a.Principal, a.TargetAddress, a.TargetPort = r.PeerAddress, r.Principal, r.TargetAddress, r.TargetPort
	a.RequestingHost, a.Kind, a.Target, a.LoginUser, a.KeyFingerprint = r.HostName, r.Kind, r.TargetHost, r.LoginUser, r.KeyFingerprint
	if in.Action == canon.ActionApprove {
		a.TTLSeconds = execspec.CertSeconds
	} else if in.StandingSeconds != 0 {
		return a, errBad("deny takes no standing_seconds")
	}
	// Before any standing limit is looked at: the high tier never gets a rule.
	if in.StandingSeconds != 0 {
		rec, err := q.ExecRecordOf(ctx, r.ID)
		if err != nil {
			return a, errConflict("exec request record missing")
		}
		t, ok := s.cfg.Target(r.TargetHost)
		if execspec.High(execFlags(r.LoginUser, !ok || t.HighRisk, s.execSpec(rec))) {
			return a, errBad("no \"don't ask again\" for a high-tier command: each one needs its own approval")
		}
	}
	return s.bindAction(ctx, q, a)
}

// bindExec fills the command fields of an exec action from the stored request.
func (s *Server) bindExec(ctx context.Context, q *store.Q, a canon.Action, r *store.Request) (canon.Action, error) {
	rec, err := q.ExecRecordOf(ctx, r.ID)
	if err != nil {
		return a, errConflict("exec request record missing")
	}
	a.Argv, a.Cwd, a.Env = execspec.EncodeArgv(rec.Argv), rec.Cwd, execspec.EncodeEnv(rec.Env)
	a.StdinBytes, a.StdinSHA256 = len(rec.Stdin), execspec.StdinSHA256(rec.Stdin)
	if a.Object == canon.ObjectRequest {
		t, ok := s.cfg.Target(r.TargetHost)
		report := execAnalysis(s.execSpec(rec))
		// A command stored by an older broker that this one's analysis refuses: deny only.
		if report.Refused() && a.Action == canon.ActionApprove {
			return a, errConflict("the command analysis refuses this command (aqmas was upgraded since it was asked): deny it, or let it expire")
		}
		flags := execspec.WithAnalysis(execspec.SpecFlags(r.LoginUser, !ok || t.HighRisk, s.execSpec(rec)), cmdcheck.AnyHigh(report.Signed()))
		a.ExecFlags, a.ExecAnalysis = execspec.FlagText(flags), cmdcheck.Encode(report.Signed())
		a.ExecHelper, a.Template, a.TemplateRevision = rec.Helper, rec.TemplateID, rec.TemplateRevision
		if execspec.High(flags) {
			a.OffersStanding = false
		}
	}
	return a, nil
}

// applyExecApprove applies the owner's signed approval inside apply's transaction.
func (s *Server) applyExecApprove(ctx context.Context, q *store.Q, r *store.Request, a canon.Action, detail string, now time.Time) error {
	if a.TTLSeconds != execspec.CertSeconds {
		return errConflict("signed ttl outside policy")
	}
	rec, err := q.ExecRecordOf(ctx, r.ID)
	if err != nil {
		return errConflict("exec request record missing")
	}
	if a.StandingSeconds > 0 && execspec.High(rec.Flags) {
		return errConflict("no standing rule for a high-tier command")
	}
	if t, ok := s.cfg.Target(r.TargetHost); ok {
		h, err := q.GetHost(ctx, r.HostID)
		if err != nil {
			return errConflict("the requesting host's identity was revoked")
		}
		if err := s.bastionExecAllowed(ctx, q, t, h, r.PeerAddress); err != nil {
			return errConflict("this host is no longer on the bastion's root allowlist")
		}
	}
	if err := q.DecideRequest(ctx, r.ID, api.StatusApproved, "approved by owner", now); err != nil {
		return decideErr(err)
	}
	g, err := s.issueExecGrant(ctx, q, r, rec, "owner", now)
	if err != nil {
		return err
	}
	if err := q.Audit(ctx, now, "owner", "approve", "request:"+r.ID, fmt.Sprintf("grant=%s %s %s", g.ID, execAuditLine(r, rec), detail)); err != nil {
		return err
	}
	if a.StandingSeconds == 0 {
		return nil
	}
	// The host class's configured hours (owner devices have their own).
	h, err := q.GetHost(ctx, r.HostID)
	if err != nil {
		return errConflict("the requesting host's identity was revoked")
	}
	if err := actionWithinCeiling(a, s.cfg.TTL.ForHost(h.Class).MaxStandingHours, false); err != nil {
		return err
	}
	st := &store.Standing{ID: ids.New(), HostID: r.HostID, HostName: r.HostName, Kind: api.KindExec, TargetHost: r.TargetHost, LoginUser: r.LoginUser,
		MaxTTL: execspec.CertSeconds, CreatedAt: now, ExpiresAt: now.Add(secs(a.StandingSeconds)), SourceRequestID: r.ID, PeerAddress: r.PeerAddress, ScopeParams: r.ScopeParams}
	if err := q.InsertStanding(ctx, st); err != nil {
		return err
	}
	return q.Audit(ctx, now, "owner", "standing_create", "standing:"+st.ID, fmt.Sprintf("host=%s exec %s@%s argv=%s seconds=%d %s", r.HostName, r.LoginUser, r.TargetHost, execspec.EncodeArgv(rec.Argv), a.StandingSeconds, detail))
}

// execStatus is the agent's status of an exec request. The certificate is in exactly one
// response: the first poll after approval, from the requesting address, within two minutes.
func (s *Server) execStatus(ctx context.Context, q *store.Q, req *store.Request, peer string) (*api.RequestStatus, error) {
	out := &api.RequestStatus{ID: req.ID, Kind: req.Kind, Status: req.Status, DecidedAt: req.DecidedAt, DecisionNote: req.DecisionNote, OwnerNote: ownerNoteFor(ctx, q, noteRequest, req.ID, req.Status)}
	rec, err := q.ExecRecordOf(ctx, req.ID)
	if err != nil {
		return nil, err
	}
	out.DecidedBy = rec.DecidedBy
	if req.Status != api.StatusApproved {
		return out, nil
	}
	g, err := q.GrantByRequest(ctx, req.ID)
	if err != nil {
		return nil, err
	}
	// As for SSH: no certificate of a held target is handed out (config review).
	if err := s.heldErr(g.TargetHost); err != nil {
		return nil, err
	}
	tgt, ok := s.cfg.Target(g.TargetHost)
	if !ok || tgt.Address != req.TargetAddress || tgt.Port != req.TargetPort {
		return nil, errConflict("SSH destination changed; request again")
	}
	eg := &api.ExecGrant{Argv: rec.Argv, Cwd: rec.Cwd, Env: execspec.SortEnv(rec.Env), StdinBytes: len(rec.Stdin), StdinSHA256: execspec.StdinSHA256(rec.Stdin),
		ForceCommand: rec.ForceCommand, Template: rec.TemplateID, TemplateRevision: rec.TemplateRevision}
	out.Grant = &api.Grant{ID: g.ID, Kind: g.Kind, NotBefore: g.NotBefore, NotAfter: g.NotAfter, Exec: eg,
		SSH: &api.SSHGrant{Principals: g.Principals, TargetHost: g.TargetHost, TargetAddress: tgt.Address, TargetPort: tgt.Port, LoginUser: g.LoginUser,
			KnownHostsLine: sshcert.KnownHostsLine(tgt.Name, tgt.Address, tgt.Port, tgt.HostKey)}}
	now := s.now()
	switch {
	case rec.DeliveredAt != nil:
		out.DecisionNote = "the certificate was already collected: an exec certificate is handed out once"
	case req.DecidedAt == nil || now.After(req.DecidedAt.Add(secs(execspec.CollectSeconds))):
		if err := q.RevokeGrant(ctx, g.ID, now); err != nil && !errors.Is(err, store.ErrConflict) {
			return nil, err
		}
		if err := q.MarkRequestRevoked(ctx, req.ID); err != nil {
			return nil, err
		}
		if err := q.Audit(ctx, now, "system", "grant_revoke", "grant:"+g.ID, "exec certificate not collected in time"); err != nil {
			return nil, err
		}
		out.Status, out.Grant, out.DecisionNote = api.StatusRevoked, nil, "exec certificate not collected in time; ask again"
	case peer != req.PeerAddress:
		return nil, errConflict("collect the certificate from the address that asked for it")
	case g.RevokedAt != nil:
		out.DecisionNote = "the grant was revoked"
	default:
		if err := q.MarkExecDelivered(ctx, req.ID, now); err != nil {
			return nil, errConflict("the certificate is no longer available")
		}
		if err := q.Audit(ctx, now, "host:"+req.HostName, "exec_cert_delivered", "grant:"+g.ID, fmt.Sprintf("to=%s key=%s until=%s", peer, req.KeyFingerprint, g.NotAfter.UTC().Format(time.RFC3339))); err != nil {
			return nil, err
		}
		out.Grant.SSH.Certificate = g.Certificate
	}
	return out, nil
}

// execItem is the approval card of an exec request.
func (s *Server) execItem(ctx context.Context, rq *store.Request, a canon.Action, maxHours int) (*api.PendingItem, error) {
	q := s.store.Q()
	rec, err := q.ExecRecordOf(ctx, rq.ID)
	if err != nil {
		return nil, err
	}
	similar, err := q.CountBoundSimilar(ctx, rq.ID, s.now().Add(-7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	t, ok := s.cfg.Target(rq.TargetHost)
	report := execAnalysis(s.execSpec(rec))
	flags := execspec.WithAnalysis(execspec.SpecFlags(rq.LoginUser, !ok || t.HighRisk, s.execSpec(rec)), cmdcheck.AnyHigh(report.Signed()))
	pe := &api.PendingExec{TargetHost: rq.TargetHost, TargetAddress: rq.TargetAddress, TargetPort: rq.TargetPort, LoginUser: rq.LoginUser, Principal: rq.Principal,
		KeyFingerprint: rq.KeyFingerprint, Argv: rec.Argv, Cwd: rec.Cwd, Env: execspec.SortEnv(rec.Env), Stdin: rec.Stdin, StdinSHA256: execspec.StdinSHA256(rec.Stdin),
		Flags: flags, Helper: rec.Helper, Tier: execspec.Tier(flags), Template: rec.TemplateID, TemplateRevision: rec.TemplateRevision, TemplateNote: rec.TemplateNote,
		Analysis: findingsJSON(report.Signed()), AnalysisRefused: report.RefusalMessage(rec.Argv, rec.Stdin)}
	if pe.Stdin == nil {
		pe.Stdin = []byte{}
	}
	if rec.TemplateID != "" {
		if b, err := q.BoundResource(ctx, rq.HostID, rq.ID, s.now()); err == nil {
			if l, _, err := q.ExecTemplates(ctx, b.OrgID); err == nil {
				if i := slices.IndexFunc(l, func(x api.ExecTemplate) bool { return x.ID == rec.TemplateID }); i >= 0 {
					pe.TemplateName = l[i].Name
				}
			}
		}
	}
	risk := "normal"
	if pe.Tier == execspec.TierHigh {
		risk = "high"
	}
	return &api.PendingItem{ScopedFacts: a.CardFacts(), ID: rq.ID, Kind: rq.Kind, CreatedAt: rq.CreatedAt, ExpiresAt: rq.ExpiresAt,
		RequestingHost: rq.HostName, RequestingAddress: rq.PeerAddress, Requester: rq.Requester, Reason: rq.Reason, MaxStandingHours: maxHours,
		Exec: pe, TTLRequested: execspec.CertSeconds, TTLMax: execspec.CertSeconds, Risk: risk, SimilarRecent: similar}, nil
}

// ---- command templates ----

func (s *Server) hostExecTemplates(ctx context.Context, q *store.Q, org, set string) ([]api.HostExecTemplate, error) {
	l, _, err := q.ExecTemplates(ctx, org)
	if err != nil {
		return nil, err
	}
	var out []api.HostExecTemplate
	for _, t := range l {
		if slices.Contains(t.Targets, set) {
			out = append(out, api.HostExecTemplate{Name: t.Name, Users: t.Users, Argv: t.Argv, Params: t.Params, Cwd: t.Cwd, Approval: t.Approval})
		}
	}
	return out, nil
}

// execAutoHold keeps the SSH CA open for an organisation's auto templates until restart,
// Close all or the next template change (the ref names the revision).
func execAutoHold(org string, rev int) bucketHold {
	return bucketHold{Kind: "auto", Ref: fmt.Sprintf("execauto:%s@%d", org, rev), Reason: "re-arms exec templates until restart"}
}

// execAutoLive: the hold's revision is current and still has an auto template whose time
// limit has not run out or been turned off (autoapproval.go).
func (s *Server) execAutoLive(ctx context.Context, q *store.Q, id string) bool {
	org, rev, _ := strings.Cut(id, "@")
	l, cur, err := q.ExecTemplates(ctx, org)
	if err != nil || fmt.Sprint(cur) != rev {
		return false
	}
	now := s.now()
	return slices.ContainsFunc(l, func(t api.ExecTemplate) bool {
		return t.Approval == execspec.ApprovalAuto && s.autoInForce(ctx, q, api.AutoKindExec, org+"/"+t.ID, now)
	})
}

// execAutoHoldFor returns the hold an approval of r re-arms, if its organisation has auto
// templates.
func (s *Server) execAutoHoldFor(ctx context.Context, q *store.Q, r *store.Request) (bucketHold, bool) {
	if !q.Scoped() || r.Kind != api.KindExec { // only an exec approval re-arms templates
		return bucketHold{}, false
	}
	b, err := q.BoundResource(ctx, r.HostID, r.ID, s.now())
	if err != nil {
		return bucketHold{}, false
	}
	_, rev, err := q.ExecTemplates(ctx, b.OrgID)
	if err != nil || rev == 0 {
		return bucketHold{}, false
	}
	id := fmt.Sprintf("%s@%d", b.OrgID, rev)
	if !s.execAutoLive(ctx, q, id) {
		return bucketHold{}, false
	}
	return execAutoHold(b.OrgID, rev), true
}

// GET /api/ui/exec-templates: every organisation's templates and how often each decided in
// the last 24 hours.
func (s *Server) handleExecTemplates(w http.ResponseWriter, r *http.Request, sess string) {
	ctx := r.Context()
	out := []api.ExecTemplates{}
	if !s.store.Q().Scoped() || s.maintenance {
		writeJSON(w, http.StatusOK, out)
		return
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		cat, err := s.ownerCatalogue(ctx, q, sess, pk)
		if err != nil {
			return err
		}
		uses, err := q.CountExecTemplateUsesAll(ctx, s.now().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		for _, o := range cat.Orgs {
			l, rev, err := q.ExecTemplates(ctx, o.ID)
			if err != nil {
				return err
			}
			u := map[string]int{}
			for _, t := range l {
				u[t.ID] = uses[t.ID]
			}
			out = append(out, api.ExecTemplates{OrgID: o.ID, Revision: rev, Templates: l, Uses24h: u})
		}
		return nil
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// execTemplatesCheck re-derives the change from the stored list and the catalogue: the plan
// must be exactly "replace the current list (at its revision) by this one".
func (s *Server) execTemplatesCheck(ctx context.Context, q *store.Q, sess string, pk int64, org string, plan string) (api.ExecTemplatesChange, error) {
	var c api.ExecTemplatesChange
	bad := errConflict("templates or catalogue changed; reload and review again")
	if json.Unmarshal([]byte(plan), &c) != nil {
		return c, errBad("invalid template plan")
	}
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return c, err
	}
	i := slices.IndexFunc(cat.Orgs, func(o api.CatalogueOrg) bool { return o.ID == org })
	if i < 0 {
		return c, errNotFound()
	}
	o := cat.Orgs[i]
	cur, rev, err := q.ExecTemplates(ctx, org)
	if err != nil {
		return c, err
	}
	want := api.ExecTemplatesChange{Owner: cat.OwnerID, Org: api.CatalogueNode{ID: o.ID, Slug: o.Slug, Title: o.Title, Revision: rev}, Old: cur, New: c.New, ResultRevision: rev + 1}
	if want.New == nil {
		return c, errBad("new_templates is required")
	}
	text, err := json.Marshal(want)
	if err != nil || string(text) != plan {
		return c, bad
	}
	if err := execspec.ValidateTemplates(c.New); err != nil {
		return c, errBad(err.Error())
	}
	// Targets are this organisation's SSH target sets; users are login users of every one.
	sets := map[string]config.Target{}
	for _, v := range o.Services {
		for _, set := range v.Sets {
			if set.Kind != "ssh-ca" || set.Archived {
				continue
			}
			if t, ok := s.cfg.Target(set.Slug); ok {
				sets[set.ID] = t
			}
		}
	}
	for _, t := range c.New {
		for _, id := range t.Targets {
			tg, ok := sets[id]
			if !ok {
				return c, errBad(fmt.Sprintf("template %s: a target is not an SSH target of this organisation", t.Name))
			}
			if _, ok := tg.Exec(); !ok {
				return c, errBad(fmt.Sprintf("template %s: target %s has no exec helper configured", t.Name, tg.Name))
			}
			if t.Approval == execspec.ApprovalAuto && tg.HighRisk {
				return c, errBad(fmt.Sprintf("template %s: target %s is high-risk; only a tap template may name it", t.Name, tg.Name))
			}
			for _, u := range t.Users {
				if !tg.AllowsUser(u) {
					return c, errBad(fmt.Sprintf("template %s: %s is not a login user of %s", t.Name, u, tg.Name))
				}
			}
		}
	}
	return c, nil
}

func (s *Server) execTemplatesChallenge(ctx context.Context, sess, org string, in api.ChallengeRequest) (canon.Action, error) {
	a := canon.Action{Object: canon.ObjectExecTemplates, Action: in.Action, ID: org, Plan: in.Plan}
	if in.Action != "replace" || in.TTLSeconds != 0 || in.StandingHours != 0 || in.StandingSeconds != 0 || in.Nickname != "" || in.Indefinite || in.StandingIndefinite || in.CloseBuckets != nil {
		return a, errBad("invalid template proposal")
	}
	if !s.store.Q().Scoped() || s.maintenance {
		return a, errNotFound()
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		_, err = s.execTemplatesCheck(ctx, q, sess, pk, org, in.Plan)
		return err
	})
	return a, err
}

func (s *Server) execTemplatesApply(ctx context.Context, sess string, pk int64, sg canon.Signed) error {
	if sg.V != 2 || sg.Object != canon.ObjectExecTemplates {
		return errBad("invalid template signature")
	}
	return s.store.Tx(ctx, func(q *store.Q) error {
		c, err := s.execTemplatesCheck(ctx, q, sess, pk, sg.ID, sg.Plan)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(sg.Plan))
		if err := q.PutExecTemplates(ctx, sg.ID, c.ResultRevision, c.New, hex.EncodeToString(sum[:]), s.now()); err != nil {
			return err
		}
		// A template turned automatic gets its time limit from this tap (autoapproval.go).
		if err := s.syncAutoApprovals(ctx, q, "policy", s.now()); err != nil {
			return err
		}
		names := []string{}
		for _, t := range c.New {
			names = append(names, t.Name+"("+t.Approval+")")
		}
		return q.Audit(ctx, s.now(), "owner", "exec_templates_replace", "organisation:"+sg.ID,
			fmt.Sprintf("signer=%d nonce=%s revision=%d->%d templates=%s plan_sha256=%s", pk, sg.Nonce[:8], c.Org.Revision, c.ResultRevision, strings.Join(names, ","), hex.EncodeToString(sum[:])))
	})
}

// bastionExecAllowed refuses a command as root on the bastion itself ([bastion] exec, decision
// 261206-160000-01) from a host or address not on root's own allowlist. Any other target: nil.
func (s *Server) bastionExecAllowed(ctx context.Context, q *store.Q, t config.Target, h *store.Host, address string) error {
	if t.Source != config.SourceBastion {
		return nil
	}
	// Commands as root take one tap: they stay with root's explicit list, never "any host
	// admitted to Personal" (decision 261210-190000-01), where root sessions take two.
	if !bastionListed(s.bastionAllowList(), h, address) {
		return errForbidden("this host (at this address) is not allowed to run commands as root on the bastion; the owner sets that under Settings → Bastion access")
	}
	return nil
}
