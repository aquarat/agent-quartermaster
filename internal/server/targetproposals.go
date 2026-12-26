package server

// SSH target proposals (Forgejo issue #8, decision 261206-130000-01, docs/API.md "SSH target
// proposals"). A host admitted to the personal organisation proposes a new SSH target; the
// owner approves it on a card with one passkey tap. Approving is a configuration re-pin, as
// Settings → Configuration and Cloudflare from the web are: the target joins the pinned
// configuration with Source "web" (never the file), the SSH CA signs the history row, and the
// broker serves it at once, without a restart. The file's own [[targets]] win: a file target
// with the same name replaces the web one at the next start (the configuration review shows
// it). The owner may remove a target added this way with another tap.
//
// The broker reads the target's host key itself when the owner reviews a proposal: the key
// pinned is the broker's reading. An agent's key that differs cannot be approved; an agent's
// key alone (the broker could not reach the target) can, with a warning; no key at all cannot.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/sshtarget"
)

// TargetProposalTTL is how long a proposal waits for the owner (as an env proposal).
const TargetProposalTTL = ProposalTTL

// TargetProposalsPerHour bounds one host's proposals an hour, whatever became of them: each
// one notifies the owner (as organisation requests).
const TargetProposalsPerHour = 10

// targetMaxUsers and targetMaxAliases bound a proposal (a card must stay readable).
const (
	targetMaxUsers   = 8
	targetMaxAliases = 8
)

// keyscanTimeout bounds the broker's own reading of a host key.
const keyscanTimeout = 10 * time.Second

// ---- the pin ----

// webTargets are the pinned targets added on the page, by name.
func webTargets(c *organisations.PublicConfig) []config.Target {
	var out []config.Target
	for _, t := range c.TargetDefs() {
		if t.Source == config.SourceWeb {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b config.Target) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// webTargetsOverlay adds the pinned web targets to the loaded configuration at start, where
// the file has no target of their name and the result is valid. Only a verified pin is used;
// a web target left out shows as removed in the configuration review.
func (s *Server) webTargetsOverlay(p *organisations.Pinned) {
	if p == nil || !p.Verified || p.Config == nil {
		return
	}
	web := webTargets(p.Config)
	if len(web) == 0 {
		return
	}
	cfg := *s.cfg
	cfg.Targets = slices.Clone(s.cfg.Targets)
	for _, t := range web {
		if slices.ContainsFunc(cfg.Targets, func(f config.Target) bool { return f.Name == t.Name }) {
			s.log.Warn("the configuration file has a target with the name of one added on the approval page: the file's is used", "target", t.Name)
			continue
		}
		try := append(slices.Clone(cfg.Targets), t)
		if err := config.ValidateTargets(cfg.TTL, cfg.Bastion, try); err != nil {
			s.log.Warn("an SSH target added on the approval page cannot be used with this configuration", "target", t.Name, "error", err)
			continue
		}
		cfg.Targets = append(cfg.Targets, t)
	}
	s.cfg = &cfg
}

// withWebTargets is the file's targets with the served web targets whose names the file
// does not use (what a start would load).
func withWebTargets(file, live []config.Target) []config.Target {
	out := slices.Clone(file)
	for _, t := range live {
		if t.Source == config.SourceWeb && !slices.ContainsFunc(file, func(f config.Target) bool { return f.Name == t.Name }) {
			out = append(out, t)
		}
	}
	return out
}

// ---- validation ----

// hostKeyAlgos are the host key algorithms the broker asks for when it reads a key, by the
// key type an agent supplied ("" when it supplied none: the usual preference).
var hostKeyAlgos = map[string][]string{
	"":                  {ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
	ssh.KeyAlgoED25519:  {ssh.KeyAlgoED25519},
	ssh.KeyAlgoECDSA256: {ssh.KeyAlgoECDSA256},
	ssh.KeyAlgoECDSA384: {ssh.KeyAlgoECDSA384},
	ssh.KeyAlgoECDSA521: {ssh.KeyAlgoECDSA521},
	ssh.KeyAlgoRSA:      {ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
}

// parseHostKey reads one public host key line ("TYPE BASE64 [comment]") of a type the broker
// can read itself; it returns the key and its line without the comment.
func parseHostKey(line string) (ssh.PublicKey, string, error) {
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(opts) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("a host key is one public key line: TYPE BASE64 (as in /etc/ssh/ssh_host_ed25519_key.pub)")
	}
	if _, ok := hostKeyAlgos[k.Type()]; !ok {
		return nil, "", errors.New("a host key is ssh-ed25519, ecdsa-sha2-nistp256/384/521 or ssh-rsa")
	}
	if weakRSA(k) {
		return nil, "", errors.New("an RSA host key needs at least 2048 bits")
	}
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
}

// weakRSA reports an RSA key of fewer than 2048 bits: no such host key is pinned, whether an
// agent gave it or the broker read it.
func weakRSA(k ssh.PublicKey) bool {
	if ck, ok := k.(ssh.CryptoPublicKey); ok && k.Type() == ssh.KeyAlgoRSA {
		rk, ok := ck.CryptoPublicKey().(interface{ Size() int })
		return ok && rk.Size()*8 < 2048
	}
	return false
}

// proposableIP reports whether ip may be a proposed target's address: a machine's own LAN or
// public address, so not loopback, link-local, multicast or unspecified. checkProposed applies
// it to an address written as an IP, keyscan to every address it is about to connect to.
func proposableIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast())
}

func isLocalhostName(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// checkProposed validates and normalises what an agent proposes (the parts of a [[targets]]
// entry it may set); ttl is the broker's [ttl].
func checkProposed(in api.ProposedTarget, ttl config.TTL) (api.ProposedTarget, error) {
	out := in
	if !config.ValidName(in.Name) {
		return out, errBad("a target name is 1 to 63 lowercase letters, digits and hyphens, starting with a letter or digit")
	}
	if !sshtarget.ValidHost(in.Address) {
		return out, errBad("address: an IP address or a host name")
	}
	// A name is checked for what it resolves to when the broker reads the host key (keyscan):
	// nothing is resolved here, where a host asks. localhost and names under it are loopback
	// by definition.
	if ip := net.ParseIP(in.Address); ip != nil && !proposableIP(ip) || isLocalhostName(in.Address) {
		return out, errBad("address: a machine's own LAN or public address (not loopback, link-local, multicast or unspecified)")
	}
	if out.Port == 0 {
		out.Port = 22
	}
	if out.Port < 1 || out.Port > 65535 {
		return out, errBad("port: 1 to 65535")
	}
	if len(in.Users) == 0 || len(in.Users) > targetMaxUsers {
		return out, errBad(fmt.Sprintf("users: 1 to %d login users", targetMaxUsers))
	}
	out.Users = slices.Clone(in.Users)
	slices.Sort(out.Users)
	if len(slices.Compact(slices.Clone(out.Users))) != len(out.Users) {
		return out, errBad("users: a login user is named twice")
	}
	for _, u := range out.Users {
		if !config.ValidUser(u) {
			return out, errBad("users: a login user is 1 to 32 lowercase letters, digits, underscores and hyphens, starting with a letter or underscore")
		}
	}
	if len(in.Aliases) > targetMaxAliases {
		return out, errBad(fmt.Sprintf("aliases: at most %d", targetMaxAliases))
	}
	out.Aliases = nil
	if len(in.Aliases) > 0 {
		out.Aliases = slices.Clone(in.Aliases)
		slices.Sort(out.Aliases)
	}
	if in.HostKey != "" {
		_, line, err := parseHostKey(in.HostKey)
		if err != nil {
			return out, errBad("host_key: " + err.Error())
		}
		out.HostKey = line
	}
	if in.ExecHelper != "" && (!strings.HasPrefix(in.ExecHelper, "/") || !execspec.ValidConfigPath(in.ExecHelper)) {
		return out, errBad("exec_helper: the absolute path of a root-owned aqmas binary on the target, e.g. /usr/local/bin/aqmas (docs/EXEC.md)")
	}
	if in.MaxTTLSeconds < 0 || in.MaxTTLSeconds > 0 && in.MaxTTLSeconds < ttl.MinSeconds {
		return out, errBad(fmt.Sprintf("max_ttl_seconds: 0 (the global maximum) or at least %d", ttl.MinSeconds))
	}
	// Everything the file's rules check about the target on its own (aliases, principals,
	// exec): the list's other targets are the card's.
	if err := config.ValidateTargets(ttl, config.Bastion{}, []config.Target{proposedTarget(out, "")}); err != nil {
		return out, errBad(strings.TrimPrefix(err.Error(), "config: "))
	}
	return out, nil
}

// proposedTarget is the configuration entry a proposal becomes, with the host key to pin.
func proposedTarget(p api.ProposedTarget, hostKey string) config.Target {
	return config.Target{Name: p.Name, Address: p.Address, Port: p.Port, Users: slices.Clone(p.Users), Aliases: slices.Clone(p.Aliases), HostKey: hostKey,
		ExecHelper: p.ExecHelper, HighRisk: p.HighRisk, MaxTTLSeconds: p.MaxTTLSeconds, Source: config.SourceWeb}
}

func webTargetView(t config.Target) api.WebTarget {
	return api.WebTarget{Name: t.Name, Address: t.Address, Port: t.Port, Users: slices.Clone(t.Users), Aliases: slices.Clone(t.Aliases), HostKey: t.HostKey,
		ExecHelper: t.ExecHelper, HighRisk: t.HighRisk, MaxTTLSeconds: t.MaxTTLSeconds}
}

// ---- agent side ----

func (s *Server) targetAgentRoutes(m *http.ServeMux) {
	route := func(pattern string, f func(context.Context, *store.Q, *http.Request, *store.Host) (any, error)) {
		m.Handle(pattern, s.requireHost(func(w http.ResponseWriter, r *http.Request, h *store.Host) {
			// No network read inside BEGIN IMMEDIATE.
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				s.writeErr(w, r, errBad("body too large or unreadable"))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			ctx := r.Context()
			var out any
			call := &signCall{}
			err = s.store.Tx(ctx, func(q *store.Q) error {
				if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
					return err
				}
				if !q.Scoped() || s.maintenance {
					return errNotFound()
				}
				if _, err := q.SweepTargetProposals(ctx, s.now()); err != nil {
					return err
				}
				var err error
				out, err = f(context.WithValue(ctx, signCallKey{}, call), q, r, h)
				return err
			})
			if err != nil {
				s.writeErr(w, r, err)
				return
			}
			if call.after != nil {
				call.after()
			}
			writeJSON(w, 200, out)
		}))
	}
	route("POST /v2/target-proposals", s.targetPropose)
	m.Handle("GET /v2/target-proposals/{id}", s.requireHost(s.targetProposalPoll))
	route("POST /v2/target-proposals/{id}/cancel", s.targetProposalCancel)
}

// targetPropose is POST /v2/target-proposals. Every valid proposal from a host admitted to
// the personal organisation gets the same pending answer, whether or not a target of that
// name exists (the card says so): no existence oracle.
func (s *Server) targetPropose(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.TargetProposalBody
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.PersonalAdmission(ctx, h.ID, now); err != nil {
		return nil, errNotAdmitted()
	}
	t, err := checkProposed(in.ProposedTarget, s.cfg.TTL)
	if err != nil {
		return nil, err
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || !utf8.ValidString(in.Reason) || hasControl(in.Reason, false) {
		return nil, errBad("a reason is required: one line of 1 to 500 characters saying what the machine is and why agents need to reach it" + textNote(in.Reason, false))
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	if err := q.EnsureTargetProposals(ctx); err != nil {
		return nil, err
	}
	if dup, err := q.PendingTargetProposalFor(ctx, h.ID, t.Name, now); err != nil {
		return nil, err
	} else if dup {
		return nil, errConflict("this host already proposed a target of that name: wait for the owner's decision")
	}
	if n, err := q.TargetProposalsSince(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if n >= TargetProposalsPerHour {
		return nil, &apiErr{429, "rate_limited", fmt.Sprintf("this host proposed %d SSH targets in the last hour: wait for the owner's decisions, or ask the owner directly", TargetProposalsPerHour)}
	}
	if n, err := s.allPending(ctx, q, h.ID, now); err != nil {
		return nil, err
	} else if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	id := ids.New()
	out := api.TargetProposal{ID: id, Ref: ref(id), Host: h.Name, Address: peer, Target: t, Reason: in.Reason, Status: api.TargetProposalPending,
		Created: now.UnixMilli(), Expires: now.Add(TargetProposalTTL).UnixMilli()}
	if err := q.NewTargetProposal(ctx, h.ID, out); err != nil {
		return nil, err
	}
	if err := q.Audit(ctx, now, "host:"+h.Name, "target_proposal", "target_proposal:"+id, fmt.Sprintf("name=%s address=%s port=%d users=%s host_key=%t from=%s", t.Name, t.Address, t.Port, strings.Join(t.Users, ","), t.HostKey != "", peer)); err != nil {
		return nil, err
	}
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = func() {
			s.bcast.notify()
			s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s proposes a new SSH target %s [ref %s]", h.Name, t.Name, ref(id)), URL: s.cfg.PublicBaseURL + "/",
				ID: id, Host: h.Name, Kind: pkTargetProp})
		}
	}
	return out, nil
}

// visibleTargetProposal is a proposal as its own host sees it, from the address it was made
// from; anything else is not found.
func (s *Server) visibleTargetProposal(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (store.TargetProposalRow, error) {
	x, err := q.TargetProposal(ctx, r.PathValue("id"))
	if err != nil || x.Host != h.ID || x.P.Address != peerIP(r) {
		return x, errNotFound()
	}
	return x, nil
}

// targetProposalCancel is POST /v2/target-proposals/{id}/cancel.
func (s *Server) targetProposalCancel(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	x, err := s.visibleTargetProposal(ctx, q, r, h)
	if err != nil {
		return nil, err
	}
	if err = q.EndTargetProposal(ctx, x.P.ID, api.TargetProposalCancelled, "", s.now()); err != nil {
		return nil, conflictOr(err, "proposal no longer pending")
	}
	x.P.Status = api.TargetProposalCancelled
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = s.bcast.notify
	}
	return x.P, q.Audit(ctx, s.now(), "host:"+h.Name, "target_proposal_cancel", "target_proposal:"+x.P.ID, "name="+x.P.Target.Name)
}

// targetProposalPoll is GET /v2/target-proposals/{id}[?wait=SECONDS]: it returns as soon as
// the proposal is no longer pending.
func (s *Server) targetProposalPoll(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if !s.store.Q().Scoped() {
		s.writeErr(w, r, errNotFound())
		return
	}
	var out api.TargetProposal
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return false, err
		}
		x, err := s.visibleTargetProposal(ctx, q, r, h)
		if err != nil {
			return false, err
		}
		out = x.P
		if out.Status == api.TargetProposalPending && s.now().UnixMilli() >= out.Expires {
			out.Status = api.TargetProposalExpired
		}
		out.OwnerNote = ownerNoteFor(ctx, q, noteTargetProposal, out.ID, out.Status)
		return out.Status != api.TargetProposalPending, nil
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

// ---- owner side ----

func (s *Server) targetOwnerRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/targets", s.requireSession(s.ownerTargets))
	for path, f := range map[string]capHandler{"preview": s.targetPreview, "challenge": s.targetChallenge, "finish": s.targetFinish} {
		m.Handle("POST /api/ui/targets/"+path, s.requireSession(func(w http.ResponseWriter, r *http.Request, sess string) {
			out, err := f(r.Context(), r, sess)
			if err != nil {
				s.writeErr(w, r, err)
				return
			}
			writeJSON(w, 200, out)
		}))
	}
}

// targetsBlocked says why targets cannot be added or removed on the page now ("" when they
// can): a configuration change waits for review, or a restart is due.
func (s *Server) targetsBlocked() string {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	switch {
	case s.pin.rollback != nil && s.seal != nil:
		return "the configuration in the broker's database is older than the one it applied last (a restored backup?): confirm it in the Vault (Cloudflare) first; the SSH targets added on this page are not served until then"
	case s.pin.rollback != nil:
		return "the configuration in the broker's database is older than the one it applied last (a restored backup?), so the SSH targets added on this page are not served. If you restored a backup on purpose, delete config-pin.head in aqmasd's data directory (as root) and restart aqmasd; if you did not, someone changed the database"
	case s.pin.review != nil:
		return "a configuration change waits for your review (Settings → Configuration): approve it first"
	case s.pin.restartTTL || s.pin.restartCF:
		return "an approved configuration change takes effect when aqmasd restarts: restart it first"
	}
	return ""
}

// ownerTargets is GET /api/ui/targets.
func (s *Server) ownerTargets(w http.ResponseWriter, r *http.Request, sess string) {
	ctx := r.Context()
	out := api.OwnerTargets{Proposals: []api.TargetProposal{}, Web: []api.WebTargetView{}}
	if !s.store.Q().Scoped() || s.maintenance || s.sealSetup {
		writeJSON(w, 200, out)
		return
	}
	if err := s.configOwner(ctx, sess); err != nil {
		s.writeErr(w, r, err)
		return
	}
	rows, err := s.store.Q().PendingTargetProposals(ctx, s.now())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	for _, x := range rows {
		out.Proposals = append(out.Proposals, x.P)
	}
	for _, t := range s.cfg.TargetList() {
		if t.Source == config.SourceWeb {
			out.Web = append(out.Web, api.WebTargetView{WebTarget: webTargetView(t), HostKeyFingerprint: keyFingerprint(t.HostKey)})
		}
	}
	slices.SortFunc(out.Web, func(a, b api.WebTargetView) int { return strings.Compare(a.Name, b.Name) })
	out.PinnedSHA, out.Reason = s.configPin(), s.targetsBlocked()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, out)
}

// targetPlan is one checked change: what the owner reviews and signs.
type targetPlan struct {
	in       api.TargetChange
	proposal *store.TargetProposalRow
	key      *api.TargetKeyCheck
	remove   *config.Target
	targets  []config.Target // the served targets after the change (add, remove)
	pinned   *organisations.Pinned
	cand     *organisations.Plan
	review   *organisations.ConfigReview
	text     string // reviewJSON(review)
	problems []string
	warnings []string
}

// keyFingerprint is "SHA256:…" of a key line ("" for "").
func keyFingerprint(line string) string {
	if line == "" {
		return ""
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// A scanFailure is why the broker's own reading of a host key failed, one of a fixed set. The
// machine at the address is chosen by the proposing host, and an SSH error quotes what the
// other side sent: the card gets the broker's words for the failure, never the machine's.
type scanFailure int

const (
	scanAnswered    scanFailure = iota // something answered, but with no host key the broker could read
	scanNoAlgorithm                    // an SSH server with no algorithm in common with the broker
	scanStalled                        // it accepted the connection and sent no host key in time
	scanWeakKey                        // its host key is an RSA key below the floor (weakRSA)
	scanNoName                         // the name does not resolve on the bastion
	scanRefused                        // the connection was refused
	scanTimeout                        // no answer in time
	scanUnreachable                    // any other failure to connect
	scanAddress                        // not an address the broker connects to (proposableIP)
)

func (f scanFailure) Error() string {
	switch f {
	case scanNoAlgorithm:
		return "the machine speaks SSH but offers no key exchange, cipher or host key type the broker accepts"
	case scanStalled:
		return fmt.Sprintf("the machine accepted the connection but sent no host key within %d s", keyscanTimeout/time.Second)
	case scanWeakKey:
		return "the machine's host key is an RSA key of fewer than 2048 bits"
	case scanNoName:
		return "the name does not resolve on the bastion"
	case scanRefused:
		return "connection refused"
	case scanTimeout:
		return fmt.Sprintf("no answer within %d s", keyscanTimeout/time.Second)
	case scanUnreachable:
		return "no connection from the bastion"
	case scanAddress:
		return "the address is, or resolves on the bastion to, a loopback, link-local, multicast or unspecified address"
	}
	return "the machine answered, but not with an SSH host key the broker could read"
}

// result is the failure as api.TargetKeyCheck.ScanResult.
func (f scanFailure) result() string {
	switch f {
	case scanAddress:
		return api.TargetScanAddress
	case scanNoName, scanRefused, scanTimeout, scanUnreachable:
		return api.TargetScanNoAnswer
	}
	return api.TargetScanAnswered
}

// scanFailureOf is err as a scanFailure (any other error: scanAnswered, the class that
// claims least).
func scanFailureOf(err error) scanFailure {
	var f scanFailure
	if errors.As(err, &f) {
		return f
	}
	return scanAnswered
}

// keyscan reads the host key the target presents (the first of algos it offers). It stops at
// the key: no login is attempted. It connects only to an address a target may have
// (proposableIP), whatever a name resolves to. Its errors are scanFailures.
func keyscan(ctx context.Context, address string, port int, algos []string) (ssh.PublicKey, error) {
	if isLocalhostName(address) {
		return nil, scanAddress
	}
	return scanHostKey(ctx, address, port, algos, proposableIP)
}

// scanHostKey is keyscan with the rule for the addresses it may connect to.
func scanHostKey(ctx context.Context, address string, port int, algos []string, allow func(net.IP) bool) (ssh.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, keyscanTimeout)
	defer cancel()
	// The rule is applied to the address of each connection attempt, after the name was
	// resolved and just before the socket connects: no second lookup can answer differently.
	// One refused address refuses the reading, even where another address of the name answers.
	var refused atomic.Bool
	d := net.Dialer{Control: func(_, to string, _ syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(to); err != nil || !allow(net.IP(ap.Addr().Unmap().AsSlice())) {
			refused.Store(true)
			return scanAddress
		}
		return nil
	}}
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	conn, err := d.DialContext(ctx, "tcp", addr)
	if conn != nil {
		defer conn.Close()
	}
	var noName *net.DNSError
	var ne net.Error
	switch {
	case refused.Load():
		return nil, scanAddress
	case err == nil:
	case errors.As(err, &noName):
		return nil, scanNoName
	case errors.Is(err, syscall.ECONNREFUSED):
		return nil, scanRefused
	case errors.As(err, &ne) && ne.Timeout():
		return nil, scanTimeout
	default:
		return nil, scanUnreachable
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var got ssh.PublicKey
	stop := errors.New("host key read")
	cfg := &ssh.ClientConfig{User: "aqmas-keyscan", HostKeyAlgorithms: algos, Timeout: keyscanTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return stop }}
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if got != nil {
		return got, nil
	}
	var noAlgo *ssh.AlgorithmNegotiationError
	switch {
	case errors.As(err, &noAlgo):
		return nil, scanNoAlgorithm
	case errors.As(err, &ne) && ne.Timeout():
		return nil, scanStalled
	}
	return nil, scanAnswered
}

// checkKey compares the broker's reading of the host key with the agent's.
func (s *Server) checkKey(ctx context.Context, t api.ProposedTarget) *api.TargetKeyCheck {
	c := &api.TargetKeyCheck{Supplied: t.HostKey, SuppliedFingerprint: keyFingerprint(t.HostKey)}
	var want ssh.PublicKey
	algos := hostKeyAlgos[""]
	if t.HostKey != "" {
		k, _, err := parseHostKey(t.HostKey)
		if err == nil {
			want, algos = k, hostKeyAlgos[k.Type()]
		}
	}
	scan := s.keyscan
	if scan == nil {
		scan = keyscan
	}
	got, err := scan(ctx, t.Address, t.Port, algos)
	if f := scanFailureOf(err); err != nil && want != nil && (f == scanAnswered || f == scanNoAlgorithm) {
		// The machine may simply not offer the agent's key type: then it does not have the
		// agent's key (review finding: an unoffered type must not read as "unreachable"). Only
		// a machine that answered is asked again: nothing else is worth a second connection.
		if k, err2 := scan(ctx, t.Address, t.Port, hostKeyAlgos[""]); err2 == nil {
			got, err = k, nil
		}
	}
	if got != nil && want == nil && weakRSA(got) {
		// The floor an agent's key is held to (an agent's key never equals such a key, so with
		// one this is a mismatch below).
		got, err = nil, scanWeakKey
	}
	if err != nil {
		f := scanFailureOf(err)
		c.ScanError, c.ScanResult = f.Error(), f.result()
	} else {
		c.Scanned = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got)))
		c.ScannedFingerprint = ssh.FingerprintSHA256(got)
	}
	switch {
	case got != nil && want != nil && bytes.Equal(got.Marshal(), want.Marshal()):
		c.Match, c.Pinned = "match", c.Scanned
	case got != nil && want != nil:
		c.Match = "mismatch"
	case got != nil:
		c.Match, c.Pinned = "scanned", c.Scanned
	case want != nil:
		c.Match, c.Pinned = "supplied", c.Supplied
	default:
		c.Match = "none"
	}
	if c.ScanResult == api.TargetScanAddress {
		c.Pinned = "" // cannot be approved (targetDerive)
	}
	c.PinnedFingerprint = keyFingerprint(c.Pinned)
	return c
}

// targetDerive checks a change against the store and the pin now. pinKey is the host key an
// add pins: "" to read it from the target (preview, challenge), or the signed text's (finish).
// A plan with problems can only be denied.
func (s *Server) targetDerive(ctx context.Context, sess string, in api.TargetChange, pinKey *api.TargetKeyCheck) (*targetPlan, error) {
	if !s.store.Q().Scoped() || s.maintenance || s.sealSetup {
		return nil, errNotFound()
	}
	if err := s.configOwner(ctx, sess); err != nil {
		return nil, err
	}
	pl := &targetPlan{in: in, problems: []string{}, warnings: []string{}}
	now := s.now()
	live := s.cfg.TargetList()
	switch in.Action {
	case "add", "deny":
		x, err := s.store.Q().TargetProposal(ctx, in.ID)
		if err != nil {
			return nil, errNotFound()
		}
		if x.P.Status != api.TargetProposalPending || now.UnixMilli() >= x.P.Expires {
			return nil, errConflict("this proposal is no longer waiting (decided, withdrawn, expired or its host's enrolment ended)")
		}
		pl.proposal = &x
		if in.Action == "deny" {
			return pl, nil
		}
		t := x.P.Target
		if _, err := checkProposed(t, s.cfg.TTL); err != nil {
			// A proposal stored by this binary passed; one that no longer does (a changed
			// [ttl]) can only be denied.
			pl.problems = append(pl.problems, "the proposal no longer passes the broker's checks: "+err.Error())
		}
		if t.HostKey == "" {
			pl.warnings = append(pl.warnings, "The agent did not say which host key it saw: only the broker's own reading is shown.")
		}
		if slices.Contains(t.Users, "root") {
			pl.warnings = append(pl.warnings, "A login user is root: certificates for it give full control of the machine.")
		}
		if t.ExecHelper != "" {
			pl.warnings = append(pl.warnings, "The target offers exec: approved commands run through "+t.ExecHelper+", which must be root-owned on the target (docs/EXEC.md).")
		}
		if pinKey == nil {
			pinKey = s.checkKey(ctx, t)
		}
		pl.key = pinKey
		match := pinKey.Match
		if pinKey.ScanResult == api.TargetScanAddress {
			// Whatever the agent gave: the address is not one a target may have.
			match = "address"
			pl.problems = append(pl.problems, pinKey.ScanError+", which the broker does not connect to: the proposal must name the machine's own LAN or public address")
		}
		switch match {
		case "mismatch":
			pl.problems = append(pl.problems, "the host key the broker read differs from the one the agent gave: someone may be in the middle, or the agent read another machine. Check the machine and ask for a new proposal")
		case "none":
			pl.problems = append(pl.problems, "the broker could not read the host key ("+pinKey.ScanError+") and the agent gave none: there is no key to pin")
		case "supplied":
			lead := "The broker could not reach the target to read its host key"
			if pinKey.ScanResult == api.TargetScanAnswered {
				lead = "A machine answered at the address, but the broker could not read its host key"
			}
			pl.warnings = append(pl.warnings, lead+" ("+pinKey.ScanError+"): approving pins the key the agent gave, unchecked.")
		}
		if slices.ContainsFunc(live, func(c config.Target) bool { return c.Name == t.Name }) {
			pl.problems = append(pl.problems, "a target named "+t.Name+" exists already")
		}
		if err := s.store.Q().PersonalAdmission(ctx, x.Host, now); err != nil {
			pl.problems = append(pl.problems, "the host that proposed it is no longer admitted to the personal organisation")
		}
		// Another target at the same address and port: a user both may log in as would make
		// the address ambiguous for that user (asking by address then fails), and a different
		// pinned key means another machine answers there than the one pinned (review finding).
		for _, o := range live {
			if sshtarget.Key(o.Address) != sshtarget.Key(t.Address) || o.Port != t.Port {
				continue
			}
			where := fmt.Sprintf("%s:%d", t.Address, t.Port)
			if u := slices.IndexFunc(t.Users, o.AllowsUser); u >= 0 {
				pl.problems = append(pl.problems, fmt.Sprintf("the target %s is at %s for the same login user %s: asking for that address would no longer say which target", o.Name, where, t.Users[u]))
			} else {
				pl.warnings = append(pl.warnings, fmt.Sprintf("The target %s is at the same address (%s) with other login users.", o.Name, where))
			}
			if o.HostKey != "" && pinKey.Pinned != "" && keyFingerprint(o.HostKey) != keyFingerprint(pinKey.Pinned) {
				pl.problems = append(pl.problems, fmt.Sprintf("the target %s at the same address pins a different host key (%s): another machine answers there now, or one of them is wrong", o.Name, keyFingerprint(o.HostKey)))
			}
		}
		if pinKey.Pinned != "" {
			add := proposedTarget(t, pinKey.Pinned)
			pl.targets = append(slices.Clone(live), add)
		}
	case "remove":
		i := slices.IndexFunc(live, func(c config.Target) bool { return c.Name == in.Name })
		if i < 0 || live[i].Source != config.SourceWeb {
			return nil, errNotFound()
		}
		t := live[i]
		pl.remove = &t
		pl.targets = slices.Delete(slices.Clone(live), i, i+1)
	default:
		return nil, errBad("unknown action")
	}
	if why := s.targetsBlocked(); why != "" {
		pl.problems = append(pl.problems, why)
	}
	if len(pl.problems) > 0 && in.Action == "add" || pl.targets == nil {
		return pl, nil
	}
	if err := config.ValidateTargets(s.cfg.TTL, s.cfg.Bastion, pl.targets); err != nil {
		pl.problems = append(pl.problems, "it clashes with the targets the broker serves: "+strings.TrimPrefix(err.Error(), "config: "))
		return pl, nil
	}
	p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin)
	if err != nil {
		return nil, err
	}
	if !p.Verified {
		pl.problems = append(pl.problems, "the pinned configuration cannot be read back: review it in Settings → Configuration first")
		return pl, nil
	}
	if p.SHA != in.PinnedSHA {
		return nil, errConflict("the configuration pin moved since this page loaded it: reload and try again")
	}
	if err := s.configOnDisk(p.SHA); err != nil {
		return nil, err
	}
	cfg := *s.cfg
	cfg.Targets = pl.targets
	cand, err := organisations.CurrentConfig(&cfg, s.ownerID, s.sshPin(), s.pki.CAPin())
	if err != nil {
		return nil, errBad(err.Error())
	}
	rv, err := organisations.Diff(s.ownerID, p.SHA, p.Config, p.Verified, cand.Public())
	if err != nil {
		return nil, errConflict(err.Error())
	}
	want := map[string]string{"add": "added", "remove": "removed"}[in.Action]
	name := in.Name
	if pl.proposal != nil {
		name = pl.proposal.P.Target.Name
	}
	if !rv.Complete || len(rv.Sections) > 0 || rv.Held.AllTargets || len(rv.Targets) != 1 || rv.Targets[0].Name != name || rv.Targets[0].Change != want {
		pl.problems = append(pl.problems, "this change would also change something else in the configuration: review Settings → Configuration first")
		return pl, nil
	}
	text, err := reviewJSON(rv)
	if err != nil {
		return nil, err
	}
	pl.pinned, pl.cand, pl.review, pl.text = p, cand, rv, text
	return pl, nil
}

// fields are the signed fields of a change besides the v3 ones.
func (pl *targetPlan) fields() (id string, m map[string]any) {
	m = map[string]any{}
	if pl.proposal != nil {
		id = pl.proposal.P.ID
		m["proposal"] = cfJSON(pl.proposal.P.Record())
	}
	if pl.in.Action == "add" {
		m["host_key"], m["host_key_check"] = pl.key.Pinned, pl.key.Match
	}
	if pl.remove != nil {
		id = pl.remove.Name
		m["target"] = cfJSON(webTargetView(*pl.remove))
	}
	if pl.review != nil {
		m["pinned_sha256"], m["config_sha256"], m["review"] = pl.pinned.SHA, pl.cand.ConfigHash, pl.text
	}
	return id, m
}

// targetText is the canonical the owner signs.
func (s *Server) targetText(pl *targetPlan, issued, nonce string) (string, error) {
	id, fields := pl.fields()
	var m map[string]any
	if s.seal != nil {
		m = s.reviewFields("target", pl.in.Action, id)
	} else {
		m = map[string]any{"v": 3, "object": "target", "action": pl.in.Action, "id": id, "issued_at": s.now().UTC().Format(time.RFC3339), "nonce": canon.NewNonce()}
	}
	if issued != "" {
		m["issued_at"], m["nonce"] = issued, nonce
	}
	for k, v := range fields {
		m[k] = v
	}
	return reviewJSON(m)
}

// targetPreview is POST /api/ui/targets/preview.
func (s *Server) targetPreview(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.TargetChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	pl, err := s.targetDerive(ctx, sess, in, nil)
	if err != nil {
		return nil, err
	}
	out := api.TargetPreview{Action: in.Action, Key: pl.key, PinnedSHA: s.configPin(), Problems: pl.problems, Warnings: pl.warnings}
	if pl.proposal != nil {
		p := pl.proposal.P
		out.Proposal = &p
	}
	if pl.remove != nil {
		t := webTargetView(*pl.remove)
		out.Target = &t
	}
	if pl.review != nil {
		out.PinnedSHA, out.ConfigSHA, out.Review = pl.pinned.SHA, pl.cand.ConfigHash, pl.text
	}
	_, f := pl.fields()
	out.ProposalText, _ = f["proposal"].(string)
	out.TargetText, _ = f["target"].(string)
	return out, nil
}

// targetChallenge is POST /api/ui/targets/challenge.
func (s *Server) targetChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.TargetChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	pl, err := s.targetDerive(ctx, sess, in, nil)
	if err != nil {
		return nil, err
	}
	if in.Action != "deny" && (len(pl.problems) > 0 || pl.review == nil) {
		return nil, errConflict("this cannot be approved: " + strings.Join(pl.problems, "; "))
	}
	text, err := s.targetText(pl, "", "")
	if err != nil {
		return nil, err
	}
	var needs []bucketNeed
	if in.Action != "deny" {
		if needs, err = s.configNeeds(ctx); err != nil {
			return nil, err
		}
	}
	return s.beginTap(ctx, sess, "target", in.Action, text, needs, nil)
}

// targetSigned is the part of a signed text a finish rebuilds the change from.
type targetSigned struct {
	Object, Action, ID, Nonce string
	IssuedAt                  string `json:"issued_at"`
	PinnedSHA                 string `json:"pinned_sha256"`
	HostKey                   string `json:"host_key"`
	HostKeyCheck              string `json:"host_key_check"`
}

// targetFinish is POST /api/ui/targets/finish: the tap decides.
func (s *Server) targetFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "target", in)
	if err != nil {
		return nil, err
	}
	done := false
	defer func() { settle(done) }()
	var m targetSigned
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != "target" || c.ObjectID != m.Action {
		return nil, errBad("invalid SSH target change")
	}
	ch := api.TargetChange{Action: m.Action, PinnedSHA: m.PinnedSHA}
	var key *api.TargetKeyCheck
	switch m.Action {
	case "add":
		ch.ID = m.ID
		// The key the challenge read, as signed: not read again (it may not be reachable now,
		// and what is pinned is what the owner saw).
		key = &api.TargetKeyCheck{Match: m.HostKeyCheck, Pinned: m.HostKey}
	case "deny":
		ch.ID = m.ID
	case "remove":
		ch.Name = m.ID
	default:
		return nil, errBad("invalid SSH target change")
	}
	// One configuration change at a time.
	s.pin.repin.Lock()
	defer s.pin.repin.Unlock()
	pl, err := s.targetDerive(ctx, sess, ch, key)
	if err != nil {
		return nil, err
	}
	if m.Action != "deny" && in.Note != "" {
		return nil, errBad("a reason goes only with a refusal")
	}
	if m.Action != "deny" && (len(pl.problems) > 0 || pl.review == nil) {
		return nil, errConflict("this cannot be approved now: " + strings.Join(pl.problems, "; "))
	}
	again, err := s.targetText(pl, m.IssuedAt, m.Nonce)
	if err != nil || again != c.Canonical {
		return nil, errConflict("the proposal, the targets or the configuration changed since the review: reload and try again")
	}
	now := s.now()
	if m.Action == "deny" {
		err := s.store.Tx(ctx, func(q *store.Q) error {
			if err := s.noteTx(ctx, q, noteTargetProposal, pl.proposal.P.ID, in.Note, true); err != nil {
				return err
			}
			if err := q.EndTargetProposal(ctx, pl.proposal.P.ID, api.TargetProposalDenied, "", now); err != nil {
				return conflictOr(err, "this proposal is no longer waiting")
			}
			return q.Audit(ctx, now, "owner", "target_proposal_deny", "target_proposal:"+pl.proposal.P.ID, fmt.Sprintf("signer=%d nonce=%s name=%s host=%s", pk, m.Nonce, pl.proposal.P.Target.Name, pl.proposal.P.Host))
		})
		if err != nil {
			return nil, err
		}
		done = true
		s.bcast.notify()
		return api.OK{OK: true}, nil
	}
	err = s.withCA(ctx, s.store.Q(), seal.RoleSSHCA, func(p *pki.PKI) error {
		sign := func(msg []byte) ([]byte, error) {
			sig, err := p.SSHSigner.Sign(rand.Reader, msg)
			if err != nil {
				return nil, err
			}
			return ssh.Marshal(sig), nil
		}
		return s.store.Tx(ctx, func(q *store.Q) error {
			pinned, err := organisations.LoadPinned(ctx, q.Raw(), s.verifyRepin)
			if err != nil {
				return err
			}
			again, err := organisations.Diff(s.ownerID, pinned.SHA, pinned.Config, pinned.Verified, pl.cand.Public())
			if err != nil || pinned.SHA != pl.pinned.SHA {
				return errConflict("the configuration pin moved since the review: reload and try again")
			}
			if text, err := reviewJSON(again); err != nil || text != pl.text {
				return errConflict("the configuration pin moved since the review: reload and try again")
			}
			if err := organisations.Repin(ctx, q.Raw(), again, pinned.Config, pl.cand, c.Canonical, string(in.Assertion), pk, sign, now); err != nil {
				if errors.Is(err, organisations.ErrRepinConflict) {
					return errConflict(err.Error() + ": reload and try again")
				}
				return err
			}
			if m.Action == "add" {
				if err := q.EndTargetProposal(ctx, pl.proposal.P.ID, api.TargetProposalApproved, m.HostKey, now); err != nil {
					return conflictOr(err, "this proposal is no longer waiting")
				}
				return q.Audit(ctx, now, "owner", "target_add", "target_proposal:"+pl.proposal.P.ID, fmt.Sprintf("signer=%d nonce=%s name=%s host=%s host_key=%s check=%s pinned=%s config=%s", pk, m.Nonce, pl.proposal.P.Target.Name, pl.proposal.P.Host, keyFingerprint(m.HostKey), m.HostKeyCheck, pl.pinned.SHA, pl.cand.ConfigHash))
			}
			return q.Audit(ctx, now, "owner", "target_remove", "target:"+pl.remove.Name, fmt.Sprintf("signer=%d nonce=%s pinned=%s config=%s", pk, m.Nonce, pl.pinned.SHA, pl.cand.ConfigHash))
		})
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) || isLocked(err) {
			return nil, err
		}
		s.log.Error("SSH target change failed", "action", m.Action, "error", err)
		return nil, errInternal()
	}
	done = true
	// The pin moved: serve the new targets.
	st := &s.pin
	st.mu.Lock()
	st.sha, st.chain = pl.cand.ConfigHash, append(st.chain, pl.cand.ConfigHash)
	st.plan, st.pinned = pl.cand, pl.cand.Public().TargetDefs()
	st.repins, st.last = st.repins+1, now.UTC()
	repins := st.repins
	st.mu.Unlock()
	s.cfg.ReplaceTargets(pl.targets)
	s.repinned(repins, pl.cand.ConfigHash)
	if s.seal != nil {
		s.reconcileHolds(ctx)
	}
	s.bcast.notify()
	what := "removed"
	name := ch.Name
	if m.Action == "add" {
		what, name = "added", pl.proposal.P.Target.Name
	}
	s.notify.Send("aqmas: SSH target", fmt.Sprintf("aqmas: SSH target %s %s [ref %s]", name, what, ref(pl.cand.ConfigHash)), s.cfg.PublicBaseURL+"/#/settings")
	return configRepinned{OK: true, Pinned: pl.cand.ConfigHash}, nil
}
