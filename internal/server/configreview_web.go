package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
)

// configView is GET /api/ui/config/review: the pin, its reviewed history and
// the review waiting for the owner (null when the file matches the pin).
type configView struct {
	Pinned  string                      `json:"pinned_sha256"`
	Repins  int                         `json:"repins"`
	Last    *time.Time                  `json:"last_repin_at"`
	Restart bool                        `json:"restart_required"`
	Review  *organisations.ConfigReview `json:"review"`
}

// configReviewGet is GET /api/ui/config/review.
func (s *Server) configReviewGet(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.store.Q().Scoped() || s.maintenance || s.sealSetup {
		writeJSON(w, 200, nil)
		return
	}
	if err := s.configOwner(r.Context(), sess); err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.pin.mu.RLock()
	v := configView{Pinned: s.pin.sha, Repins: s.pin.repins, Restart: s.pin.restartCF || s.pin.restartTTL, Review: s.pin.review}
	if s.pin.repins > 0 {
		last := s.pin.last
		v.Last = &last
	}
	s.pin.mu.RUnlock()
	writeJSON(w, 200, v)
}

// configOnDisk refuses when the configuration file changed again since this
// broker loaded it: what would be pinned is not what the next start loads.
func (s *Server) configOnDisk(want string) error {
	if s.configPath == "" {
		return nil
	}
	cfg, err := config.Load(s.configPath)
	if err == nil && !cfg.Cloudflare.Enabled {
		// The web-managed [cloudflare] (cfweb.go) is part of what is pinned.
		if c := s.cfConf(); c.Enabled && c.Source == config.SourceWeb {
			cfg.Cloudflare = *c
		}
	}
	if err == nil {
		// So are the SSH targets approved on the page, where the file has no target of
		// their name.
		cfg.Targets = withWebTargets(cfg.Targets, s.cfg.TargetList())
		var p *organisations.Plan
		if p, err = organisations.CurrentConfig(cfg, s.ownerID, s.sshPin(), s.pki.CAPin()); err == nil && p.ConfigHash == want {
			return nil
		}
	}
	return errConflict("the configuration file changed again since aqmasd started: restart aqmasd and review the change again")
}

type configReviewChoice struct {
	Pinned string `json:"pinned_sha256"`
	Config string `json:"config_sha256"`
}

// configReviewText is the canonical the owner signs: the review fields of
// every v3 review (installation and epoch only on a sealed broker) and the
// review itself, as one string.
func (s *Server) configReviewText(id, review string) (string, error) {
	m := map[string]any{"v": 3, "object": "config", "action": "repin", "id": id, "issued_at": s.now().UTC().Format(time.RFC3339), "nonce": canon.NewNonce()}
	if s.seal != nil {
		m = s.reviewFields("config", "repin", id)
	}
	m["review"] = review
	return reviewJSON(m)
}

// configNeeds: on a sealed broker the tap opens the SSH CA for an instant;
// the re-pin row is signed with it.
func (s *Server) configNeeds(ctx context.Context) ([]bucketNeed, error) {
	if s.seal == nil {
		return nil, nil
	}
	if err := s.bucketsReady(); err != nil {
		return nil, err
	}
	row, err := s.caRow(ctx, s.store.Q(), seal.RoleSSHCA)
	if err != nil {
		return nil, err
	}
	return []bucketNeed{s.need(row)}, nil
}

// configReviewBegin is POST /api/ui/config/review/challenge.
func (s *Server) configReviewBegin(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in configReviewChoice
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := s.configOwner(ctx, sess); err != nil {
		return nil, err
	}
	rv, text := s.currentReview()
	if rv == nil {
		return nil, errConflict("no configuration change is waiting for review")
	}
	if in.Pinned != rv.Pinned || in.Config != rv.Config {
		return nil, errConflict("the configuration or its pin changed since this page loaded it: reload and review again")
	}
	if !rv.Complete {
		return nil, errConflict("this difference cannot be shown completely, so it cannot be approved: restore the reviewed configuration file and restart aqmasd")
	}
	if err := s.configOnDisk(rv.Config); err != nil {
		return nil, err
	}
	canonical, err := s.configReviewText(rv.Config, text)
	if err != nil {
		return nil, err
	}
	needs, err := s.configNeeds(ctx)
	if err != nil {
		return nil, err
	}
	return s.beginTap(ctx, sess, "config", "repin", canonical, needs, nil)
}

type configRepinned struct {
	OK      bool   `json:"ok"`
	Pinned  string `json:"pinned_sha256"`
	Restart bool   `json:"restart_required"`
}

var errRepinStale = errConflict("the configuration or its pin changed since the review: reload and review again")

// configReviewFinish is POST /api/ui/config/review/finish: the tap re-pins.
func (s *Server) configReviewFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "config", in)
	if err != nil {
		return nil, err
	}
	done := false
	defer func() { settle(done) }()
	var m struct {
		Object, Action, ID, Review, Nonce string
	}
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != "config" || m.Action != "repin" {
		return nil, errBad("invalid configuration review")
	}
	// One re-pin at a time. The state's own lock is never held across the
	// transaction: request paths read it while they hold the store.
	st := &s.pin
	st.repin.Lock()
	defer st.repin.Unlock()
	rv, current := s.currentReview()
	if rv == nil || current != m.Review || m.ID != rv.Config {
		return nil, errRepinStale
	}
	if err := s.configOnDisk(rv.Config); err != nil {
		return nil, err
	}
	now := s.now()
	// The personal item's Cloudflare section before and after: a change of its account or
	// guard rails ends the other items' grants on those accounts at once (cfPersonalChanged).
	var oldCF, newCF *api.CFWebConfig
	if rv.Held.Cloudflare && s.store.Q().Scoped() {
		if p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin); err == nil {
			if c, err := pinnedCloudflare(p); err == nil && c != nil {
				oldCF = cfWebFrom(c)
			}
		}
		if c := st.plan.Public().Cloudflare; c != nil && c.Enabled {
			newCF = cfWebFrom(c)
		}
	}
	// The SSH CA (opened for an instant by this tap on a sealed broker) signs
	// the history row; the transaction runs inside the loan, after the CA's
	// bucket row was read, so it holds the store's only connection alone.
	err = s.withCA(ctx, s.store.Q(), seal.RoleSSHCA, func(p *pki.PKI) error {
		sign := func(msg []byte) ([]byte, error) {
			sig, err := p.SSHSigner.Sign(rand.Reader, msg)
			if err != nil {
				return nil, err
			}
			return ssh.Marshal(sig), nil
		}
		return s.repinTx(ctx, rv, m.Review, m.Nonce, c.Canonical, string(in.Assertion), pk, sign, now)
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) || isLocked(err) {
			return nil, err
		}
		s.log.Error("configuration re-pin failed", "error", err)
		return nil, errInternal()
	}
	done = true
	restartCF := rv.Held.Cloudflare && s.cfg.Cloudflare.Enabled && s.cfr().cat == nil
	restartTTL := rv.Held.TTL
	st.mu.Lock()
	st.sha, st.chain = rv.Config, append(st.chain, rv.Config)
	st.pinned = st.plan.Public().TargetDefs()
	st.review, st.text, st.held, st.all, st.cf = nil, "", nil, false, false
	st.restartCF = st.restartCF || restartCF
	st.restartTTL = st.restartTTL || restartTTL
	st.repins, st.last = st.repins+1, now.UTC()
	repins := st.repins
	st.mu.Unlock()
	s.repinned(repins, rv.Config)
	if rv.Held.Cloudflare && s.store.Q().Scoped() && (oldCF != nil || newCF != nil) {
		s.cfPersonalChanged(ctx, oldCF, newCF)
	}
	s.bcast.notify()
	if s.seal != nil {
		s.reconcileHolds(ctx) // ended auto-approvals and grants release their holds
	}
	text := "aqmas: configuration change approved (" + reviewSummary(rv) + ")"
	if restartCF || restartTTL {
		text += "; restart aqmasd to apply it"
	}
	s.notify.Send("aqmas: configuration", text+" [ref "+ref(rv.Config)+"]", s.cfg.PublicBaseURL+"/#/settings")
	return configRepinned{OK: true, Pinned: rv.Config, Restart: restartCF || restartTTL}, nil
}

// repinTx re-derives the difference inside one transaction, requires the
// signed text byte for byte, and applies it.
func (s *Server) repinTx(ctx context.Context, rv *organisations.ConfigReview, review, nonce, canonical, assertion string, pk int64, sign func([]byte) ([]byte, error), now time.Time) error {
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	p, err := organisations.LoadPinned(ctx, tx, s.verifyRepin)
	if err != nil {
		return err
	}
	again, err := organisations.Diff(s.ownerID, p.SHA, p.Config, p.Verified, s.pin.plan.Public())
	if err != nil {
		return errRepinStale
	}
	if text, err := reviewJSON(again); err != nil || text != review {
		return errRepinStale
	}
	if err = organisations.Repin(ctx, tx, again, p.Config, s.pin.plan, canonical, assertion, pk, sign, now); err != nil {
		if errors.Is(err, organisations.ErrRepinConflict) {
			return errConflict(err.Error() + ": reload and review again")
		}
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(at,actor,action,object,detail) VALUES(?,'owner','config_repin',?,?)`, now.UnixMilli(), "config:"+rv.Config, fmt.Sprintf("signer=%d nonce=%s pinned=%s config=%s changes: %s review=%s", pk, nonce, rv.Pinned, rv.Config, reviewSummary(rv), review)); err != nil {
		return err
	}
	return tx.Commit()
}
