package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

// Configuration change review (docs/ORGANISATIONS.md "Configuration
// changes", docs/API.md "Configuration change review").
//
// A cut-over broker pins a fingerprint of its public configuration. When the
// loaded file differs from the pin, the broker starts anyway but holds back
// what changed: an added, removed or changed SSH target gets no certificate;
// a changed [ttl] holds every SSH target and Cloudflare; a changed
// [cloudflare] (or its effective scopes) holds Cloudflare. Everything else
// (unchanged targets, env sets, secrets, signing, SSH keys, the bastion) is
// served. Settings shows the difference; one owner tap over exactly that
// difference and both fingerprints re-pins. A change of the CA pins or of the
// approval origin is not reviewable: the broker refuses to start, as before.

// configState is the pin this broker serves under and, while the loaded
// configuration differs from it, the review and what it holds back.
type configState struct {
	repin  sync.Mutex // serialises re-pins; never taken by readers
	mu     sync.RWMutex
	sha    string   // the pin: personal_cutover.config_sha256, the profile revision
	chain  []string // every pin the store has had, the cut-over's first
	review *organisations.ConfigReview
	text   string // reviewJSON(review): what the owner signs
	held   map[string]bool
	all    bool
	cf     bool
	// cfRestart: a reviewed Cloudflare change was re-pinned, but Cloudflare
	// was held at start and is not set up: it serves after a restart.
	cfRestart bool
	pinned    map[string]config.Target // the pinned definitions, by name
	plan      *organisations.Plan      // the loaded configuration's plan
}

const configMismatch = "signed personal catalogue differs from configuration or CA; restore reviewed configuration before serving"

// verifyPersonalConfig compares the loaded configuration with the pin. A
// difference in a serving broker is held back for review; in a supervised
// mode (seal import, bucket migration, format-1 store, recovery) and for the
// CA pins or the approval origin it still refuses to start.
func (s *Server) verifyPersonalConfig(mode string) error {
	if !s.store.Q().Scoped() {
		return nil
	}
	if s.maintenance {
		return errors.New("personal cutover already activated")
	}
	ctx := context.Background()
	plan, err := organisations.CurrentConfig(s.cfg, s.ownerID, s.sshPin(), s.pki.CAPin())
	if err != nil {
		return err
	}
	p, err := organisations.LoadPinned(ctx, s.store.DB())
	if err != nil {
		return err
	}
	c := &s.pin
	c.sha, c.chain, c.plan, c.pinned = p.SHA, p.Chain, plan, p.Config.TargetDefs()
	if plan.ConfigHash == p.SHA {
		return nil
	}
	if s.sealSetup || s.bucketMigrate || s.recovery || mode == modeMigration || mode == modeSetup {
		return errors.New(configMismatch)
	}
	r, err := organisations.Diff(p.SHA, p.Config, p.Verified, plan.Public())
	if err != nil {
		if errors.Is(err, organisations.ErrNotReviewable) {
			return fmt.Errorf("%s (%v)", configMismatch, err)
		}
		return err
	}
	if err := c.hold(r); err != nil {
		return err
	}
	s.log.Warn("configuration differs from the pinned one: changed parts are held back until the owner reviews them in Settings", "pinned", r.Pinned, "config", r.Config, "held", reviewSummary(r))
	return nil
}

func (c *configState) hold(r *organisations.ConfigReview) error {
	text, err := reviewJSON(r)
	if err != nil {
		return err
	}
	c.review, c.text, c.all, c.cf = r, text, r.Held.AllTargets, r.Held.Cloudflare
	c.held = map[string]bool{}
	for _, n := range r.Held.Targets {
		c.held[n] = true
	}
	return nil
}

// configPin is the pinned fingerprint: the profile revision every scoped
// approval carries.
func (s *Server) configPin() string {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	return s.pin.sha
}

// pinnedAt reports whether digest was this store's configuration pin at some
// point: a sealed store's activation manifest names the pin of its activation,
// which a reviewed re-pin later moves on from.
func (s *Server) pinnedAt(digest string) bool {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	if len(s.pin.chain) == 0 {
		return digest == s.pin.sha
	}
	return slices.Contains(s.pin.chain, digest)
}

// currentReview is the review waiting for the owner, or nil.
func (s *Server) currentReview() (*organisations.ConfigReview, string) {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	return s.pin.review, s.pin.text
}

// heldTarget reports whether the SSH target name is held back for review.
func (s *Server) heldTarget(name string) bool {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	return s.pin.review != nil && (s.pin.all || s.pin.held[name])
}

func errConfigHeld(what string) *apiErr {
	return &apiErr{http.StatusConflict, api.ErrConfigReview, what + ": the broker's configuration for it changed and the owner has not reviewed the change yet; ask the owner to review it (Settings, Configuration changed). Asking again does not help until then"}
}

// heldErr refuses anything new for a held SSH target: a request, an
// approval, a certificate.
func (s *Server) heldErr(name string) error {
	if s.heldTarget(name) {
		return errConfigHeld("SSH target " + name)
	}
	return nil
}

// resolveTarget resolves what an agent asked for against the loaded
// configuration and refuses a held target with the review error. A selector
// that names a target only the pinned configuration has (one removed from
// the file) gets the same answer, not "unknown".
func (s *Server) resolveTarget(selector, user string) (config.Target, error) {
	t, err := s.cfg.Resolve(selector, user)
	if err == nil {
		return t, s.heldErr(t.Name)
	}
	s.pin.mu.RLock()
	waiting := s.pin.review != nil
	pinned := config.Config{}
	for _, p := range s.pin.pinned {
		pinned.Targets = append(pinned.Targets, p)
	}
	s.pin.mu.RUnlock()
	if waiting {
		if p, perr := pinned.Resolve(selector, user); perr == nil && s.heldTarget(p.Name) {
			return t, errConfigHeld("SSH target " + p.Name)
		}
	}
	return t, err
}

// cfHeldErr refuses Cloudflare while its configuration change waits (or,
// once reviewed, until the restart that sets it up).
func (s *Server) cfHeldErr() error {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	if s.pin.review != nil && s.pin.cf {
		return errConfigHeld("Cloudflare")
	}
	if s.pin.cfRestart {
		return &apiErr{http.StatusConflict, api.ErrConfigReview, "Cloudflare: the owner approved a change of its configuration; it is served after aqmasd restarts"}
	}
	return nil
}

// knownTarget is the definition approvals of target name were made against:
// the pinned one while the target is held, else the loaded one. Revoking,
// denying and showing what exists use it; issuing never does.
func (s *Server) knownTarget(name string) (config.Target, bool) {
	if s.heldTarget(name) {
		s.pin.mu.RLock()
		defer s.pin.mu.RUnlock()
		t, ok := s.pin.pinned[name]
		return t, ok
	}
	return s.cfg.Target(name)
}

func isConfigHeld(err error) bool {
	var ae *apiErr
	return errors.As(err, &ae) && ae.code == api.ErrConfigReview
}

// announceConfigChange records and pushes, once per start, that a change waits.
func (s *Server) announceConfigChange(ctx context.Context) {
	r, _ := s.currentReview()
	if r == nil {
		return
	}
	summary := reviewSummary(r)
	if err := s.store.Q().Audit(ctx, s.now(), "system", "config_changed", "config:"+r.Config, fmt.Sprintf("pinned=%s config=%s held: %s", r.Pinned, r.Config, summary)); err != nil {
		s.log.Warn("could not audit the configuration change")
	}
	s.notify.Send("aqmas: configuration changed", "aqmas: the configuration differs from the pinned one; held until you review it in Settings: "+summary+" [ref "+ref(r.Config)+"]", s.cfg.PublicBaseURL+"/#/settings")
}

func reviewSummary(r *organisations.ConfigReview) string {
	var parts []string
	for _, t := range r.Targets {
		parts = append(parts, t.Change+" "+t.Name)
	}
	if r.Held.AllTargets {
		parts = append(parts, "all SSH targets")
	}
	if r.Held.Cloudflare {
		parts = append(parts, "Cloudflare")
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// ---- web endpoints ----

func (s *Server) configRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/config/review", s.requireSession(s.configReviewGet))
	for path, f := range map[string]capHandler{"challenge": s.configReviewBegin, "finish": s.configReviewFinish} {
		m.Handle("POST /api/ui/config/review/"+path, s.requireSession(func(w http.ResponseWriter, r *http.Request, sess string) {
			out, err := f(r.Context(), r, sess)
			if err != nil {
				s.writeErr(w, r, err)
				return
			}
			writeJSON(w, 200, out)
		}))
	}
}

// configOwner requires the owner's session.
func (s *Server) configOwner(ctx context.Context, sess string) error {
	q := s.store.Q()
	pk, err := q.SessionPasskeyID(ctx, sess)
	if err != nil {
		return errForbidden("owner session required")
	}
	if _, err := q.GlobalOwner(ctx, sess, pk, s.now()); err != nil {
		return errForbidden("owner session required")
	}
	return nil
}

// configReviewGet is GET /api/ui/config/review: the waiting review, or null.
func (s *Server) configReviewGet(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.store.Q().Scoped() || s.maintenance || s.sealSetup {
		writeJSON(w, 200, nil)
		return
	}
	if err := s.configOwner(r.Context(), sess); err != nil {
		s.writeErr(w, r, err)
		return
	}
	rv, _ := s.currentReview()
	writeJSON(w, 200, rv)
}

// configOnDisk refuses when the configuration file changed again since this
// broker loaded it: what would be pinned is not what the next start loads.
func (s *Server) configOnDisk(want string) error {
	if s.configPath == "" {
		return nil
	}
	cfg, err := config.Load(s.configPath)
	if err == nil {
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
	if err := s.configOnDisk(rv.Config); err != nil {
		return nil, err
	}
	canonical, err := s.configReviewText(rv.Config, text)
	if err != nil {
		return nil, err
	}
	return s.beginReview(ctx, sess, "config", "repin", canonical, nil)
}

type configRepinned struct {
	OK      bool   `json:"ok"`
	Pinned  string `json:"pinned_sha256"`
	Restart bool   `json:"restart_required"`
}

// configReviewFinish is POST /api/ui/config/review/finish: the tap re-pins.
func (s *Server) configReviewFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Open != nil {
		return nil, errBad("this approval opens no bucket")
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "config", in)
	if err != nil {
		return nil, err
	}
	settle(false)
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
		return nil, errConflict("the configuration or its pin changed since the review: reload and review again")
	}
	if err := s.configOnDisk(rv.Config); err != nil {
		return nil, err
	}
	now := s.now()
	tx, err := s.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// The difference is derived again from the store inside the transaction:
	// the signed text must be exactly the difference between the pin now and
	// the loaded configuration.
	p, err := organisations.LoadPinned(ctx, tx)
	if err != nil {
		return nil, err
	}
	again, err := organisations.Diff(p.SHA, p.Config, p.Verified, st.plan.Public())
	if err != nil {
		return nil, errConflict("the configuration or its pin changed since the review: reload and review again")
	}
	if text, err := reviewJSON(again); err != nil || text != m.Review {
		return nil, errConflict("the configuration or its pin changed since the review: reload and review again")
	}
	if err = organisations.Repin(ctx, tx, again, p.Config, st.plan, c.Canonical, pk, now); err != nil {
		return nil, errConflict("the catalogue changed during the review: reload and review again")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(at,actor,action,object,detail) VALUES(?,'owner','config_repin',?,?)`, now.UnixMilli(), "config:"+rv.Config, fmt.Sprintf("signer=%d nonce=%s pinned=%s config=%s changes: %s review=%s", pk, m.Nonce, rv.Pinned, rv.Config, reviewSummary(rv), m.Review)); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	restart := rv.Held.Cloudflare && s.cfg.Cloudflare.Enabled && s.cf.cat == nil
	st.mu.Lock()
	st.sha, st.chain = rv.Config, append(st.chain, rv.Config)
	st.pinned = st.plan.Public().TargetDefs()
	st.review, st.text, st.held, st.all, st.cf = nil, "", nil, false, false
	st.cfRestart = st.cfRestart || restart
	st.mu.Unlock()
	s.bcast.notify()
	if s.seal != nil {
		s.reconcileHolds(ctx) // ended auto-approvals and grants release their holds
	}
	text := "aqmas: configuration change approved (" + reviewSummary(rv) + ")"
	if restart {
		text += "; restart aqmasd to serve Cloudflare"
	}
	s.notify.Send("aqmas: configuration", text+" [ref "+ref(rv.Config)+"]", s.cfg.PublicBaseURL+"/#/settings")
	return configRepinned{OK: true, Pinned: rv.Config, Restart: restart}, nil
}
