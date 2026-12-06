package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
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
	// After a re-pin that takes effect only at the next start: a Cloudflare
	// change (Cloudflare was not set up) or a [ttl] change (the pinned [ttl]
	// is in use). Until the restart the affected parts stay held.
	restartCF, restartTTL bool
	pinned                map[string]config.Target // the pinned definitions, by name
	plan                  *organisations.Plan      // the loaded configuration's plan
	repins                int                      // reviewed re-pins so far
	last                  time.Time                // the last one
	// rollback: at start the pin was behind its anchor outside the database (pinanchor.go);
	// Cloudflare is held until the owner confirms or re-applies its configuration.
	rollback *pinRollback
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
	// Every re-pin row must carry a signature of this broker's SSH CA (on a
	// sealed store, the CA the root-pinned manifest names): a database writer
	// without the CA cannot move the pin.
	p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin)
	if err != nil {
		return err
	}
	// A Cloudflare configuration made on the approval page lives in the pin
	// (cfweb.go): without an enabled [cloudflare] in the file, it is served.
	s.cfWebOverlay(p)
	var rollback *pinRollback
	if !(s.sealSetup || s.bucketMigrate || s.recovery || mode == modeMigration || mode == modeSetup) {
		if rollback = s.anchorPin(p); rollback != nil {
			s.log.Error("the configuration pin is older than the one this broker applied last: Cloudflare and the SSH targets added on the approval page are held until the owner confirms or re-applies the configuration", "reason", rollback.Reason)
		}
	}
	// So are the SSH targets approved on the page (targetproposals.go), unless the pin is
	// behind its anchor: an older database must not bring back a target the owner removed
	// since (they then show as removed in the configuration review).
	if rollback == nil {
		s.webTargetsOverlay(p)
	}
	plan, err := organisations.CurrentConfig(s.cfg, s.ownerID, s.sshPin(), s.pki.CAPin())
	if err != nil {
		return err
	}
	c := &s.pin
	c.sha, c.chain, c.plan, c.pinned, c.repins, c.last = p.SHA, p.Chain, plan, p.Config.TargetDefs(), p.Repins, p.Last
	c.rollback = rollback
	if plan.ConfigHash == p.SHA {
		return nil
	}
	if s.sealSetup || s.bucketMigrate || s.recovery || mode == modeMigration || mode == modeSetup {
		return errors.New(configMismatch)
	}
	r, err := organisations.Diff(s.ownerID, p.SHA, p.Config, p.Verified, plan.Public())
	if err != nil {
		if errors.Is(err, organisations.ErrNotReviewable) {
			return fmt.Errorf("%s (%v)", configMismatch, err)
		}
		return err
	}
	if err := c.hold(r); err != nil {
		return err
	}
	if r.Held.TTL {
		// A changed [ttl] takes effect nowhere before the review: the broker
		// runs on the pinned values (limits, expiries, the bastion's caps).
		cfg := *s.cfg
		cfg.TTL = p.Config.TTL
		s.cfg = &cfg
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
	return s.pin.review != nil && (s.pin.all || s.pin.held[name]) || s.pin.restartTTL
}

func errConfigHeld(what string) *apiErr {
	return &apiErr{http.StatusConflict, api.ErrConfigReview, what + ": the broker's configuration for it changed and the owner has not reviewed the change yet; ask the owner to review it (Settings, Configuration changed). Asking again does not help until then"}
}

func errConfigRestart(what string) *apiErr {
	return &apiErr{http.StatusConflict, api.ErrConfigReview, what + ": the owner approved a configuration change that takes effect when aqmasd restarts; ask the owner to restart it"}
}

// heldErr refuses anything new for a held SSH target: a request, an
// approval, a certificate.
func (s *Server) heldErr(name string) error {
	s.pin.mu.RLock()
	restart := s.pin.restartTTL
	s.pin.mu.RUnlock()
	switch {
	case restart:
		return errConfigRestart("SSH target " + name)
	case s.heldTarget(name):
		return errConfigHeld("SSH target " + name)
	}
	return nil
}

// resolveTarget resolves what an agent asked for against the loaded
// configuration and refuses a held target with the review error. A selector
// that names a target only the pinned configuration has (one removed from
// the file) gets the same answer, not "unknown". The review answer names the
// target, so it goes only to a host admitted to the personal organisation;
// any other host gets the uniform "not found".
func (s *Server) resolveTarget(ctx context.Context, host int64, selector, user string) (config.Target, error) {
	t, err := s.cfg.Resolve(selector, user)
	if err == nil {
		err = s.heldErr(t.Name)
	} else {
		s.pin.mu.RLock()
		waiting := s.pin.review != nil
		pinned := config.Config{}
		for _, p := range s.pin.pinned {
			pinned.Targets = append(pinned.Targets, p)
		}
		s.pin.mu.RUnlock()
		if waiting {
			if p, perr := pinned.Resolve(selector, user); perr == nil && s.heldTarget(p.Name) {
				err = errConfigHeld("SSH target " + p.Name)
			}
		}
	}
	if isConfigHeld(err) && s.store.Q().PersonalAdmission(ctx, host, s.now()) != nil {
		return t, errNotFound()
	}
	return t, err
}

// cfHeldErr refuses Cloudflare while its configuration change waits (or,
// once reviewed, until the restart that applies it).
func (s *Server) cfHeldErr() error {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	if s.pin.rollback != nil {
		return &apiErr{http.StatusConflict, api.ErrConfigReview, "Cloudflare: its configuration in the broker's database is older than the one the broker applied last; the owner confirms or re-applies it on the approval page (Vault → Cloudflare). Asking again does not help until then"}
	}
	if s.pin.review != nil && s.pin.cf {
		return errConfigHeld("Cloudflare")
	}
	if s.pin.restartCF || s.pin.restartTTL {
		return errConfigRestart("Cloudflare")
	}
	return nil
}

// verifyRepin checks a re-pin row's signature against this broker's SSH CA.
func (s *Server) verifyRepin(msg, sig []byte) error {
	var sg ssh.Signature
	if err := ssh.Unmarshal(sig, &sg); err != nil {
		return err
	}
	return s.pki.SSHPublic.Verify(msg, &sg)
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
	if rb := s.cfRollback(); rb != nil {
		if err := s.store.Q().Audit(ctx, s.now(), "system", "config_rollback", "config:"+rb.SHA, fmt.Sprintf("anchor=%d/%s pinned=%d/%s: %s", rb.AnchorSeq, rb.AnchorSHA, rb.Seq, rb.SHA, rb.Reason)); err != nil {
			s.log.Warn("could not audit the configuration rollback")
		}
		s.ownerNotice("aqmas: Cloudflare", "aqmas: the configuration in the broker's database is older than the one it applied last ("+rb.Reason+"). Cloudflare is held: confirm or re-apply its configuration in the Vault. If you did not restore a backup, someone changed the database.", "/#/vault", "")
	}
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
	if r.Held.TTL {
		parts = append(parts, "[ttl] (the pinned values stay in use)")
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
