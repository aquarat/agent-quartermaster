package server

// Configuration proposals (decision 261206-150000-01, docs/API.md "Configuration
// proposals"). An agent reads the configuration file (GET /v2/config), edits it and proposes
// the whole new file as the agent-queued maintenance task config-apply. The owner sees the
// exact difference on a red card and approves it with a pinned passkey; the root runner
// checks the file again and writes it, and the broker restarts. What changed in the pinned
// configuration (SSH targets, [ttl], Cloudflare) is then approved in Settings →
// Configuration, as for a hand edit.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// configFile reads the configuration file as the broker sees it now. A file that holds a
// notification topic URL (an unsealed broker keeps it there; it is a credential) is never
// handed out or proposed against.
func (s *Server) configFile() ([]byte, *config.Config, error) {
	if s.configPath == "" {
		return nil, nil, errConflict("this broker was not started from a configuration file")
	}
	raw, err := os.ReadFile(s.configPath)
	if err != nil {
		return nil, nil, errConflict("the configuration file cannot be read")
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		return nil, nil, errConflict("the configuration file on the machine does not parse: the owner has to fix it")
	}
	if cfg.Ntfy.TopicURL != "" {
		return nil, nil, errConflict("the configuration file holds the notification topic URL (a credential), so it is not handed out or proposed against; the owner moves it to the sealed store first (Settings → Notifications)")
	}
	return raw, cfg, nil
}

// checkConfigProposal refuses what the runner would refuse, before the owner is asked: a
// proposal against another file, one that changes nothing, or one that changes a locked part.
// The runner checks all of it again itself.
func (s *Server) checkConfigProposal(p maint.ConfigApplyParams) error {
	// Before the switch to organisations nothing is pinned, so an applied file would take
	// effect at once on one tap, with nothing held for a second review (review finding).
	if !s.store.Q().Scoped() {
		return errConflict("configuration proposals need a broker that has switched to organisations (Settings → Setup): before that nothing would hold a changed target for your review")
	}
	raw, cur, err := s.configFile()
	if err != nil {
		return err
	}
	if sha256Hex(raw) != p.OldSHA256 {
		return errConflict("the configuration file changed since it was read: read it again (aqmas config show) and propose against the current file")
	}
	if p.Config == string(raw) {
		return errBad("the proposed file is the current file: nothing to propose")
	}
	next, err := config.Parse([]byte(p.Config))
	if err != nil {
		return errBad(err.Error())
	}
	if locked := config.ProposalLocked(cur, next); len(locked) > 0 {
		return errForbidden("a proposal may not change " + strings.Join(locked, ", ") + ": only the owner changes those, on the machine")
	}
	if err := maint.ConfigEditable(cur, []byte(p.Config)); err != nil {
		return errBad(err.Error())
	}
	return nil
}

// handleConfigShow is GET /v2/config: the configuration file for a host admitted to the
// personal organisation, with its SHA-256 (what a proposal is made against).
func (s *Server) handleConfigShow(w http.ResponseWriter, r *http.Request, h *store.Host) {
	raw, _, err := s.configFile()
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, api.ConfigFile{Text: string(raw), SHA256: sha256Hex(raw), Path: config.DefaultPath, MaxBytes: maint.ConfigApplyMax})
}

// ownerConfigFile is GET /api/ui/config/file: the same for the owner's page, which shows a
// proposal's difference against it and checks its digest against the signed old_sha256. A
// session is refused what a host is refused: a file that holds the notification topic URL
// (the page shows the topic only after a passkey tap of its own), or one that does not parse
// and so cannot be checked for it. No proposal can be waiting against such a file. The read
// is audited (decision 261224-202043-02).
func (s *Server) ownerConfigFile(w http.ResponseWriter, r *http.Request, sess string) {
	// After the switch to organisations, the global owner; before it every session is the
	// owner's (as for the Setup page).
	if s.store.Q().Scoped() {
		if err := s.configOwner(r.Context(), sess); err != nil {
			s.writeErr(w, r, err)
			return
		}
	}
	if s.configPath == "" {
		s.writeErr(w, r, errNotFound())
		return
	}
	raw, _, err := s.configFile()
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	sum := sha256Hex(raw)
	if err := s.auditConfigRead(r.Context(), sess, sum); err != nil {
		s.writeErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, api.ConfigFile{Text: string(raw), SHA256: sum, Path: config.DefaultPath, MaxBytes: maint.ConfigApplyMax})
}

// configReadsKept bounds the memory of which session read which version of the file.
const configReadsKept = 256

// configReadLog is that memory. The zero value is ready.
type configReadLog struct {
	mu   sync.Mutex
	seen map[string]bool // session hash + " " + the file's SHA-256
}

func (l *configReadLog) has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seen[key]
}

func (l *configReadLog) add(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil || len(l.seen) >= configReadsKept {
		l.seen = map[string]bool{}
	}
	l.seen[key] = true
}

// auditConfigRead records that this session was handed the configuration file: once per
// session and version of the file, so a page that draws the card again adds no rows.
func (s *Server) auditConfigRead(ctx context.Context, sess, sum string) error {
	key := sess + " " + sum
	if s.configReads.has(key) {
		return nil
	}
	q := s.store.Q()
	pk, err := q.SessionPasskeyID(ctx, sess)
	if err != nil {
		return err
	}
	if err := q.Audit(ctx, s.now(), "owner", "config_file_read", "config", fmt.Sprintf("sha256=%s passkey=%d", sum, pk)); err != nil {
		return err
	}
	s.configReads.add(key)
	return nil
}
