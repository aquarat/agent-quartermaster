package maint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// configApply writes a configuration file an agent proposed and the owner approved
// (decision 261206-150000-01). The runner checks everything itself: the broker's view of the
// file and of what is locked is not trusted.
func (r *Runner) configApply(ctx context.Context, p ConfigApplyParams) (string, error) {
	r.step("Checking that the file on the machine is still the one the proposal was made against")
	sum := sha256.Sum256(r.raw)
	if hex.EncodeToString(sum[:]) != p.OldSHA256 {
		return "", errors.New("the configuration file changed since the proposal was made: nothing was written; ask for a new proposal against the current file")
	}
	r.step("Checking the new file: it parses and changes nothing that is locked")
	next, err := config.Parse([]byte(p.Config))
	if err != nil {
		return "", errors.New("the proposed file is not a valid configuration: nothing was written")
	}
	if locked := config.ProposalLocked(r.cfg, next); len(locked) > 0 {
		return "", errors.New("the proposed file changes what only the owner may change on the machine (" + strings.Join(locked, ", ") + "): nothing was written")
	}
	if p.Config == string(r.raw) {
		return "", errors.New("the proposed file is the current file: nothing to do")
	}
	if err := ConfigEditable(r.cfg, []byte(p.Config)); err != nil {
		return "", err
	}
	r.step("Keeping a root-only copy of the current file and writing the new one")
	// Read again just before the write: what was checked must still be what is replaced.
	if now, err := os.ReadFile(r.l.Config); err != nil || hex.EncodeToString(sha256Sum(now)) != p.OldSHA256 {
		return "", errors.New("the configuration file changed while the proposal was being checked: nothing was written")
	}
	oldRaw := slices.Clone(r.raw)
	if err := r.swapConfig([]byte(p.Config), "config-apply"); err != nil {
		return "", err
	}
	r.step("Restarting the broker and checking it is healthy")
	if err := r.restartServe(ctx); err != nil {
		if rerr := replaceFile(r.l.Config, oldRaw); rerr != nil {
			return "", errors.New("the broker was not healthy with the new configuration, and the previous file could not be written back: restore it from the backups by hand")
		}
		_ = r.loadConfig()
		if rerr := r.restartServe(ctx); rerr != nil {
			return "", errors.New("the broker was not healthy with the new configuration; the previous file was written back, but the broker is not healthy with it either: check it on the machine")
		}
		return "", errors.New("the broker was not healthy with the new configuration; the previous file was restored")
	}
	new := sha256.Sum256([]byte(p.Config))
	r.result("old_sha256", p.OldSHA256)
	r.result("new_sha256", hex.EncodeToString(new[:]))
	return "The new configuration is in place and the broker restarted. If it changed SSH targets, [ttl] or Cloudflare, approve it in Settings → Configuration: until then those parts are held.", nil
}

func sha256Sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// ConfigEditable refuses a proposed configuration file the runner's own text edits could no
// longer work on, so that a proposal can never take away the owner's later page edits (removing
// bastion access above all): no multi-line strings (one can hide a line that looks like a
// table header), and, with bastion access installed, its table must still be removable.
func ConfigEditable(cur *config.Config, raw []byte) error {
	if strings.Contains(string(raw), `"""`) || strings.Contains(string(raw), "'''") {
		return errors.New("the proposed file uses a multi-line string: write each value on one line")
	}
	if cur.Bastion.Enabled() {
		if _, err := removeBastion(raw); err != nil {
			return errors.New("the proposed file's layout would stop the page from removing bastion access: keep the [bastion] table as it is")
		}
	}
	return nil
}
