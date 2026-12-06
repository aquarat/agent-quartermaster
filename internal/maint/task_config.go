package maint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	r.step("Keeping a root-only copy of the current file and writing the new one")
	oldRaw := slices.Clone(r.raw)
	if err := r.swapConfig([]byte(p.Config), "config-apply"); err != nil {
		return "", err
	}
	r.step("Restarting the broker and checking it is healthy")
	if err := r.restartServe(ctx); err != nil {
		if rerr := replaceFile(r.l.Config, oldRaw); rerr == nil {
			_ = r.loadConfig()
			_ = r.restartServe(ctx)
		}
		return "", errors.New("the broker was not healthy with the new configuration; the previous file was restored")
	}
	new := sha256.Sum256([]byte(p.Config))
	r.result("old_sha256", p.OldSHA256)
	r.result("new_sha256", hex.EncodeToString(new[:]))
	return "The new configuration is in place and the broker restarted. If it changed SSH targets, [ttl] or Cloudflare, approve it in Settings → Configuration: until then those parts are held.", nil
}
