package server

// The configuration pin's head, anchored outside the database (decision
// 261203-151653-01). Every re-pin row is signed by the SSH CA and the chain is checked at
// start, but nothing in the database says how long the chain should be: a writer of the
// database alone could delete the newest rows (and their append-only triggers) and move
// personal_cutover back to an older fingerprint. For a [cloudflare] section in the file that
// is harmless (the file then differs from the pin and is held for review), but a Cloudflare
// configuration made on the approval page IS the pin, so it would silently come back older
// and possibly wider. The broker therefore keeps the head (how many re-pins, the newest
// fingerprint) in a file of its own beside the database, written after every re-pin; at
// start a pin that is behind it, or that disagrees with it, holds Cloudflare until the owner
// confirms or re-applies the configuration on the page.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

// PinAnchorFile is the anchor's name in the data directory.
const PinAnchorFile = "config-pin.head"

type pinAnchor struct {
	Seq int    `json:"repins"`
	SHA string `json:"sha256"`
}

// pinRollback is a pin found behind (or beside) its anchor at start.
type pinRollback struct {
	AnchorSeq int    `json:"anchor_repins"`
	AnchorSHA string `json:"anchor_sha256"`
	Seq       int    `json:"repins"`
	SHA       string `json:"pinned_sha256"`
	Reason    string `json:"reason"`
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) pinAnchorPath() string { return filepath.Join(s.cfg.DataDir, PinAnchorFile) }

// readPinAnchor reads the anchor; (nil, nil) when there is none.
func (s *Server) readPinAnchor() (*pinAnchor, error) {
	b, err := os.ReadFile(s.pinAnchorPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a pinAnchor
	if len(b) > 4096 || json.Unmarshal(b, &a) != nil || a.Seq < 0 || !sha256HexRE.MatchString(a.SHA) {
		return nil, errors.New("the configuration pin's anchor file cannot be read")
	}
	return &a, nil
}

// writePinAnchor replaces the anchor atomically (temporary file, fsync, rename), mode 0600.
func (s *Server) writePinAnchor(seq int, sha string) error {
	b, _ := json.Marshal(pinAnchor{seq, sha})
	tmp, err := os.CreateTemp(s.cfg.DataDir, PinAnchorFile+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.pinAnchorPath()); err != nil {
		return err
	}
	if d, err := os.Open(s.cfg.DataDir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// anchorPin compares the loaded pin with its anchor. A pin at or ahead of the anchor on the
// same chain moves the anchor forward (a crash between a re-pin's commit and the anchor's
// write leaves the database ahead; a writer cannot add a signed row without the SSH CA). A
// pin behind the anchor, or off its chain, is returned as a rollback and the anchor is kept.
// No anchor yet (the first start with this feature, or a deleted file): the pin is taken as
// it is.
func (s *Server) anchorPin(p *organisations.Pinned) *pinRollback {
	a, err := s.readPinAnchor()
	if err != nil {
		return &pinRollback{Seq: p.Repins, SHA: p.SHA, Reason: err.Error()}
	}
	if a != nil {
		rb := &pinRollback{AnchorSeq: a.Seq, AnchorSHA: a.SHA, Seq: p.Repins, SHA: p.SHA}
		switch {
		case a.Seq > p.Repins:
			rb.Reason = fmt.Sprintf("the database holds %d reviewed configuration changes, the broker had applied %d", p.Repins, a.Seq)
			return rb
		case a.Seq >= len(p.Chain) || p.Chain[a.Seq] != a.SHA:
			rb.Reason = "the database's configuration history does not contain the configuration the broker had applied last"
			return rb
		case a.Seq == p.Repins:
			return nil
		}
	}
	if err := s.writePinAnchor(p.Repins, p.SHA); err != nil {
		s.log.Error("could not write the configuration pin's anchor", "error", err)
	}
	return nil
}

// repinned moves the anchor after a re-pin the owner approved. While a rollback holds
// Cloudflare the anchor stays where it is: only the Cloudflare confirmation (which ends
// everything of Cloudflare) moves it and clears the hold, so a restart in between still finds
// the pin behind the anchor (or off its chain) and keeps holding.
func (s *Server) repinned(seq int, sha string) {
	if s.cfRollback() != nil {
		return
	}
	if err := s.writePinAnchor(seq, sha); err != nil {
		s.log.Error("could not write the configuration pin's anchor", "error", err)
	}
}

// confirmed moves the anchor to the current pin and clears the rollback hold (the owner's
// Cloudflare confirmation).
func (s *Server) confirmed(seq int, sha string) {
	if err := s.writePinAnchor(seq, sha); err != nil {
		s.log.Error("could not write the configuration pin's anchor", "error", err)
	}
	s.pin.mu.Lock()
	s.pin.rollback = nil
	s.pin.mu.Unlock()
}

// cfRollback is the rollback found at start, while it holds Cloudflare.
func (s *Server) cfRollback() *pinRollback {
	s.pin.mu.RLock()
	defer s.pin.mu.RUnlock()
	return s.pin.rollback
}
