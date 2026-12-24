package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Configuration proposals (docs/API.md "Configuration proposals"): `aqmas config show --out
// FILE` writes aqmas's configuration file and FILE.base (its SHA-256); after editing FILE,
// `aqmas config propose --from FILE --why ...` proposes the whole new file against exactly
// that version. The owner applies it with a red tap; the root runner writes it and restarts
// the broker.

// ConfigOptions is `aqmas config show` (Out) or `aqmas config propose` (From, Base, Why).
type ConfigOptions struct {
	Out, From, Base, Why string
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func configMissing(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.HTTPStatus == http.StatusNotFound && ae.Code == "http_404" {
		return errors.New("the bastion does not take configuration proposals: it runs an aqmas older than 0.18.0")
	}
	return err
}

// ConfigShow runs `aqmas config show`: the file to Out (and its SHA-256 to Out.base), or to
// stdout.
func (e *Env) ConfigShow(ctx context.Context, o ConfigOptions) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	var f api.ConfigFile
	if err := c.do(ctx, "GET", "/v2/config", nil, &f); err != nil {
		return configMissing(err)
	}
	if sum := sha256.Sum256([]byte(f.Text)); hex.EncodeToString(sum[:]) != f.SHA256 {
		return errors.New("the broker's configuration and its digest disagree")
	}
	if o.Out == "" {
		fmt.Fprint(e.Stdout, f.Text)
		e.logf("sha256 %s (propose against it with --base %s)", f.SHA256, f.SHA256)
		return nil
	}
	if err := writeConfigCopy(o.Out, f); err != nil {
		return err
	}
	e.logf("wrote %s (%s, sha256 %s) and %s; edit the file, then: aqmas config propose --from %s --why \"...\"", o.Out, f.Path, f.SHA256, o.Out+".base", o.Out)
	return nil
}

// writeConfigCopy writes the configuration to out and its digest to out.base as new files of
// mode 0600 that take the place of whatever had those names: an existing file's wider mode
// is not kept, and a link there is replaced, not written through.
func writeConfigCopy(out string, f api.ConfigFile) error {
	if err := writeFileAtomic(out, []byte(f.Text), 0o600); err != nil {
		return err
	}
	return writeFileAtomic(out+".base", []byte(f.SHA256+"\n"), 0o600)
}

// ConfigPropose runs `aqmas config propose`.
func (e *Env) ConfigPropose(ctx context.Context, o ConfigOptions) error {
	if o.From == "" {
		return &UsageError{Msg: "config propose needs --from FILE (start from aqmas config show --out FILE)"}
	}
	if strings.TrimSpace(o.Why) == "" {
		return &UsageError{Msg: "config propose needs --why \"...\": what the change is for (the owner sees it on the card)"}
	}
	text, err := os.ReadFile(o.From)
	if err != nil {
		return err
	}
	base := strings.TrimSpace(o.Base)
	if base == "" {
		b, err := os.ReadFile(o.From + ".base")
		if err != nil {
			return &UsageError{Msg: "no --base and no " + o.From + ".base: propose against the version you edited (aqmas config show --out FILE writes both)"}
		}
		base = strings.TrimSpace(string(b))
	}
	if !sha256HexRE.MatchString(base) {
		return &UsageError{Msg: "--base is the 64-hex SHA-256 aqmas config show printed"}
	}
	params, err := json.Marshal(struct {
		OldSHA256 string `json:"old_sha256"`
		Config    string `json:"config"`
	}{base, string(text)})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(text)
	e.logf("proposing %s (%d bytes, sha256 %s) to replace the configuration with sha256 %s", o.From, len(text), hex.EncodeToString(sum[:]), base)
	return e.queueTask(ctx, "config-apply", params, fmt.Sprintf("(a %d-byte configuration file)", len(text)), o.Why)
}
