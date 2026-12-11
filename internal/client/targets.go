package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// SSH target proposals (docs/API.md "SSH target proposals"): `aqmas target propose NAME
// --address A --user U ... --why "..."`. The owner approves the target on a card; the broker
// reads the machine's host key itself and refuses one that differs from --host-key.

// TargetOptions is `aqmas target propose`.
type TargetOptions struct {
	api.ProposedTarget
	// HostKeyFile is a file holding the host key (a .pub file, or ssh-keyscan output).
	HostKeyFile string
	Why         string
}

var targetNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// targetsMissing explains a 404 for the proposal routes.
func targetsMissing(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusNotFound || ae.Code == api.ErrNotAdmitted {
		return err
	}
	if ae.Code == "http_404" {
		return errors.New("the bastion does not take SSH target proposals: it runs an aqmas older than 0.18.0. Ask the owner to upgrade it, or to add the target to its configuration file")
	}
	return errors.New("the bastion has no organisations yet (they are activated in the web UI's Setup): ask the owner")
}

// HostKeyLine reads one host key from text: a public key line ("TYPE BASE64 [comment]", as
// in /etc/ssh/ssh_host_ed25519_key.pub) or an ssh-keyscan / known_hosts line ("HOST TYPE
// BASE64"). It returns "TYPE BASE64".
func HostKeyLine(text string) (string, error) {
	var keys []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			_, _, k, _, _, err = ssh.ParseKnownHosts([]byte(l))
		}
		if err != nil {
			return "", errors.New("not a host key line: expected TYPE BASE64 (a .pub file) or HOST TYPE BASE64 (ssh-keyscan)")
		}
		keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	if len(keys) != 1 {
		return "", fmt.Errorf("expected one host key, found %d (ssh-keyscan -t ed25519 HOST gives one)", len(keys))
	}
	return keys[0], nil
}

// TargetPropose runs `aqmas target propose`: it sends the proposal, prints the Ref and blocks
// until the owner approves (exit 0), denies (3), nobody decides in time or the enrolment ends
// (4), or ctx ends (the proposal is withdrawn, 130).
func (e *Env) TargetPropose(ctx context.Context, o TargetOptions) (api.TargetProposal, error) {
	var none api.TargetProposal
	t := o.ProposedTarget
	if !targetNameRE.MatchString(t.Name) {
		msg := "a target name is 1 to 63 lowercase letters, digits and hyphens, starting with a letter or digit"
		if l := strings.ToLower(t.Name); l != t.Name && targetNameRE.MatchString(l) {
			msg += " (did you mean " + l + "?)"
		}
		return none, &UsageError{Msg: msg}
	}
	if t.Address == "" || len(t.Users) == 0 {
		return none, &UsageError{Msg: "target propose needs --address and at least one --user"}
	}
	if o.HostKeyFile != "" && t.HostKey != "" {
		return none, &UsageError{Msg: "give --host-key or --host-key-file, not both"}
	}
	if o.HostKeyFile != "" {
		b, err := os.ReadFile(o.HostKeyFile)
		if err != nil {
			return none, err
		}
		t.HostKey = string(b)
	}
	if t.HostKey != "" {
		line, err := HostKeyLine(t.HostKey)
		if err != nil {
			return none, &UsageError{Msg: "--host-key: " + err.Error()}
		}
		t.HostKey = line
	}
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, &UsageError{Msg: "target propose needs --why \"...\": what the machine is and why agents need to reach it (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, err
	}
	_, c, err := e.authedClient()
	if err != nil {
		return none, err
	}
	var r api.TargetProposal
	if err = c.do(ctx, "POST", "/v2/target-proposals", api.TargetProposalBody{ProposedTarget: t, Reason: why}, &r); err != nil {
		return none, targetsMissing(err)
	}
	id := r.ID
	if !safeID(id) {
		return none, errors.New("the broker answered without a usable proposal ID; if a card about the target " + t.Name + " appears on the approval page, deny it")
	}
	refCode := RefCode(id)
	until := time.UnixMilli(r.Expires)
	if r.Expires <= 0 || time.Until(until) > 15*time.Minute {
		until = time.Now().Add(10 * time.Minute)
	}
	w := &ownerWait[api.TargetProposal]{e: e, c: c, what: "SSH target proposal", ref: refCode, path: "/v2/target-proposals/" + id, until: until, nothing: "the owner was not asked further",
		maybe:  fmt.Sprintf("SSH target proposal %s could not be withdrawn and may still be approved by the owner until %s: check the approval page (deny the card with Ref %s), or afterwards `aqmas targets`", refCode, until.Local().Format("15:04"), refCode),
		status: func(r api.TargetProposal) string { return r.Status },
		same:   func(got api.TargetProposal) bool { return got.ID == id && got.Target.Name == t.Name },
		after: func(got api.TargetProposal) string {
			if got.Status == api.TargetProposalApproved {
				return fmt.Sprintf("SSH target proposal %s was APPROVED by the owner meanwhile: %s is a target now (aqmas targets)", refCode, t.Name)
			}
			if got.Status != "" && got.Status != api.TargetProposalPending {
				return fmt.Sprintf("SSH target proposal %s is %s", refCode, got.Status)
			}
			return ""
		}}
	if !w.same(r) || r.Status != api.TargetProposalPending || r.Ref != refCode || r.Target.Address != t.Address || t.HostKey != "" && r.Target.HostKey != t.HostKey {
		return none, w.giveUp(errors.New("the broker's proposal differs from what was sent"))
	}
	e.logf("proposed: SSH target %s at %s port %d for %s · Ref %s", t.Name, r.Target.Address, r.Target.Port, strings.Join(r.Target.Users, ", "), refCode)
	if t.HostKey == "" {
		e.logf("no --host-key given: the broker reads the key itself and the owner checks its fingerprint")
	} else if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey)); err == nil {
		e.logf("host key %s (the broker reads the key itself; a different one cannot be approved)", ssh.FingerprintSHA256(k))
	}
	e.logf("waiting for the owner to decide on the approval page (compare the Ref with the card; Ctrl-C withdraws)")
	if r, err = w.wait(ctx, r); err != nil {
		return r, err
	}
	switch r.Status {
	case api.TargetProposalApproved:
		e.logf("approved: %s is an SSH target now (aqmas targets lists it when listing is on). Ask for access as for any target: aqmas ssh %s ...", t.Name, t.Name)
		if r.PinnedKey != "" && t.HostKey == "" {
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PinnedKey)); err == nil {
				e.logf("pinned host key %s", ssh.FingerprintSHA256(k))
			}
		}
		return r, nil
	case api.TargetProposalDenied:
		return r, &DecisionError{Status: "denied", What: "SSH target proposal " + refCode, Note: "the owner denied it; do not propose it again unless the owner tells you to", OwnerNote: r.OwnerNote}
	case api.TargetProposalSuperseded:
		return r, &DecisionError{Status: "expired", What: "SSH target proposal " + refCode, Note: "superseded: this host's enrolment was revoked or replaced (or the owner's passkeys were recovered) before the owner decided"}
	case api.TargetProposalExpired:
		return r, &DecisionError{Status: "expired", What: "SSH target proposal " + refCode, Note: "nobody decided within ten minutes"}
	case api.TargetProposalCancelled:
		return r, &DecisionError{Status: "cancelled", What: "SSH target proposal " + refCode}
	}
	return r, errors.New("unexpected proposal status")
}
