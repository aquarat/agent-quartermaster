package server

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The owner's reason for a refusal: optional free text typed on the confirmation of a
// denial, a discard, a refused enrolment or a dismissed task, and shown to the agent that
// asked. It travels with the signed decision over the owner's session but is not part of
// what the passkey signs (it changes nothing the broker does). Recorded after the passkey
// verified and before the refusal is applied, so an agent that sees the refusal sees the
// reason too; an empty one clears any earlier reason for the same request.

// ownerNoteMax bounds a reason: a sentence or two, not a document.
const ownerNoteMax = 500

// Kinds of request a reason is recorded against (store.owner_notes.kind).
const (
	noteRequest        = "request" // ssh, cloudflare, exec, bastion
	noteEnrollment     = "enrollment"
	noteOrgRequest     = "org_request"
	noteSign           = "sign" // signing and SSH-key requests
	noteGitHub         = "github"
	noteForgejo        = "forgejo"
	noteForgejoIssue   = "forgejo_issue"
	noteLinear         = "linear"
	noteDescribe       = "describe"
	noteEnv            = "env"
	noteEnvGroup       = "env_group"
	noteEnvProposal    = "env_proposal"
	noteTargetProposal = "target_proposal"
	noteSetupRequest   = "setup_request"
	noteItemDelete     = "item_delete"
)

// cleanOwnerNote checks a reason's form: valid UTF-8, no control or bidirectional-override
// characters (a reason is printed in an agent's terminal), at most ownerNoteMax characters
// and ten lines. Surrounding space goes; CRLF becomes LF.
func cleanOwnerNote(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", errBad("the reason is not valid text")
	}
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if utf8.RuneCountInString(s) > ownerNoteMax {
		return "", errBad("the reason is too long (500 characters at most)")
	}
	if strings.Count(s, "\n") > 9 {
		return "", errBad("the reason has too many lines (10 at most)")
	}
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == ' ' || r == ' ' {
			return "", errBad("the reason contains a control character")
		}
	}
	return s, nil
}

// noteTx records the reason for a verified decision on (kind, id) inside the caller's
// transaction, and audits it. refusing says whether the decision refuses what an agent asked
// for: a reason on anything else is refused; a refusal without one clears an earlier one.
func (s *Server) noteTx(ctx context.Context, q *store.Q, kind, id, raw string, refusing bool) error {
	if !refusing {
		if raw != "" {
			return errBad("a reason goes only with a refusal")
		}
		return nil
	}
	note, err := cleanOwnerNote(raw)
	if err != nil {
		return err
	}
	if !s.notesOn {
		// No table for reasons in this mode (a store waiting for its migration): the
		// refusal goes ahead without one.
		return nil
	}
	now := s.now()
	if err := q.SetOwnerNote(ctx, kind, id, note, now); err != nil {
		return err
	}
	if note == "" {
		return nil
	}
	return q.Audit(ctx, now, "owner", "refusal_reason", kind+":"+id, note)
}

// recordOwnerNote is noteTx in a transaction of its own, for handlers that apply the
// decision afterwards.
func (s *Server) recordOwnerNote(ctx context.Context, kind, id, raw string, refusing bool) error {
	if !refusing && raw == "" {
		return nil
	}
	return s.store.Tx(ctx, func(q *store.Q) error { return s.noteTx(ctx, q, kind, id, raw, refusing) })
}

// ownerNoteFor returns the reason recorded for (kind, id) when status says the request was
// refused, else "". q is the caller's (it may be inside a transaction).
func ownerNoteFor(ctx context.Context, q *store.Q, kind, id, status string) string {
	switch status {
	case "denied", "discarded":
	default:
		return ""
	}
	note, err := q.OwnerNote(ctx, kind, id)
	if err != nil {
		return ""
	}
	return note
}
