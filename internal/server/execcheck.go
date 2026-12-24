package server

import (
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/cmdcheck"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// The static command analysis (internal/cmdcheck, docs/EXEC.md §5.1) on the exec path. These
// functions are all the exec kind needs of it, kept apart so that another command path (a
// bound command as root on the bastion) can use the same refusal and the same findings.
//
// The analysis is deterministic, so the broker derives it again from the stored command
// wherever it needs it (the card, the signed text, the ticket's tier) instead of storing it:
// what the owner signs is checked against the same derivation at apply.

// commandAnalysis analyses a command: argv, env, the exact stdin bytes and the working
// directory it runs in ("" for the login user's home), which relative paths are read against.
func commandAnalysis(cwd string, argv, env []string, stdin []byte) cmdcheck.Report {
	return cmdcheck.AnalyzeIn(cwd, argv, env, stdin)
}

// commandRefusal is the 400 for a command the analysis refuses (nil when it does not): the
// agent is told what to simplify, the owner is never asked.
func commandRefusal(r cmdcheck.Report, argv []string, stdin []byte) error {
	if !r.Refused() {
		return nil
	}
	return &apiErr{http.StatusBadRequest, api.ErrCommandUnreadable, r.RefusalMessage(argv, stdin)}
}

// findingsJSON converts signed findings for a card.
func findingsJSON(fs []cmdcheck.Finding) []api.ExecFinding {
	out := make([]api.ExecFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, api.ExecFinding{Code: f.Code, Severity: string(f.Severity), Word: f.Word, Start: f.Start, End: f.End, Message: f.Message})
	}
	return out
}

// execAnalysis is the analysis of an exec spec.
func execAnalysis(s execspec.Spec) cmdcheck.Report {
	return commandAnalysis(s.Cwd, s.Argv, s.Env, s.Stdin)
}

// execFlags are the risk flags of an exec request: the classifier's (execspec.SpecFlags) plus
// "analysis" when the analysis has a high finding. Every place that decides a tier uses this.
func execFlags(loginUser string, highRiskTarget bool, s execspec.Spec) []string {
	return execspec.WithAnalysis(execspec.SpecFlags(loginUser, highRiskTarget, s), cmdcheck.AnyHigh(execAnalysis(s).Signed()))
}
