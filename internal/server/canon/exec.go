package canon

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/cmdcheck"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// ObjectExecTemplates is an organisation's command template list (docs/EXEC.md §7): action
// "replace", id = the organisation id, key "plan" = api.ExecTemplatesChange as compact JSON.
const ObjectExecTemplates = "exec_templates"

func init() {
	objectActions[ObjectExecTemplates] = []string{"replace"}
}

// validateExec rejects exec texts whose command fields are not canonical or contradict each
// other: what the card renders is exactly what the certificate will carry.
func validateExec(a Action) error {
	argv, err := execspec.DecodeList(a.Argv)
	if err != nil {
		return errors.New("canon: exec argv is not canonical")
	}
	env, err := execspec.DecodeList(a.Env)
	if err != nil || execspec.EncodeEnv(env) != a.Env {
		return errors.New("canon: exec env is not canonical")
	}
	if err := (execspec.Spec{Argv: argv, Cwd: a.Cwd, Env: env}).Validate(); err != nil {
		return errors.New("canon: exec " + err.Error())
	}
	if a.StdinBytes < 0 || a.StdinBytes > execspec.MaxStdin || (a.StdinBytes == 0) != (a.StdinSHA256 == "") || a.StdinSHA256 != "" && !lowerHex(a.StdinSHA256, 64) {
		return errors.New("canon: exec stdin size and digest disagree")
	}
	if a.CertProfile != execspec.CertProfile {
		return errors.New("canon: wrong certificate profile for exec")
	}
	if a.Object != ObjectRequest {
		return nil
	}
	// The flags are exactly the classifier's, plus "analysis" when (and only when) a signed
	// finding is high: the analysis can raise the tier, never lower it.
	findings, err := cmdcheck.Decode(a.ExecAnalysis, argv, a.StdinBytes)
	if err != nil {
		return errors.New("canon: " + err.Error())
	}
	high := slices.Contains(execspec.SplitFlags(a.ExecFlags), execspec.FlagHighRisk)
	want := execspec.WithAnalysis(execspec.Flags(a.LoginUser, high, argv, env, a.StdinBytes > 0), cmdcheck.AnyHigh(findings))
	if execspec.FlagText(want) != a.ExecFlags {
		return errors.New("canon: exec flags do not match the command")
	}
	if !execspec.ValidConfigPath(a.ExecHelper) {
		return errors.New("canon: invalid exec helper")
	}
	if (a.Template == "") != (a.TemplateRevision == 0) || a.Template != "" && !lowerHex(a.Template, 32) || a.TemplateRevision < 0 {
		return errors.New("canon: invalid template reference")
	}
	if a.StandingHours != 0 || a.StandingIndefinite || a.Indefinite {
		return errors.New("canon: exec takes no standing hours or indefinite choice")
	}
	if execspec.High(execspec.SplitFlags(a.ExecFlags)) && a.StandingSeconds != 0 {
		return errors.New("canon: no standing rule for a high-tier command")
	}
	if a.Action == ActionApprove && a.TTLSeconds != execspec.CertSeconds || a.Action == ActionDeny && a.TTLSeconds != 0 {
		return errors.New("canon: an exec certificate lives exactly one minute")
	}
	return nil
}

// validateExecTemplates checks a signed template replacement.
func validateExecTemplates(a Action) error {
	var c api.ExecTemplatesChange
	if len(a.Plan) > 60<<10 || json.Unmarshal([]byte(a.Plan), &c) != nil {
		return errors.New("invalid exec template change")
	}
	b, err := json.Marshal(c)
	if err != nil || string(b) != a.Plan || c.Old == nil || c.New == nil {
		return errors.New("noncanonical exec template change")
	}
	if a.Action != "replace" || c.Org.ID != a.ID || !lowerHex(c.Org.ID, 32) || !lowerHex(c.Owner, 32) || c.Org.Revision < 0 || c.ResultRevision != c.Org.Revision+1 {
		return errors.New("invalid exec template binding")
	}
	// The list being replaced was valid when it was stored; the lists behind the flags may have
	// grown since, so its auto templates are not classified again (the new list is).
	if err := execspec.ValidateStoredTemplates(c.Old); err != nil {
		return errors.New("current templates: " + err.Error())
	}
	if err := execspec.ValidateTemplates(c.New); err != nil {
		return err
	}
	return nil
}
