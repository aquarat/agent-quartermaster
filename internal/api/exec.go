package api

// Kind "exec": one command on an SSH target, bound into the certificate (docs/EXEC.md).
const KindExec = "exec"

// ExecRequest is the exec object of an AccessRequest with kind "exec".
type ExecRequest struct {
	TargetHost string   `json:"target_host"`
	LoginUser  string   `json:"login_user"`
	PublicKey  string   `json:"public_key"` // ephemeral ed25519, authorized_keys format
	Argv       []string `json:"argv"`
	Cwd        string   `json:"cwd,omitempty"`
	Env        []string `json:"env,omitempty"` // NAME=value, public values only
	// Stdin is the exact bytes the command reads (base64 in JSON), at most 64 KiB; empty
	// means the command reads /dev/null.
	Stdin []byte `json:"stdin,omitempty"`
}

// ExecGrant is the exec part of an approved exec request's grant.
type ExecGrant struct {
	Argv             []string `json:"argv"`
	Cwd              string   `json:"cwd"`
	Env              []string `json:"env"`
	StdinBytes       int      `json:"stdin_bytes"`
	StdinSHA256      string   `json:"stdin_sha256"`
	ForceCommand     string   `json:"force_command"`
	Template         string   `json:"template,omitempty"`
	TemplateRevision int      `json:"template_revision,omitempty"`
}

// PendingExec is the card detail of a pending exec request.
type PendingExec struct {
	TargetHost       string   `json:"target_host"`
	TargetAddress    string   `json:"target_address"`
	TargetPort       int      `json:"target_port"`
	LoginUser        string   `json:"login_user"`
	Principal        string   `json:"principal"`
	KeyFingerprint   string   `json:"key_fingerprint"`
	Argv             []string `json:"argv"`
	Cwd              string   `json:"cwd"`
	Env              []string `json:"env"`
	Stdin            []byte   `json:"stdin"` // base64 in JSON
	StdinSHA256      string   `json:"stdin_sha256"`
	Flags            []string `json:"exec_flags"`
	Helper           string   `json:"exec_helper"`
	Tier             string   `json:"tier"` // ordinary | high
	Template         string   `json:"template,omitempty"`
	TemplateName     string   `json:"template_name,omitempty"`
	TemplateRevision int      `json:"template_revision,omitempty"`
	TemplateNote     string   `json:"template_note,omitempty"` // why a matching template did not decide
	// Analysis: the static analysis findings (docs/EXEC.md §5.1), as the canonical's
	// exec_analysis carries them; never nil.
	Analysis []ExecFinding `json:"analysis"`
	// AnalysisRefused: this broker's analysis refuses the stored command (it was asked before an
	// upgrade); the request can only be denied. The refusal message, "" otherwise.
	AnalysisRefused string `json:"analysis_refused,omitempty"`
}

// ExecFinding is one finding of the static command analysis (internal/cmdcheck): its code
// and severity (info, warn, high; refuse never reaches a card), the argv word it points into
// (-1: stdin) and the byte range in that word, and the code's plain words.
type ExecFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Word     int    `json:"word"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
	Message  string `json:"message"`
}

// ExecParam is one typed parameter of a command template. Fields that do not belong to the
// type are absent: values (enum), min and max (int), max_len (name, path), prefixes (path).
type ExecParam struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"` // enum | int | name | path
	Values   []string `json:"values,omitempty"`
	Min      *int64   `json:"min,omitempty"`
	Max      *int64   `json:"max,omitempty"`
	MaxLen   int      `json:"max_len,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
}

// ExecTemplate is one command template of an organisation (docs/EXEC.md §7).
type ExecTemplate struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Targets    []string    `json:"targets"` // credential set ids of ssh-ca sets, sorted
	Users      []string    `json:"users"`   // login users, sorted
	Argv       []string    `json:"argv"`
	Params     []ExecParam `json:"params"` // sorted by name
	Cwd        string      `json:"cwd"`
	Approval   string      `json:"approval"` // auto | tap
	MaxPerHour int         `json:"max_per_hour"`
	Note       string      `json:"note"`
}

// ExecTemplatesChange is the plan of the signed exec_templates:replace action.
type ExecTemplatesChange struct {
	Owner          string         `json:"owner_id"`
	Org            CatalogueNode  `json:"organisation"`
	Old            []ExecTemplate `json:"old_templates"`
	New            []ExecTemplate `json:"new_templates"`
	ResultRevision int            `json:"result_revision"`
}

// ExecTemplates is an organisation's current template list (web UI).
type ExecTemplates struct {
	OrgID     string         `json:"org_id"`
	Revision  int            `json:"revision"`
	Templates []ExecTemplate `json:"templates"`
	Uses24h   map[string]int `json:"uses_24h"`
}

// HostExecTemplate is a template as an admitted host may list it (GET /v2/catalogue).
type HostExecTemplate struct {
	Name     string      `json:"name"`
	Users    []string    `json:"users"`
	Argv     []string    `json:"argv"`
	Params   []ExecParam `json:"params"`
	Cwd      string      `json:"cwd"`
	Approval string      `json:"approval"`
}
