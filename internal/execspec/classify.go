package execspec

import (
	_ "embed"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// The risk classification (docs/EXEC.md §5). The lists are data shared with the approval
// page (web/src/execclassify.json is a byte-identical copy).
//
//go:embed classify.json
var classifyJSON []byte

type classifyData struct {
	Comment             string              `json:"comment"`
	Interpreters        []string            `json:"interpreters"`
	InterpreterPatterns []string            `json:"interpreter_patterns"`
	Privileged          []string            `json:"privileged"`
	Indirect            []string            `json:"indirect"`
	IndirectWith        map[string][]string `json:"indirect_with"`
	StdinWriters        []string            `json:"stdin_writers"`
	StdinPaths          []string            `json:"stdin_paths"`
	EnvHarmless         []string            `json:"env_harmless"`
	EnvDenyExact        []string            `json:"env_deny_exact"`
	EnvDenyPrefix       []string            `json:"env_deny_prefix"`
	EnvDenySuffix       []string            `json:"env_deny_suffix"`
	EnvDenyContains     []string            `json:"env_deny_contains"`
}

var classify = func() classifyData {
	var d classifyData
	if err := json.Unmarshal(classifyJSON, &d); err != nil {
		panic("execspec: classify.json: " + err.Error())
	}
	return d
}()

var interpreterRE = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range classify.InterpreterPatterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}()

// Flags. Every flag puts a request in the high tier; their sorted order is their byte order.
const (
	FlagEnv         = "env"
	FlagHighRisk    = "high-risk-target"
	FlagIndirect    = "indirect"
	FlagInterpreter = "interpreter"
	FlagPrivilege   = "privilege"
	FlagRoot        = "root"
	FlagStdinWrite  = "stdin-write"
)

// wordBase is the lower-cased base name of a word (a program name or path in any position).
func wordBase(w string) string { return strings.ToLower(path.Base(w)) }

// wordNames are the program names a word may carry: its own base name and, for an option
// such as --to-command=sh or ProxyCommand=ssh, the base name of every value after an "=".
func wordNames(w string) []string {
	cands := []string{w}
	for i := 0; i < len(w); i++ {
		if w[i] == '=' && i+1 < len(w) {
			cands = append(cands, w[i+1:])
		}
	}
	var out []string
	for _, c := range cands {
		out = append(out, wordBase(c))
		// A value that is itself a command line ("ProxyCommand=nc -x p %h %p").
		if strings.Contains(c, " ") {
			for _, f := range strings.Fields(c) {
				out = append(out, wordBase(f))
			}
		}
	}
	return out
}

func isInterpreter(b string) bool {
	if slices.Contains(classify.Interpreters, b) {
		return true
	}
	for _, re := range interpreterRE {
		if re.MatchString(b) {
			return true
		}
	}
	return false
}

// Flags classifies a request. Every word of argv is looked at, not only argv[0]: a program
// that runs another program (`nice bash`, `git -c core.sshCommand=...`) is caught by its own
// name or by the other's.
func Flags(loginUser string, highRiskTarget bool, argv, env []string, hasStdin bool) []string {
	set := map[string]bool{}
	for _, w := range argv {
		for _, b := range wordNames(w) {
			if isInterpreter(b) {
				set[FlagInterpreter] = true
			}
			if slices.Contains(classify.Privileged, b) {
				set[FlagPrivilege] = true
			}
			if slices.Contains(classify.Indirect, b) {
				set[FlagIndirect] = true
			}
			if opts, ok := classify.IndirectWith[b]; ok && slices.ContainsFunc(argv, func(x string) bool { return slices.Contains(opts, x) }) {
				set[FlagIndirect] = true
			}
			if hasStdin && slices.Contains(classify.StdinWriters, b) {
				set[FlagStdinWrite] = true
			}
		}
		if hasStdin && slices.ContainsFunc(classify.StdinPaths, func(p string) bool { return strings.Contains(w, p) }) {
			set[FlagStdinWrite] = true
		}
	}
	for _, e := range env {
		n, _, _ := strings.Cut(e, "=")
		if !slices.Contains(classify.EnvHarmless, n) {
			set[FlagEnv] = true
		}
	}
	if highRiskTarget {
		set[FlagHighRisk] = true
	}
	if loginUser == "root" {
		set[FlagRoot] = true
	}
	out := []string{}
	for f := range set {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// SpecFlags is Flags for a spec.
func SpecFlags(loginUser string, highRiskTarget bool, s Spec) []string {
	return Flags(loginUser, highRiskTarget, s.Argv, s.Env, len(s.Stdin) > 0)
}

// FlagText is the canonical text of flags: comma-joined, "" for none.
func FlagText(flags []string) string { return strings.Join(flags, ",") }

// SplitFlags parses FlagText.
func SplitFlags(text string) []string {
	if text == "" {
		return []string{}
	}
	return strings.Split(text, ",")
}

// High reports whether a request is in the high tier: any flag at all.
func High(flags []string) bool {
	return slices.ContainsFunc(flags, func(f string) bool { return f != "" })
}

// Tier is "high" or "ordinary".
func Tier(flags []string) string {
	if High(flags) {
		return TierHigh
	}
	return TierOrdinary
}

// HarmlessEnvName: setting it alone keeps a request in the ordinary tier.
func HarmlessEnvName(n string) bool { return slices.Contains(classify.EnvHarmless, n) }

// ValidEnvName reports whether NAME may be set by an exec request at all: upper case, and not
// a name that changes how programs, loaders, shells, pagers, editors, proxies or tools run.
// Any name other than the few harmless ones also makes the request high tier (FlagEnv).
func ValidEnvName(n string) bool {
	if HarmlessEnvName(n) {
		return true
	}
	if !envNameRE.MatchString(n) || slices.Contains(classify.EnvDenyExact, n) {
		return false
	}
	for _, p := range classify.EnvDenyPrefix {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	for _, p := range classify.EnvDenySuffix {
		if strings.HasSuffix(n, p) {
			return false
		}
	}
	for _, p := range classify.EnvDenyContains {
		if strings.Contains(n, p) {
			return false
		}
	}
	return true
}
