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
	Wrappers            []string            `json:"wrappers"`
	Plain               []string            `json:"plain"`
	CommandOptions      []string            `json:"command_options"`
	CommandSettings     []string            `json:"command_settings"`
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
// FlagAnalysis is not derived here: the broker adds it when the static command analysis
// (internal/cmdcheck, docs/EXEC.md §5.1) has a high finding (WithAnalysis).
const (
	FlagAnalysis    = "analysis"
	FlagEnv         = "env"
	FlagHighRisk    = "high-risk-target"
	FlagIndirect    = "indirect"
	FlagInterpreter = "interpreter"
	FlagPrivilege   = "privilege"
	FlagRoot        = "root"
	FlagStdinWrite  = "stdin-write"
)

// wordBase is the lower-cased base name of a word.
func wordBase(w string) string { return strings.ToLower(path.Base(w)) }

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

// commandOption reports whether w is an option that takes a command: "--to-command",
// "-exec", "--rsh=..." (one or more leading dashes, the name before any "=").
func commandOption(w string) bool {
	if !strings.HasPrefix(w, "-") {
		return false
	}
	k, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
	return slices.Contains(classify.CommandOptions, strings.ToLower(k))
}

// commandSetting reports whether w is a "key=value" setting whose value is a command:
// ssh's ProxyCommand=... (also as -oProxyCommand=...), git's core.pager=..., alias.x=...
func commandSetting(w string) bool {
	k, _, ok := strings.Cut(w, "=")
	if !ok {
		return false
	}
	k = strings.ToLower(strings.TrimLeft(k, "-"))
	match := func(k string) bool {
		return slices.ContainsFunc(classify.CommandSettings, func(s string) bool { return k == s || strings.HasPrefix(k, s+".") })
	}
	return match(k) || strings.HasPrefix(k, "o") && match(k[1:])
}

// CommandOption reports whether w is an option that takes a command (classify.json
// command_options): "--to-command=...", "-exec", "--rsh".
func CommandOption(w string) bool { return commandOption(w) }

// CommandSetting reports whether w is a key=value setting whose value is a command
// (classify.json command_settings): "ProxyCommand=...", "core.pager=...".
func CommandSetting(w string) bool { return commandSetting(w) }

// Wrappers are the programs classify.json lists as running the command that follows them.
// The static analysis (internal/cmdcheck) looks through every one of them; its tests check it.
func Wrappers() []string { return slices.Clone(classify.Wrappers) }

// listed reports whether a program (lower-cased base name) is flagged by its own name: an
// interpreter, a privilege tool, or a program that runs another one.
func listed(b string) bool {
	return isInterpreter(b) || slices.Contains(classify.Privileged, b) || slices.Contains(classify.Indirect, b)
}

// ListedProgram reports whether the program a word names (its lower-cased base name) is
// flagged by its own name: a shell, an interpreter, a privilege tool, a wrapper, ...
func ListedProgram(word string) bool { return listed(wordBase(word)) }

// UnknownProgram reports whether the lists say nothing about the program a word names:
// it is neither flagged by its own name nor known to take plain arguments (classify.json
// plain). After such a first word every later word is a command position: it may be a
// wrapper the lists do not name.
func UnknownProgram(word string) bool {
	b := wordBase(word)
	return !listed(b) && !slices.Contains(classify.Plain, b)
}

// commandNames are the program names in a value that is a command line: its first field, and
// any field with a slash.
func commandNames(v string) []string {
	f := strings.Fields(v)
	if len(f) == 0 {
		return nil
	}
	out := []string{wordBase(f[0])}
	for _, x := range f[1:] {
		if strings.Contains(x, "/") {
			out = append(out, wordBase(x))
		}
	}
	return out
}

// Flags classifies a request. Program names count only in command positions (docs/EXEC.md
// §5): argv[0]; every word after a wrapper (env, nice, timeout, sudo, ...); the value of an
// option or setting that takes a command (--to-command=, -exec, ProxyCommand=, core.pager=,
// and the word after such an option); and any word with a slash (a path that may be a
// program). A plain argument that equals a program name ("systemctl status info") does not
// count. An option or setting that takes a command makes the request indirect by itself.
//
// After a first word the lists do not know (UnknownProgram: not one that takes plain
// arguments, not flagged by its own name) every later word is a command position, and so is
// the value of an option written -name=value: the first word may be a wrapper the lists do
// not name, and what follows it the command it runs ("frobnicate sh -c ..." is interpreter).
func Flags(loginUser string, highRiskTarget bool, argv, env []string, hasStdin bool) []string {
	return flags(loginUser, highRiskTarget, argv, env, hasStdin, false)
}

// ResolvedFlags is Flags for a command whose first word was replaced by the file the program
// resolves to on the target (the exec helper, after the PATH lookup and symbolic links). That
// file is classified by its name, as every word is; the rule for an unknown first word is not
// applied to it: it belongs to the command as it was asked (Flags), and a known program may
// resolve to a file of another name (a multi-call binary, an alternative).
func ResolvedFlags(loginUser string, highRiskTarget bool, argv, env []string, hasStdin bool) []string {
	return flags(loginUser, highRiskTarget, argv, env, hasStdin, true)
}

func flags(loginUser string, highRiskTarget bool, argv, env []string, hasStdin, resolved bool) []string {
	set := map[string]bool{}
	cmdPos := map[int]bool{0: true}
	afterWrapper := false
	unknown := !resolved && len(argv) > 0 && UnknownProgram(argv[0])
	for i, w := range argv {
		var names []string
		if afterWrapper || unknown && i > 0 {
			cmdPos[i] = true
		}
		if cmdPos[i] || strings.Contains(w, "/") {
			names = append(names, commandNames(w)...)
		}
		if unknown && i > 0 && strings.HasPrefix(w, "-") {
			if _, v, ok := strings.Cut(w, "="); ok {
				names = append(names, commandNames(v)...)
			}
		}
		if commandOption(w) || commandSetting(w) {
			set[FlagIndirect] = true
			if _, v, ok := strings.Cut(w, "="); ok {
				names = append(names, commandNames(v)...)
			} else if i+1 < len(argv) {
				cmdPos[i+1] = true
			}
		}
		for _, b := range names {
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
			if cmdPos[i] && slices.Contains(classify.Wrappers, b) {
				afterWrapper = true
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

// WithAnalysis returns flags (sorted, as Flags returns them) with FlagAnalysis added when the
// static analysis had a high finding. It can only add: the analysis never removes a flag.
func WithAnalysis(flags []string, high bool) []string {
	out := slices.Clone(flags)
	if out == nil {
		out = []string{}
	}
	if high && !slices.Contains(out, FlagAnalysis) {
		out = append(out, FlagAnalysis)
		slices.Sort(out)
	}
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
