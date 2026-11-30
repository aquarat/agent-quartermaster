// Package execspec holds what the broker, the CLI and the exec helper share about a
// command-bound exec request (docs/EXEC.md): the rules on argv, cwd, env and stdin, the risk
// flags, the canonical encodings that go into the owner's signed text, the ticket the target's
// helper verifies, and the forced command that starts the helper.
package execspec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// CertSeconds is the lifetime of an exec certificate after the decision (fixed).
	CertSeconds = 60
	// CollectSeconds is how long after the decision the certificate can be collected.
	CollectSeconds = 120
	// CertProfile is the signed description of an exec certificate's options.
	CertProfile = "source-address;force-command"

	MaxWords     = 64
	MaxWordBytes = 1024
	MaxArgvBytes = 8192
	MaxArg0Bytes = 255
	MaxEnv       = 16
	MaxCwdBytes  = 1024
	MaxStdin     = 64 << 10
)

// Flags (sorted order is their byte order).
const (
	FlagHighRisk    = "high-risk-target"
	FlagIndirect    = "indirect"
	FlagInterpreter = "interpreter"
	FlagPrivilege   = "privilege"
	FlagRoot        = "root"
)

// Tiers.
const (
	TierOrdinary = "ordinary"
	TierHigh     = "high"
)

// Spec is what an exec request asks to run.
type Spec struct {
	Argv  []string
	Cwd   string
	Env   []string
	Stdin []byte
}

// ValidWord: valid UTF-8 of printable characters (letters, marks, numbers, punctuation,
// symbols and the ASCII space). No control or format character can reach the card.
func ValidWord(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

var (
	envNameRE  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	componentR = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)
)

var envDenyExact = []string{"PATH", "HOME", "IFS", "ENV", "CDPATH", "SHELL", "USER", "LOGNAME", "TMPDIR", "PWD", "OLDPWD"}
var envDenyPrefix = []string{"AQMAS_", "LD_", "DYLD_", "BASH", "ZSH", "SHEL", "PROMPT", "PS4", "GIT_", "SSH_", "GCONV_", "PYTHON", "PERL", "RUBY", "NODE_", "BUN_", "NPM_", "GO", "CARGO_", "RUST", "HIST", "XDG_", "LC_", "SSLKEYLOG", "ENV_", "JAVA_", "JDK_", "KRB5", "BUNDLE_", "VIM", "EDITOR", "TERM", "AWS_CONFIG", "AWS_SHARED", "LANG", "TZ"}

// ValidEnvName reports whether NAME may be set by an exec request.
func ValidEnvName(n string) bool {
	if !envNameRE.MatchString(n) || slices.Contains(envDenyExact, n) {
		return false
	}
	for _, p := range envDenyPrefix {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	return true
}

// ValidAbsPath: "/" or an absolute path of [A-Za-z0-9._@+-] components, none "." or "..".
func ValidAbsPath(p string, maxLen int) bool {
	if p == "/" {
		return true
	}
	if len(p) < 2 || len(p) > maxLen || p[0] != '/' {
		return false
	}
	for _, c := range strings.Split(p[1:], "/") {
		if c == "." || c == ".." || !componentR.MatchString(c) {
			return false
		}
	}
	return true
}

// Validate checks a spec against the rules of docs/EXEC.md §2. Errors name the item.
func (s Spec) Validate() error {
	if len(s.Argv) == 0 || len(s.Argv) > MaxWords {
		return fmt.Errorf("argv: 1 to %d words", MaxWords)
	}
	for i, w := range s.Argv {
		if len(w) > MaxWordBytes || !ValidWord(w) {
			return fmt.Errorf("argv[%d]: at most %d bytes of printable UTF-8 (no control or format characters)", i, MaxWordBytes)
		}
	}
	a0 := s.Argv[0]
	if a0 == "" || len(a0) > MaxArg0Bytes || strings.HasPrefix(a0, "-") {
		return fmt.Errorf("argv[0]: 1 to %d bytes, not starting with '-'", MaxArg0Bytes)
	}
	if len(EncodeArgv(s.Argv)) > MaxArgvBytes {
		return fmt.Errorf("argv: at most %d bytes in all", MaxArgvBytes)
	}
	if s.Cwd != "" && !ValidAbsPath(s.Cwd, MaxCwdBytes) {
		return fmt.Errorf("cwd: an absolute path of [A-Za-z0-9._@+-] components without . or ..")
	}
	if len(s.Env) > MaxEnv {
		return fmt.Errorf("env: at most %d entries", MaxEnv)
	}
	seen := map[string]bool{}
	for i, e := range s.Env {
		n, v, ok := strings.Cut(e, "=")
		if !ok || !ValidEnvName(n) {
			return fmt.Errorf("env[%d]: NAME=value with an upper-case NAME that does not change how programs run (not PATH, HOME, LD_*, SSH_*, LC_*, ...)", i)
		}
		if seen[n] {
			return fmt.Errorf("env[%d]: %s is set twice", i, n)
		}
		seen[n] = true
		if len(v) > MaxWordBytes || !ValidWord(v) {
			return fmt.Errorf("env[%d]: the value must be at most %d bytes of printable UTF-8", i, MaxWordBytes)
		}
	}
	if len(s.Stdin) > MaxStdin {
		return fmt.Errorf("stdin: at most %d bytes", MaxStdin)
	}
	return nil
}

func compactJSON(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// EncodeArgv is the canonical text of an argv: a compact JSON array, HTML escaping off.
func EncodeArgv(argv []string) string {
	if argv == nil {
		argv = []string{}
	}
	return compactJSON(argv)
}

// SortEnv returns env sorted by name (a copy; never nil).
func SortEnv(env []string) []string {
	out := append([]string{}, env...)
	slices.SortFunc(out, func(a, b string) int {
		na, _, _ := strings.Cut(a, "=")
		nb, _, _ := strings.Cut(b, "=")
		return strings.Compare(na, nb)
	})
	return out
}

// EncodeEnv is the canonical text of env: compact JSON array sorted by name.
func EncodeEnv(env []string) string { return compactJSON(SortEnv(env)) }

// DecodeList parses a canonical argv or env text and checks it is canonical.
func DecodeList(text string) ([]string, error) {
	var l []string
	if err := json.Unmarshal([]byte(text), &l); err != nil || l == nil || EncodeArgv(l) != text {
		return nil, fmt.Errorf("not a canonical list")
	}
	return l, nil
}

// StdinSHA256 is the lowercase hex SHA-256 of the stdin bytes, "" when there are none.
func StdinSHA256(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Digest identifies a spec for "don't ask again for exactly this command".
func Digest(s Spec) string {
	h := sha256.Sum256([]byte(compactJSON(map[string]string{"argv": EncodeArgv(s.Argv), "cwd": s.Cwd, "env": EncodeEnv(s.Env), "stdin_sha256": StdinSHA256(s.Stdin)})))
	return "exec:" + hex.EncodeToString(h[:])
}

var (
	interpreters = []string{"sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "busybox", "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "bun", "deno", "php", "lua", "awk", "gawk", "mawk", "nawk", "sed", "expect", "tclsh", "wish", "osascript", "pwsh", "R", "Rscript", "irb", "jshell", "ipython", "ipython3"}
	versioned    = regexp.MustCompile(`^(python|perl|ruby|php|lua|node|tclsh|pypy)[0-9][0-9.]*$`)
	privileged   = []string{"sudo", "su", "doas", "pkexec", "runuser", "setpriv", "capsh", "chroot", "nsenter", "unshare", "machinectl", "systemd-run", "sudoedit", "run0"}
	indirect     = []string{"env", "xargs", "nice", "nohup", "timeout", "setsid", "stdbuf", "flock", "watch", "time", "ionice", "taskset", "ssh", "scp", "rsync", "docker", "podman", "kubectl", "find", "parallel", "script", "screen", "tmux", "strace", "ltrace", "gdb", "make", "git"}
)

// Flags derives the risk flags of a request, sorted.
func Flags(loginUser string, highRiskTarget bool, argv0 string) []string {
	base := path.Base(argv0)
	var out []string
	if highRiskTarget {
		out = append(out, FlagHighRisk)
	}
	if slices.Contains(indirect, base) {
		out = append(out, FlagIndirect)
	}
	if slices.Contains(interpreters, base) || versioned.MatchString(base) {
		out = append(out, FlagInterpreter)
	}
	if slices.Contains(privileged, base) {
		out = append(out, FlagPrivilege)
	}
	if loginUser == "root" {
		out = append(out, FlagRoot)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// FlagText is the canonical text of flags: comma-joined, "" for none.
func FlagText(flags []string) string { return strings.Join(flags, ",") }

// High reports whether any flag puts the request in the high tier.
func High(flags []string) bool {
	for _, f := range flags {
		if f != FlagIndirect && f != "" {
			return true
		}
	}
	return false
}

// Tier is "high" or "ordinary".
func Tier(flags []string) string {
	if High(flags) {
		return TierHigh
	}
	return TierOrdinary
}

var configPathRE = regexp.MustCompile(`^[A-Za-z0-9._/+-]{1,255}$`)

// ValidConfigPath: a helper, CA or state path that needs no quoting in any shell.
func ValidConfigPath(p string) bool {
	if !configPathRE.MatchString(p) || strings.HasPrefix(p, "-") {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return false
		}
	}
	return true
}
