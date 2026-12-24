package execspec

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Template limits and approvals (docs/EXEC.md §7).
const (
	MaxTemplates        = 64
	MaxParams           = 16
	MaxEnumValues       = 64
	MaxPrefixes         = 16
	MaxIntValue         = 1_000_000_000
	DefaultMaxPerHour   = 60
	MaxPerHourLimit     = 600
	HostTemplatesPerHr  = 120
	ApprovalAuto        = "auto"
	ApprovalTap         = "tap"
	MaxTemplateNoteSize = 200
)

var (
	templateNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	paramNameRE    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	hex32RE        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	userRE         = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	intRE          = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
	nameValueRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:+-]*$`)
)

// word is one template word: literal text, or literal prefix + {param} + literal suffix.
type word struct {
	prefix, param, suffix string
	has                   bool
}

// parseWord decodes {{ and }} and finds at most one {name}.
func parseWord(w string) (word, error) {
	var out word
	var cur strings.Builder
	for i := 0; i < len(w); i++ {
		c := w[i]
		switch {
		case c == '{' && i+1 < len(w) && w[i+1] == '{':
			cur.WriteByte('{')
			i++
		case c == '}' && i+1 < len(w) && w[i+1] == '}':
			cur.WriteByte('}')
			i++
		case c == '{':
			end := strings.IndexByte(w[i:], '}')
			if end < 0 || out.has {
				return out, errors.New("a word holds at most one {name}; write {{ and }} for literal braces")
			}
			name := w[i+1 : i+end]
			if !paramNameRE.MatchString(name) {
				return out, fmt.Errorf("invalid parameter name %q", name)
			}
			out.prefix, out.param, out.has = cur.String(), name, true
			cur.Reset()
			i += end
		case c == '}':
			return out, errors.New("a lone } (write }} for a literal brace)")
		default:
			cur.WriteByte(c)
		}
	}
	if out.has {
		out.suffix = cur.String()
	} else {
		out.prefix = cur.String()
	}
	return out, nil
}

// ValidParamValue checks a value against a parameter's type and constraints.
func ValidParamValue(p api.ExecParam, v string) bool {
	switch p.Type {
	case "enum":
		return slices.Contains(p.Values, v)
	case "int":
		if !intRE.MatchString(v) || p.Min == nil || p.Max == nil {
			return false
		}
		n, err := strconv.ParseInt(v, 10, 64)
		return err == nil && n >= *p.Min && n <= *p.Max
	case "name":
		return len(v) <= p.MaxLen && nameValueRE.MatchString(v)
	case "path":
		if !ValidAbsPath(v, p.MaxLen) || v == "/" {
			return false
		}
		for _, pre := range p.Prefixes {
			if strings.HasPrefix(v, pre) {
				return true
			}
		}
	}
	return false
}

func validParam(p api.ExecParam) error {
	if !paramNameRE.MatchString(p.Name) {
		return fmt.Errorf("parameter name %q: [a-z][a-z0-9_]*", p.Name)
	}
	bad := func(what string) error { return fmt.Errorf("parameter %s: %s", p.Name, what) }
	switch p.Type {
	case "enum":
		if p.Min != nil || p.Max != nil || p.MaxLen != 0 || p.Prefixes != nil || len(p.Values) == 0 || len(p.Values) > MaxEnumValues {
			return bad("an enum has 1 to 64 values and nothing else")
		}
		for i, v := range p.Values {
			if v == "" || len(v) > MaxWordBytes || !ValidWord(v) || slices.Contains(p.Values[:i], v) {
				return bad("enum values are distinct, non-empty printable words")
			}
		}
	case "int":
		if p.Values != nil || p.MaxLen != 0 || p.Prefixes != nil || p.Min == nil || p.Max == nil || *p.Min < 0 || *p.Max > MaxIntValue || *p.Min > *p.Max {
			return bad("an int has min and max with 0 <= min <= max <= 1000000000, and nothing else")
		}
	case "name":
		if p.Values != nil || p.Min != nil || p.Max != nil || p.Prefixes != nil || p.MaxLen < 1 || p.MaxLen > 255 {
			return bad("a name has max_len 1-255 and nothing else")
		}
	case "path":
		if p.Values != nil || p.Min != nil || p.Max != nil || p.MaxLen < 2 || p.MaxLen > MaxCwdBytes || len(p.Prefixes) == 0 || len(p.Prefixes) > MaxPrefixes {
			return bad("a path has max_len 2-1024 and 1-16 prefixes, and nothing else")
		}
		for _, pre := range p.Prefixes {
			if !strings.HasSuffix(pre, "/") || pre != "/" && !ValidAbsPath(strings.TrimSuffix(pre, "/"), MaxCwdBytes) {
				return bad("each prefix is an absolute directory ending in /")
			}
		}
	default:
		return bad("type is enum, int, name or path")
	}
	// No value of any type can start with '-' (enum values may: they are literal).
	return nil
}

func sortedUnique(l []string) bool {
	return slices.IsSorted(l) && len(slices.Compact(slices.Clone(l))) == len(l)
}

// ValidateTemplate checks one template on its own (the broker also checks targets).
func ValidateTemplate(t api.ExecTemplate) error { return validateTemplate(t, true) }

// validateTemplate: with tier, an auto template whose words carry a flag is refused.
func validateTemplate(t api.ExecTemplate, tier bool) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("template %s: %s", t.Name, fmt.Sprintf(format, a...))
	}
	if !hex32RE.MatchString(t.ID) {
		return bad("id must be 32 lowercase hex digits")
	}
	if !templateNameRE.MatchString(t.Name) {
		return fmt.Errorf("template name %q: [a-z0-9][a-z0-9-]*, at most 64", t.Name)
	}
	if len(t.Targets) == 0 || !sortedUnique(t.Targets) {
		return bad("targets: one or more, sorted, distinct")
	}
	for _, id := range t.Targets {
		if !hex32RE.MatchString(id) {
			return bad("targets are set ids")
		}
	}
	if len(t.Users) == 0 || !sortedUnique(t.Users) {
		return bad("users: one or more, sorted, distinct")
	}
	for _, u := range t.Users {
		if !userRE.MatchString(u) || u == "root" {
			return bad("users are login names, never root")
		}
	}
	if len(t.Argv) == 0 || len(t.Argv) > MaxWords {
		return bad("argv: 1 to %d words", MaxWords)
	}
	if len(t.Params) > MaxParams || !slices.IsSortedFunc(t.Params, func(a, b api.ExecParam) int { return strings.Compare(a.Name, b.Name) }) {
		return bad("params: at most %d, sorted by name", MaxParams)
	}
	used := map[string]int{}
	for i, w := range t.Argv {
		if len(w) > MaxWordBytes || !ValidWord(w) {
			return bad("argv[%d] is not a printable word", i)
		}
		pw, err := parseWord(w)
		if err != nil {
			return bad("argv[%d]: %v", i, err)
		}
		if pw.has {
			if i == 0 {
				return bad("argv[0] cannot hold a parameter")
			}
			used[pw.param]++
		}
	}
	a0, _ := parseWord(t.Argv[0])
	if a0.prefix == "" || strings.HasPrefix(a0.prefix, "-") {
		return bad("argv[0] is a program name, not starting with '-'")
	}
	if t.Approval != ApprovalAuto && t.Approval != ApprovalTap {
		return bad("approval is auto or tap")
	}
	if tier && t.Approval == ApprovalAuto && slices.ContainsFunc(templateVariants(t), func(argv []string) bool { return High(Flags("", false, argv, nil, false)) }) {
		return bad("a command that runs a shell, an interpreter, a privilege tool or another program (with any of its enum values), or that names one after a program aqmas does not know, can only be a tap template")
	}
	for i, p := range t.Params {
		if err := validParam(p); err != nil {
			return bad("%v", err)
		}
		if i > 0 && t.Params[i-1].Name == p.Name {
			return bad("parameter %s twice", p.Name)
		}
		if used[p.Name] != 1 {
			return bad("parameter %s must appear in exactly one word", p.Name)
		}
		delete(used, p.Name)
	}
	if len(used) != 0 {
		return bad("a {name} in argv has no parameter")
	}
	if t.Cwd != "" && !ValidAbsPath(t.Cwd, MaxCwdBytes) {
		return bad("cwd is empty or an absolute path")
	}
	if t.MaxPerHour < 1 || t.MaxPerHour > MaxPerHourLimit {
		return bad("max_per_hour is 1 to %d", MaxPerHourLimit)
	}
	if len(t.Note) > MaxTemplateNoteSize || !ValidWord(t.Note) {
		return bad("note: at most %d bytes of printable text", MaxTemplateNoteSize)
	}
	return nil
}

// templateVariants are the argvs a template can produce that are known in advance: every
// placeholder empty, and, for each enum parameter, the same with each of its values. (Values
// of other types are classified per request: a request in the high tier never matches.)
func templateVariants(t api.ExecTemplate) [][]string {
	base := make([]string, len(t.Argv))
	words := make([]word, len(t.Argv))
	for i, w := range t.Argv {
		pw, err := parseWord(w)
		if err != nil {
			return nil
		}
		words[i] = pw
		base[i] = pw.prefix + pw.suffix
	}
	out := [][]string{base}
	for i, pw := range words {
		if !pw.has {
			continue
		}
		if j := slices.IndexFunc(t.Params, func(p api.ExecParam) bool { return p.Name == pw.param }); j >= 0 {
			for _, v := range t.Params[j].Values {
				a := slices.Clone(base)
				a[i] = pw.prefix + v + pw.suffix
				out = append(out, a)
			}
		}
	}
	return out
}

// ValidateTemplates checks a whole list: each template, at most 64, sorted by id, distinct
// names.
func ValidateTemplates(l []api.ExecTemplate) error { return validateTemplates(l, true) }

// ValidateStoredTemplates checks the list a signed change replaces: everything
// ValidateTemplates checks except that an auto template's words carry no flag. The lists the
// flags come from grow between versions, and a template stored under older lists must not
// make the list impossible to change. Such a template approves nothing the lists flag now (a
// flagged request never reaches template matching), and the new list of every change is
// checked in full, so the next change has to make it a tap template or remove it.
func ValidateStoredTemplates(l []api.ExecTemplate) error { return validateTemplates(l, false) }

func validateTemplates(l []api.ExecTemplate, tier bool) error {
	if len(l) > MaxTemplates {
		return fmt.Errorf("at most %d templates", MaxTemplates)
	}
	names := map[string]bool{}
	for i, t := range l {
		if err := validateTemplate(t, tier); err != nil {
			return err
		}
		if i > 0 && l[i-1].ID >= t.ID {
			return errors.New("templates are sorted by id, ids distinct")
		}
		if names[t.Name] {
			return fmt.Errorf("two templates are called %s", t.Name)
		}
		names[t.Name] = true
	}
	return nil
}

// MatchWords reports whether argv fits the template's words and parameters.
func MatchWords(t api.ExecTemplate, argv []string) bool {
	if len(argv) != len(t.Argv) {
		return false
	}
	for i, tw := range t.Argv {
		pw, err := parseWord(tw)
		if err != nil {
			return false
		}
		w := argv[i]
		if !pw.has {
			if w != pw.prefix {
				return false
			}
			continue
		}
		if len(w) < len(pw.prefix)+len(pw.suffix) || !strings.HasPrefix(w, pw.prefix) || !strings.HasSuffix(w, pw.suffix) {
			return false
		}
		v := w[len(pw.prefix) : len(w)-len(pw.suffix)]
		i := slices.IndexFunc(t.Params, func(p api.ExecParam) bool { return p.Name == pw.param })
		if i < 0 || v == "" || !ValidParamValue(t.Params[i], v) {
			return false
		}
	}
	return true
}

// Match reports whether a template covers a request for (targetSet, user, spec). A request
// with env or stdin never matches.
func Match(t api.ExecTemplate, targetSet, user string, s Spec) bool {
	return len(s.Env) == 0 && len(s.Stdin) == 0 && s.Cwd == t.Cwd &&
		slices.Contains(t.Targets, targetSet) && slices.Contains(t.Users, user) && MatchWords(t, s.Argv)
}

// Program is a template's argv[0] (for display and flags).
func Program(t api.ExecTemplate) string {
	if len(t.Argv) == 0 {
		return ""
	}
	return path.Base(t.Argv[0])
}
