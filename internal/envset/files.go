package envset

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// File entries (decision 261208-130000-01): a key of a set whose value is a file's exact
// bytes, under a file name. It is delivered only as a file (`--files`), never as an
// environment value.
const (
	// MaxFileBytes is the most one file entry holds.
	MaxFileBytes = 64 << 10
	// MaxSetBytes is the most a set holds: names, text values, file names and files.
	MaxSetBytes = 256 << 10
	// MaxUploadBody is the largest request body that carries a set's values (base64 files
	// and JSON around them).
	MaxUploadBody = 512 << 10
	fileMarker    = "\x00file"
)

var fileNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidFileName is a file name a file entry may be stored and written under: one path
// element, no leading dot or dash, at most 128 characters.
func ValidFileName(s string) bool { return fileNameRE.MatchString(s) && s != "." && s != ".." }

// IsFile reports whether the entry is a file.
func (e Entry) IsFile() bool { return e.File != "" }

type entryWire struct {
	Name  string  `json:"name"`
	Value *string `json:"value,omitempty"`
	File  string  `json:"file,omitempty"`
	Data  *string `json:"data,omitempty"`
}

// MarshalJSON writes a text entry as {"name","value"} (as before 0.19.0) and a file entry as
// {"name","file","data"} with the bytes in standard base64.
func (e Entry) MarshalJSON() ([]byte, error) {
	w := entryWire{Name: e.Name}
	if e.File != "" {
		d := base64.StdEncoding.EncodeToString([]byte(e.Value))
		w.File, w.Data = e.File, &d
	} else {
		v := e.Value
		w.Value = &v
	}
	return json.Marshal(w)
}

// UnmarshalJSON reads either form; a file entry must have its data in canonical base64 and
// no value, a text entry no data.
func (e *Entry) UnmarshalJSON(b []byte) error {
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return nil
	}
	var w entryWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*e = Entry{Name: w.Name, File: w.File}
	switch {
	case w.File == "" && w.Data == nil:
		if w.Value != nil {
			e.Value = *w.Value
		}
	case w.File != "" && w.Data != nil && w.Value == nil:
		p, err := base64.StdEncoding.Strict().DecodeString(*w.Data)
		if err != nil || base64.StdEncoding.EncodeToString(p) != *w.Data {
			return errors.New("envset: a file entry's data is not canonical base64")
		}
		e.Value = string(p)
	default:
		return errors.New("envset: an entry is either a value or a file with data")
	}
	return nil
}

// FileNames are the names of the file entries, sorted.
func FileNames(entries []Entry) []string {
	var out []string
	for _, e := range entries {
		if e.File != "" {
			out = append(out, e.Name)
		}
	}
	slices.Sort(out)
	return out
}

// CheckOnly checks a release's `only` list against the revision's names: sorted, distinct,
// at least one, each one of names. nil (no list) passes.
func CheckOnly(only, names []string) error {
	if only == nil {
		return nil
	}
	if len(only) == 0 || len(only) > 64 {
		return errors.New("only: name at least one key of the set")
	}
	for i, n := range only {
		if i > 0 && only[i-1] >= n {
			return errors.New("only: names must be sorted and distinct")
		}
		if !slices.Contains(names, n) {
			return errors.New("only: " + n + " is not a key of this revision of the set")
		}
	}
	return nil
}

// NormaliseOnly sorts and de-duplicates a list given on the command line ("A,B" or repeated).
func NormaliseOnly(parts []string) []string {
	var out []string
	for _, p := range parts {
		for _, n := range strings.Split(p, ",") {
			if n = strings.TrimSpace(n); n != "" {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Released is what a release delivers of names: all of them, or only those in only.
func Released(names, only []string) []string {
	if only == nil {
		return slices.Clone(names)
	}
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !slices.Contains(only, n) })
}
