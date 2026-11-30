package maint

import (
	"regexp"
	"strconv"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

var vettingHeader = regexp.MustCompile(`(?m)^[ \t]*\[vetting\][ \t]*(#[^\n]*)?\n`)

// removeVetting deletes the [vetting] table; the rest of the file is untouched.
func removeVetting(raw []byte) ([]byte, error) {
	old, err := config.Parse(raw)
	if err != nil {
		return nil, errConfigShape
	}
	s := ensureNewline(raw)
	loc := vettingHeader.FindAllStringIndex(s, -1)
	switch {
	case len(loc) == 0 && old.Vetting == (config.Vetting{}):
		return raw, nil
	case len(loc) != 1:
		return nil, errConfigShape
	}
	end := len(s)
	if next := tableHeader.FindStringIndex(s[loc[0][1]:]); next != nil {
		end = loc[0][1] + next[0]
	}
	s = s[:loc[0][0]] + s[end:]
	return checked(old, []byte(s), func(c *config.Config) { c.Vetting = config.Vetting{} })
}

// setVetting points the broker at the vetting socket: the old configuration plus exactly the
// [vetting] table (replacing an earlier one). [vetting] is not part of the configuration
// fingerprint, so the change needs no review.
func setVetting(raw []byte, socket string) ([]byte, error) {
	old, err := config.Parse(raw)
	if err != nil {
		return nil, errConfigShape
	}
	if old.Vetting.Socket == socket {
		return raw, nil
	}
	base, err := removeVetting(raw)
	if err != nil {
		return nil, err
	}
	out := ensureNewline(base) + "\n[vetting]\nsocket = " + strconv.Quote(socket) + "\n"
	return checked(old, []byte(out), func(c *config.Config) { c.Vetting = config.Vetting{Socket: socket} })
}
