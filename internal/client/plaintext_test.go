package client

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// What the CLI prints of somebody else's text holds no control, format or invisible character
// (internal/plaintext): each is a "?". Text of any broker version is still printed.
func TestSanitizeCoversFormatCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"restart nginx \u200f on web-1":                               "restart nginx ? on web-1",
		"a\u200eb\u061cc\u200bd\u200ce":                               "a?b?c?d?e",
		"\U0001f468\u200d\U0001f4bb":                                  "\U0001f468?\U0001f4bb",
		"a\ufeffb\u2060c\ufff9d":                                      "a?b?c?d",
		"ok\U000e0041\U000e007f":                                      "ok??",
		"\u26a0\ufe0f careful":                                        "\u26a0? careful",
		"a\u3164b\ue000c\u00add":                                      "a?b?c?d",
		"a\u009bb\u2028c\u202ed\u2066e\x7ff":                          "a?b?c?d?e?f",
		"tab\there":                                                   "tab here",
		"caf\u00e9 \u65e5\u672c\u8a9e \U0001f680 a\u00a0b cafe\u0301": "caf\u00e9 \u65e5\u672c\u8a9e \U0001f680 a\u00a0b cafe\u0301",
	} {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := sanitizeText("one\u200b\n\ttwo\U000e0041\r\nthree\ufe0f"); got != "one?\n\ttwo?\nthree?" {
		t.Errorf("sanitizeText = %q", got)
	}
}

// Every line logf prints is sanitised whole: a path, a name or a status the broker sent cannot
// move the cursor, start a line of its own or hide in the terminal.
func TestLogfSanitisesBrokerText(t *testing.T) {
	var buf bytes.Buffer
	e := &Env{Stderr: &buf}
	e.logf("matched %d set(s): %s", 2, strings.Join([]string{"acme/app/prod", "acme/app/x\x1b]0;title\x07\naqmas: approved\u202e\u200b"}, ", "))
	if got, want := buf.String(), "aqmas: matched 2 set(s): acme/app/prod, acme/app/x?]0;title??aqmas: approved??\n"; got != want {
		t.Errorf("logf wrote %q, want %q", got, want)
	}
	buf.Reset()
	e.logf("withheld by the broker: %v (%v)", []string{"A\u009b2J", "B"}, errors.New("status \u2028 odd"))
	if got, want := buf.String(), "aqmas: withheld by the broker: [A?2J B] (status ? odd)\n"; got != want {
		t.Errorf("logf wrote %q, want %q", got, want)
	}
	// An ordinary line is printed as it is, percent signs included.
	buf.Reset()
	e.logf("waiting for the owner: %s (%d%% of the window left)", "https://aqmas.example.com/#r=01ABC", 50)
	if got, want := buf.String(), "aqmas: waiting for the owner: https://aqmas.example.com/#r=01ABC (50% of the window left)\n"; got != want {
		t.Errorf("logf wrote %q, want %q", got, want)
	}
}

// The broker's own words for a closed bucket are printed only when they are plain; anything
// else falls back to the CLI's line and the command goes on.
func TestLockedNoticePlainOnly(t *testing.T) {
	const generic = "waiting for the owner to reopen the credential's bucket"
	const own = "waiting for the owner to reopen the bucket of acme/app/prod"
	if got := lockedNotice(&APIError{HTTPStatus: 423, Code: "locked", Message: own}); got != own {
		t.Errorf("plain: %q", got)
	}
	for _, m := range []string{own + "\u009b2J", own + "\u202e", own + "\u200b", own + "\U000e0041", own + "\x1b[2J", own + "\nnext"} {
		if got := lockedNotice(&APIError{HTTPStatus: 423, Code: "locked", Message: m}); got != generic {
			t.Errorf("%q printed as %q", m, got)
		}
	}
}

// What the CLI reports about its own machine is sent as plain text: a working directory or a
// session ID with an invisible character does not make every request from there fail.
func TestRequesterIsPlain(t *testing.T) {
	e := &Env{User: "ali\u200bce", PID: 7,
		Getenv: func(k string) string {
			if k == "AQMAS_SESSION_ID" {
				return "session\x1b[2J"
			}
			return ""
		},
		Getwd: func() (string, error) { return "/srv/app \u26a0\ufe0f/caf\u00e9\nx\xff", nil },
	}
	r := e.Requester()
	if r.User != "ali⟨U+200B⟩ce" || r.SessionID != "session⟨U+001B⟩[2J" || r.CWD != "/srv/app \u26a0⟨U+FE0F⟩/caf\u00e9⟨U+000A⟩x\ufffd" {
		t.Errorf("requester %+v", r)
	}
	e.User, e.Getwd = "alice", func() (string, error) { return "/srv/app/caf\u00e9 \u65e5\u672c", nil }
	if r := e.Requester(); r.User != "alice" || r.CWD != "/srv/app/caf\u00e9 \u65e5\u672c" {
		t.Errorf("a plain requester changed: %+v", r)
	}
}

// A --why with a character the broker would refuse is refused before the request is made, in
// the same words.
func TestWhyNamesTheCharacter(t *testing.T) {
	e := &Env{StdinIsTTY: false}
	for why, want := range map[string]string{
		"restart nginx \u200f on web-1":  "character 15 is U+200F (right-to-left mark)",
		"a\u200bb":                       "character 2 is U+200B (zero width space)",
		"fix \U0001f468\u200d\U0001f4bb": "character 6 is U+200D (zero width joiner, part of some emoji)",
		"\u26a0\ufe0f rotate":            "character 2 is U+FE0F (variation selector, part of some emoji)",
		"read logs\U000e0041":            "character 10 is U+E0041 (tag character)",
		"two\nlines":                     "character 4 is U+000A (line feed)",
		"a\ufff9b":                       "character 2 is U+FFF9 (format character)",
	} {
		for name, check := range map[string]func(string) (string, error){
			"Env.checkWhy": e.checkWhy,
			"execWhy":      execWhy,
			"checkWhy":     checkWhy,
		} {
			_, err := check(why)
			var ue *UsageError
			if !errors.As(err, &ue) || !strings.HasPrefix(ue.Msg, "--why must be plain single-line text") || !strings.Contains(ue.Msg, want) {
				t.Errorf("%s(%q): %v, want %q", name, why, err, want)
			}
		}
	}
	for _, why := range []string{"deploy the staging site", "caf\u00e9 \u65e5\u672c\u8a9e \U0001f680", "a\u00a0b"} {
		if got, err := e.checkWhy(why); err != nil || got != why {
			t.Errorf("checkWhy(%q): %q %v", why, got, err)
		}
		if got, err := execWhy(why); err != nil || got != why {
			t.Errorf("execWhy(%q): %q %v", why, got, err)
		}
	}
}
