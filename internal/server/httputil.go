package server

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/plaintext"
)

const maxBody = 64 << 10

type apiErr struct {
	status int
	code   string
	msg    string
}

func (e *apiErr) Error() string { return e.code + ": " + e.msg }

func errBad(msg string) *apiErr       { return &apiErr{http.StatusBadRequest, "bad_request", msg} }
func errUnauth(msg string) *apiErr    { return &apiErr{http.StatusUnauthorized, "unauthenticated", msg} }
func errForbidden(msg string) *apiErr { return &apiErr{http.StatusForbidden, "forbidden", msg} }
func errNotFound() *apiErr            { return &apiErr{http.StatusNotFound, "not_found", "not found"} }

// errNotAdmitted tells an authenticated host about its own state only: it is enrolled and
// holds no active admission to any organisation. The status stays 404 so that clients
// written before the code existed take the path they always took for "nothing here".
func errNotAdmitted() *apiErr {
	return &apiErr{http.StatusNotFound, api.ErrNotAdmitted, "this host is enrolled but not admitted to an organisation yet; the owner admits it under the organisation's Hosts"}
}
func errConflict(msg string) *apiErr { return &apiErr{http.StatusConflict, "conflict", msg} }
func errExpired(msg string) *apiErr  { return &apiErr{http.StatusGone, "expired", msg} }
func errInternal() *apiErr {
	return &apiErr{http.StatusInternalServerError, "internal", "internal error"}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiErr
	if !errors.As(err, &ae) {
		s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		ae = errInternal()
	}
	writeJSON(w, ae.status, api.Error{Code: ae.code, Message: ae.msg})
}

// decode reads a JSON body of at most maxBody bytes into v.
func decode(r *http.Request, v any) error { return decodeN(r, v, maxBody) }

// decodeN reads a JSON body of at most limit bytes into v: envset.MaxUploadBody for the
// routes that carry a set's values (files among them, decision 261208-130000-01).
func decodeN(r *http.Request, v any, limit int64) error {
	body := http.MaxBytesReader(nil, r.Body, limit)
	b, err := io.ReadAll(body)
	if err != nil {
		return errBad("body too large or unreadable")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errBad("invalid JSON body")
	}
	return nil
}

// peerIP returns the TCP peer address (never a forwarded header).
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return host
}

// hasControl reports whether s holds a character plain text may not hold (internal/plaintext:
// control, format and invisible characters, the direction controls among them). With
// allowNewline, line feeds and tabs pass.
func hasControl(s string, allowNewline bool) bool {
	_, _, bad := plaintext.Find(s, allowNewline)
	return bad
}

// textProblem names the first character of s that hasControl refuses and where it is, in words
// an agent can act on ("" when s holds none).
func textProblem(s string, allowNewline bool) string { return plaintext.Problem(s, allowNewline) }

// textNote ends the message of a refusal of text a host sent: when hasControl is why, it adds
// textProblem, so that the agent can send the text again without the character ("" when the
// text holds none and the refusal has another cause).
func textNote(s string, allowNewline bool) string {
	if p := textProblem(s, allowNewline); p != "" {
		return "; " + p
	}
	return ""
}

// auditLine is text a requester wrote (a path, a name, an upstream's words about them) as it
// goes into an audit row: on one line, with every character plain text may not hold written as
// ⟨U+XXXX⟩. The call was made or refused before the row is written, so nothing can be refused
// here; the row says what was sent.
func auditLine(s string) string { return plaintext.Line(s) }

func sanitizeLine(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if plaintext.Hidden(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}
