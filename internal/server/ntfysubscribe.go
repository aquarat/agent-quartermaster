package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The address phones subscribe at (decision 261202-142518-01, docs/NOTIFICATIONS.md "Phones
// subscribe at"): an optional owner setting beside the topic URL the broker publishes to.
// A broker often publishes to its own ntfy server over the LAN, which a phone away from home
// cannot reach; the page then tells phones the public name of the same server instead. The
// broker keeps publishing to its topic URL. The address is not secret, but it decides where
// the owner types the topic name, so a change takes an owner passkey tap (a v3 review, like
// the ntfy reveal), is audited and is announced on ntfy and to every browser.

// ntfySubscribeAction is the signed action and the challenge record's object ID.
const ntfySubscribeAction = "ntfy-subscribe-at"

// maxSubscribeAddress bounds the address (the table checks it too).
const maxSubscribeAddress = 256

var (
	subscribeHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	subscribePathRE = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	subscribePortRE = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// normalSubscribeAddress is the one check of the address phones subscribe at: an http(s)
// ntfy server base URL (an origin and an optional path prefix) in printable ASCII, without
// credentials, query or fragment, written in its normal form: scheme and host in lower case,
// no default port, no trailing slash. "" is "not set". web/src/notifications.ts
// subscribeAddress mirrors it for immediate feedback; this is the rule. Hosts a browser would
// read as another host are refused, so that the signed text and the page's links name the
// same server: a numeric host that is not a dotted IPv4 address (0x7f.1, 2130706433; a
// browser reads both as 127.0.0.1) and an IPv4-mapped IPv6 address (a browser writes
// [::ffff:1.2.3.4] as [::ffff:102:304]).
func normalSubscribeAddress(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	bad := func(why string) (string, error) { return "", errBad("the address phones subscribe at " + why) }
	if len(raw) > maxSubscribeAddress {
		return bad(fmt.Sprintf("is at most %d characters", maxSubscribeAddress))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return bad("is printable ASCII without spaces (write an international domain name in its xn-- form)")
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return bad("is a server address: no query (such as auth=) and no fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return bad("is not a URL such as https://ntfy.example.com")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return bad("starts with https:// (or http://)")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return bad("carries no user name or password: add the user in the ntfy app (Settings → Users)")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(u.Host, "[") {
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Zone() != "" {
			return bad("has an invalid IPv6 address")
		}
		if a.Is4In6() {
			return bad("has an IPv4-mapped IPv6 address: write the IPv4 address itself")
		}
		host = "[" + a.String() + "]"
	} else if !subscribeHostRE.MatchString(host) {
		return bad("has an invalid host name")
	} else if numericHost(host) {
		// A browser reads a host that ends in a number as an IPv4 address in any of its
		// forms; only the dotted decimal one is written the same everywhere.
		if a, err := netip.ParseAddr(host); err != nil || !a.Is4() {
			return bad("has a numeric host that is not a dotted IPv4 address such as 192.0.2.7")
		}
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if !subscribePortRE.MatchString(p) || err != nil || n > 65535 {
			return bad("has an invalid port")
		}
		if !(scheme == "https" && n == 443 || scheme == "http" && n == 80) {
			host += ":" + p
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return bad("has an empty port")
	}
	if u.RawPath != "" {
		return bad("has a path prefix of letters, digits and . _ ~ - only")
	}
	path := strings.TrimRight(u.Path, "/")
	if path != "" {
		for _, seg := range strings.Split(path[1:], "/") {
			if !subscribePathRE.MatchString(seg) || seg == "." || seg == ".." {
				return bad("has a path prefix of letters, digits and . _ ~ - only")
			}
		}
	}
	return scheme + "://" + host + path, nil
}

// numericHost reports whether a browser (the WHATWG URL parser) would read host as an IPv4
// address: its last label is all digits, or starts with 0x.
func numericHost(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.HasPrefix(last, "0x") {
		return true
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

// ntfyReviewText is a v3 review of the notifications object: the installation and epoch on a
// sealed broker, then the action's own fields.
func (s *Server) ntfyReviewText(action string, fields map[string]any) (string, error) {
	m := map[string]any{"v": 3, "object": "notifications", "action": action, "id": "ntfy", "issued_at": s.now().UTC().Format(time.RFC3339), "nonce": canon.NewNonce()}
	if s.seal != nil {
		m = s.reviewFields("notifications", action, "ntfy")
	}
	for k, v := range fields {
		m[k] = v
	}
	return reviewJSON(m)
}

// ntfySubscribeBegin is POST /api/ui/notifications/ntfy/subscribe-at/challenge {old, new,
// revision}: old and revision are what the page shows (409 when the broker has another), new
// is in normal form (400 otherwise, naming it). The signed text names old, new and the
// revision the change makes.
func (s *Server) ntfySubscribeBegin(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.NtfySubscribeChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if s.store.Q().Scoped() {
		if err := s.configOwner(ctx, sess); err != nil {
			return nil, err
		}
	}
	norm, err := normalSubscribeAddress(in.New)
	if err != nil {
		return nil, err
	}
	if norm != in.New {
		return nil, errBad("write the address phones subscribe at as " + norm)
	}
	cur, rev, err := s.store.Q().NtfySubscribe(ctx)
	if err != nil {
		return nil, err
	}
	if in.Old != cur || in.Revision != rev {
		return nil, errConflict("the address phones subscribe at changed since this page loaded it: reload and try again")
	}
	if in.New == cur {
		return nil, errBad("nothing changes")
	}
	if in.New != "" && s.notify.Topic() == "" {
		return nil, errConflict("no ntfy topic is configured (docs/NOTIFICATIONS.md)")
	}
	text, err := s.ntfyReviewText(ntfySubscribeAction, map[string]any{"old": cur, "new": in.New, "revision": rev + 1})
	if err != nil {
		return nil, err
	}
	return s.beginReview(ctx, sess, "notifications", ntfySubscribeAction, text, nil)
}

// ntfySubscribeFinish is POST /api/ui/notifications/ntfy/subscribe-at/finish: after the tap,
// the signed change is applied over exactly the address and revision it names (409
// otherwise), audited, and announced on ntfy and to every browser.
func (s *Server) ntfySubscribeFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, err := s.takeNtfyTap(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	var m struct {
		Object, Action, Old, New, Nonce string
		Revision                        int
	}
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != "notifications" || m.Action != ntfySubscribeAction || c.ObjectID != ntfySubscribeAction || m.Revision < 1 {
		return nil, errBad("invalid change of the address phones subscribe at")
	}
	if norm, err := normalSubscribeAddress(m.New); err != nil || norm != m.New {
		return nil, errBad("invalid change of the address phones subscribe at")
	}
	stale := errConflict("the address phones subscribe at changed since the review: reload and try again")
	err = s.store.Tx(ctx, func(q *store.Q) error {
		cur, rev, err := q.NtfySubscribe(ctx)
		if err != nil {
			return err
		}
		if cur != m.Old || rev+1 != m.Revision {
			return stale
		}
		if m.New != "" && s.notify.Topic() == "" {
			return errConflict("no ntfy topic is configured (docs/NOTIFICATIONS.md)")
		}
		if err := q.PutNtfySubscribe(ctx, m.Revision, m.New); err != nil {
			return conflictOr(err, stale.msg)
		}
		return q.Audit(ctx, s.now(), "owner", "ntfy_subscribe_at", "ntfy", fmt.Sprintf("old=%s new=%s revision=%d passkey=%d nonce=%s", addressWord(m.Old), addressWord(m.New), m.Revision, pk, m.Nonce))
	})
	if err != nil {
		return nil, err
	}
	// A tripwire: an address the owner did not set would have them type the topic name into
	// someone else's server.
	what := fmt.Sprintf("phones now subscribe to ntfy at %s (was %s)", m.New, addressWord(m.Old))
	if m.New == "" {
		what = fmt.Sprintf("the address phones subscribe at was cleared (was %s): phones subscribe at the server the broker publishes to", m.Old)
	}
	s.settingsNotice(fmt.Sprintf("aqmas: %s, changed on the approval page %s. If this was not you, clear it in Settings → Notifications, sign out everywhere (Settings), and do not type the topic name into that server.", what, s.whereFrom(r)), "")
	return api.NtfySubscribeChanged{SubscribeAt: m.New, Revision: m.Revision}, nil
}

// addressWord is an address for an audit row or a notice ("none" when not set).
func addressWord(a string) string {
	if a == "" {
		return "none"
	}
	return a
}
