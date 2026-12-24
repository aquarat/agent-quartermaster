package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/server/webpush"
)

// Alerts for waiting requests (docs/NOTIFICATIONS.md): every new pending item goes through
// announce, which publishes the ntfy notice it always had and schedules a Web Push to every
// subscribed browser. A push is a snapshot of everything waiting (the count and the newest
// few), so a notification never under-counts after the browser was offline or the owner
// swiped one away. Pushes are coalesced, sent in the background with short timeouts and never
// hold up the request that caused them.

// Web Push tunables.
const (
	MaxPushSubscriptions = 10
	pushWindow           = 500 * time.Millisecond // gather a burst into one push
	pushGap              = 10 * time.Second       // at most one push per gap
	pushTimeout          = 5 * time.Second        // per push service request
	pushTestEvery        = 5 * time.Second        // one push test and one ntfy test per this
	pushListed           = 4                      // items a push names; the count covers all
	pushTopic            = "aqmas-pending"        // RFC 8030 Topic: a newer snapshot replaces an undelivered one
	// Adding or removing browsers (each announced on ntfy and to the other browsers) is
	// limited so that a stolen session cannot flood ntfy, whose rate limit the synchronous
	// root-on-the-bastion alert shares.
	subChangesMax    = 5
	subChangesWindow = 10 * time.Minute
)

// Pending kinds, as the push payload names them (web/src/pushPayload.ts KINDS has the same
// words).
const (
	pkSSH         = "ssh"
	pkSSHUnbound  = "ssh-unbound" // an SSH target with source_address = false
	pkCloudflare  = "cloudflare"
	pkBastion     = "bastion-inspect"
	pkBastionRoot = "bastion-root"
	pkSetup       = "setup"
	pkEnrollment  = "enrollment"
	pkEnvRelease  = "env-release"
	pkEnvProposal = "env-proposal"
	pkSign        = "sign"
	pkSSHKey      = "ssh-key"
	pkSSHHandout  = "ssh-handout"
	pkExec        = "exec"          // a command-bound exec request (docs/EXEC.md)
	pkGitHub      = "github"        // a GitHub proxy grant request (docs/GITHUB.md)
	pkForgejo     = "forgejo"       // a Forgejo grant request (docs/FORGEJO.md)
	pkForgejoIss  = "forgejo-issue" // an issue to file with its exact text
	pkLinear      = "linear"        // a Linear grant request (docs/LINEAR.md)
	pkOrgRequest  = "org-request"
	pkTargetProp  = "target-proposal"    // an SSH target proposal (targetproposals.go)
	pkItemDelete  = "item-delete"        // a request to delete a whole Vault item (itemdelete.go)
	pkWLPrincipal = "workload-principal" // a launcher or resource principal (workload.go)
	pkWLGrant     = "workload-grant"     // a grant for one workload (workload.go)
	pkTreeRead    = "tree-read"          // reading a branch of aqmas's own data (tree.go)
	pkTreeWrite   = "tree-write"         // a batch of writes to aqmas's settings (tree.go)
)

var pendingWords = map[string]string{
	pkSSH: "SSH access", pkCloudflare: "Cloudflare access", pkBastion: "bastion logs (inspect)", pkBastionRoot: "ROOT on the bastion",
	pkSetup: "a maintenance task", pkEnrollment: "to enrol", pkEnvRelease: "env values", pkEnvProposal: "to store env values",
	pkSign: "signatures", pkSSHKey: "SSH logins with a key", pkSSHHandout: "a PRIVATE SSH key hand-out",
	pkExec: "to run a command", pkGitHub: "GitHub access", pkForgejo: "Forgejo access", pkForgejoIss: "to file a Forgejo issue", pkLinear: "Linear access", pkSSHUnbound: "SSH access NOT bound to its address",
	pkOrgRequest: "to join or create an organisation", pkTargetProp: "to add an SSH target", pkItemDelete: "to DELETE a Vault item",
	pkWLPrincipal: "a workload launcher or resource", pkWLGrant: "a workload grant",
	pkTreeRead: "to read aqmas's own data", pkTreeWrite: "to CHANGE aqmas settings",
}

func kindWords(k string) string {
	if w, ok := pendingWords[k]; ok {
		return w
	}
	return k
}

// notice is one new pending item: the ntfy notice as it has always read, and what the push
// says (host, kind, the card's id; never a reason, a path or a value).
type notice struct {
	Title, Text, URL string // ntfy
	ID, Host, Kind   string // the item (the push itself reports the snapshot)
}

// announce tells the owner about a new pending item on every configured channel. Call it
// after the item's transaction has committed.
func (s *Server) announce(n notice) {
	s.wakeApple()
	s.notify.Send(n.Title, n.Text, n.URL)
	s.push.kick(s.flushPush)
}

type pushItem struct {
	ID   string `json:"id"`
	Ref  string `json:"ref"`
	Host string `json:"host"`
	Kind string `json:"kind"`
}

type pushState struct {
	sender *webpush.Sender
	window time.Duration
	gap    time.Duration

	mu      sync.Mutex
	timer   *time.Timer
	last    time.Time
	closed  bool
	tested  map[string]time.Time
	changes []time.Time // recent subscription additions and removals
	// flushed is closed and replaced after every background flush (tests wait on it).
	flushed chan struct{}
}

// setupPush creates the table and loads (or creates, once) the VAPID key. It runs in the
// serving modes only: never in recovery, seal staging, migration or the personal cutover.
func (s *Server) setupPush(ctx context.Context) error {
	if err := s.store.InitPush(ctx); err != nil {
		return err
	}
	fresh, err := webpush.NewVAPIDKey()
	if err != nil {
		return err
	}
	raw, err := s.store.Q().SetMetaIfAbsent(ctx, store.MetaVAPIDKey, fresh)
	clear(fresh)
	if err != nil {
		return err
	}
	v, err := webpush.ParseVAPID(raw)
	if err != nil {
		return err
	}
	s.push = &pushState{
		sender:  &webpush.Sender{VAPID: v, Subject: s.cfg.PublicBaseURL, Client: webpush.Client(pushTimeout), Now: s.now},
		window:  pushWindow,
		gap:     pushGap,
		tested:  map[string]time.Time{},
		flushed: make(chan struct{}),
	}
	return nil
}

// kick schedules a snapshot push: after the window, and no sooner than gap after the last.
func (p *pushState) kick(flush func()) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.timer != nil {
		return
	}
	delay := p.window
	if wait := time.Until(p.last.Add(p.gap)); wait > delay {
		delay = wait
	}
	p.timer = time.AfterFunc(delay, flush)
}

func (p *pushState) stop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.mu.Unlock()
}

// flushPush sends the current snapshot of waiting items to every subscription.
func (s *Server) flushPush() {
	p := s.push
	p.mu.Lock()
	p.timer, p.last = nil, time.Now()
	closed := p.closed
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		close(p.flushed)
		p.flushed = make(chan struct{})
		p.mu.Unlock()
	}()
	if closed {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*pushTimeout)
	defer cancel()
	subs, err := s.store.Q().PushSubscriptions(ctx)
	if err != nil {
		s.log.Warn("push: cannot list subscriptions")
		return
	}
	if len(subs) == 0 {
		return
	}
	snap, err := s.store.Q().PendingSnapshot(ctx, s.now(), config.InspectUser, secs(s.cfg.TTL.PendingExpirySeconds), ProposalTTL)
	if err != nil {
		s.log.Warn("push: cannot list what is waiting")
		return
	}
	snap = s.asListed(snap)
	if len(snap) == 0 {
		return // decided before the push went out
	}
	s.deliverAll(ctx, subs, snapshotPayload(snap), "")
}

// asListed makes the snapshot count what the Approvals page lists (handleState): a Cloudflare
// request is left out while Cloudflare is held for a configuration review (the page cannot
// show or decide it; it expires), a maintenance task only counts while the bastion feature
// serves, workload proposals and grant requests only while workloads are served (the page
// shows them from /api/ui/workloads, empty otherwise), tree reads and write batches only while
// the tree is served (likewise from /api/ui/tree), and an SSH request for a target whose
// certificates are not bound to the requesting address (source_address = false) is named as
// such.
func (s *Server) asListed(snap []store.PendingNote) []store.PendingNote {
	cfHeld := s.cfHeldErr() != nil
	wlOn, treeOn := s.workloadsOn(), s.treeOn()
	out := snap[:0]
	for _, p := range snap {
		switch {
		case p.Kind == pkCloudflare && cfHeld, p.Kind == pkSetup && !s.bastionOn, (p.Kind == pkWLPrincipal || p.Kind == pkWLGrant) && !wlOn, (p.Kind == pkTreeRead || p.Kind == pkTreeWrite) && !treeOn:
			continue
		case p.Kind == pkSSH:
			if t, ok := s.knownTarget(p.Target); ok && t.Unbound() {
				p.Kind = pkSSHUnbound
			}
		}
		out = append(out, p)
	}
	return out
}

func (s *Server) deliverAll(ctx context.Context, subs []*store.PushSubscription, payload []byte, except string) {
	var wg sync.WaitGroup
	for _, sub := range subs {
		if sub.ID == except {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.deliver(ctx, sub, payload)
		}()
	}
	wg.Wait()
}

// deliver sends one push and records the outcome; a subscription its service no longer knows
// (404, 410) is removed, and the owner is told on the other channels.
func (s *Server) deliver(ctx context.Context, sub *store.PushSubscription, payload []byte) webpush.Result {
	sctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	res := s.push.sender.Send(sctx, webpush.Subscription{Endpoint: sub.Endpoint, P256DH: sub.P256DH, Auth: sub.Auth},
		webpush.Message{Payload: payload, TTL: secs(s.cfg.TTL.PendingExpirySeconds), Topic: pushTopic, Urgency: "high"})
	now := s.now()
	// A fresh context: the push may have used up the caller's.
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	if res.Gone {
		err := s.store.Tx(dctx, func(q *store.Q) error {
			if err := q.DeletePushSubscription(dctx, sub.ID); err != nil {
				return err
			}
			return q.Audit(dctx, now, "system", "push_expired", "push:"+sub.ID, fmt.Sprintf("label=%s service=%s status=%d", sub.Label, webpush.Service(sub.Endpoint), res.Status))
		})
		switch {
		case err == nil:
			s.settingsNotice(fmt.Sprintf("aqmas: %q stopped receiving notifications: its push service no longer knows it (HTTP %d) [id %s]. Enable it again on that browser.", sub.Label, res.Status, ref(sub.ID)), sub.ID)
		case !errors.Is(err, store.ErrConflict):
			s.log.Warn("push: cannot drop an expired subscription")
		}
		return res
	}
	errText := ""
	if !res.OK() {
		errText = "failed"
		if res.Err != nil {
			errText = sanitizeLine(res.Err.Error(), 80)
		}
		s.log.Warn("push delivery failed", "subscription", sub.ID, "service", webpush.Service(sub.Endpoint), "error", errText)
	}
	if err := s.store.Q().PushResult(dctx, sub.ID, now, errText); err != nil {
		s.log.Warn("push: cannot record a delivery result")
	}
	return res
}

// settingsNotice tells the owner about a change to the notification channels themselves: on
// ntfy and, in the background, to every browser but except. It is not a pending item.
func (s *Server) settingsNotice(text, except string) {
	s.ownerNotice("aqmas: notifications", text, "/#/settings", except)
}

// ownerNotice is a notice about a change the owner made (or should know someone made): on
// ntfy and, in the background, to every browser but except. title "aqmas: X" is pushed to
// browsers as "aqmas: X changed".
func (s *Server) ownerNotice(title, text, path, except string) {
	s.notify.Send(title, text, s.cfg.PublicBaseURL+path)
	if s.push == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{"v": 1, "title": title + " changed", "body": cleanLine(text, 300), "url": path, "items": []any{}, "notice": true})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*pushTimeout)
		defer cancel()
		subs, err := s.store.Q().PushSubscriptions(ctx)
		if err != nil {
			return
		}
		s.deliverAll(ctx, subs, b, except)
	}()
}

// snapshotPayload is what the service worker receives: the count of everything waiting and
// the newest few items. Short: no reason text, no path, no value.
func snapshotPayload(snap []store.PendingNote) []byte {
	n := len(snap)
	var items []pushItem
	for i, it := range snap {
		if i == pushListed {
			break
		}
		items = append(items, pushItem{ID: it.ID, Ref: ref(it.ID), Host: cleanHost(it.Host), Kind: it.Kind})
	}
	p := struct {
		V     int        `json:"v"`
		Title string     `json:"title"`
		Body  string     `json:"body"`
		URL   string     `json:"url"`
		Total int        `json:"total"`
		Items []pushItem `json:"items"`
		Test  bool       `json:"test"`
	}{V: 1, Title: fmt.Sprintf("aqmas: %d requests waiting", n), URL: "/", Total: n, Items: items}
	if n == 1 {
		it := items[0]
		p.Title = "aqmas: 1 request waiting"
		p.Body = it.Host + ": " + kindWords(it.Kind) + " · Ref " + it.Ref
		if validCardID(it.ID) {
			p.URL = "/#r=" + it.ID
		}
	} else {
		var parts []string
		for _, it := range items {
			parts = append(parts, it.Host+": "+kindWords(it.Kind))
		}
		p.Body = strings.Join(parts, "; ")
		if n > len(items) {
			p.Body += "; …"
		}
	}
	b, _ := json.Marshal(p) // at most pushListed items with capped host names: well under 3 KB
	return b
}

func testPayload() []byte {
	b, _ := json.Marshal(map[string]any{"v": 1, "title": "aqmas: test notification", "body": "Notifications from aqmas reach this browser.", "url": "/#/settings", "items": []any{}, "test": true})
	return b
}

func validCardID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// cleanLine keeps text printable and short.
func cleanLine(h string, max int) string {
	h = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, h)
	if utf8.RuneCountInString(h) > max {
		h = string([]rune(h)[:max]) + "…"
	}
	return h
}

// cleanHost keeps a host name (agent-chosen for enrolments) short and printable.
func cleanHost(h string) string {
	if h = cleanLine(h, 64); h == "" {
		h = "a host"
	}
	return h
}

// whereFrom names the client of an owner request as the broker sees it, for tripwire notices:
// behind Cloudflare, the address and country Cloudflare reports (the client cannot set them);
// otherwise the TCP peer. Plus the time, in UTC.
func (s *Server) whereFrom(r *http.Request) string {
	return "from " + s.clientPlace(r) + " at " + s.now().UTC().Format("2006-01-02 15:04 UTC")
}

// clientPlace is whereFrom without the time: the address, and the country when Cloudflare
// reports one ("203.0.113.7 (GB)").
func (s *Server) clientPlace(r *http.Request) string {
	ip := peerIP(r)
	if v := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")); net.ParseIP(v) != nil {
		ip = v
	}
	if c := r.Header.Get("Cf-Ipcountry"); len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
		ip += " (" + c + ")"
	}
	return ip
}

// changeAllowed applies the limit on subscription additions and removals.
func (p *pushState) changeAllowed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	kept := p.changes[:0]
	for _, t := range p.changes {
		if now.Sub(t) < subChangesWindow {
			kept = append(kept, t)
		}
	}
	p.changes = kept
	if len(p.changes) >= subChangesMax {
		return false
	}
	p.changes = append(p.changes, now)
	return true
}

func errTooManyChanges() *apiErr {
	return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("at most %d browsers can be added or removed per %d minutes: wait a little", subChangesMax, int(subChangesWindow/time.Minute))}
}

// ---- owner web API ----

func (s *Server) notificationRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/notifications", s.requireSession(s.handleNotifications))
	m.Handle("POST /api/ui/notifications/ntfy/test", s.requireSession(s.handleNtfyTest))
	for path, f := range map[string]capHandler{"reveal/challenge": s.ntfyRevealBegin, "reveal/finish": s.ntfyRevealFinish,
		"subscribe-at/challenge": s.ntfySubscribeBegin, "subscribe-at/finish": s.ntfySubscribeFinish} {
		m.Handle("POST /api/ui/notifications/ntfy/"+path, s.requireSession(func(w http.ResponseWriter, r *http.Request, sess string) {
			out, err := f(r.Context(), r, sess)
			if err != nil {
				s.writeErr(w, r, err)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, out)
		}))
	}
	m.Handle("POST /api/ui/notifications/push/subscribe", s.requireSession(s.handlePushSubscribe))
	m.Handle("POST /api/ui/notifications/push/{id}/remove", s.requireSession(s.handlePushRemove))
	m.Handle("POST /api/ui/notifications/push/{id}/test", s.requireSession(s.handlePushTest))
	m.Handle("POST /api/ui/notifications/apple/{id}/remove", s.requireSession(s.handleAppleRemove))
}

// ntfyView is the ntfy side of the view: the topic's host and where it is configured, and the
// address phones subscribe at (stored whether or not a topic is configured now).
func (s *Server) ntfyView(ctx context.Context) (api.NtfyView, error) {
	var v api.NtfyView
	var err error
	if v.SubscribeAt, v.SubscribeRevision, err = s.store.Q().NtfySubscribe(ctx); err != nil {
		return v, err
	}
	if s.notify.Topic() == "" {
		return v, nil
	}
	v.Configured, v.Source = true, "config"
	if s.sealServing() {
		v.Source = "database"
	}
	v.Host = s.ntfyHost()
	return v, nil
}

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request, _ string) {
	nv, err := s.ntfyView(r.Context())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	out := api.Notifications{Ntfy: nv, Push: api.PushView{MaxSubscriptions: MaxPushSubscriptions, Subscriptions: []api.PushSubscription{}}}
	if s.push != nil {
		subs, err := s.store.Q().PushSubscriptions(r.Context())
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		out.Push.Available, out.Push.VAPIDPublicKey = true, s.push.sender.VAPID.PublicKey()
		for _, p := range subs {
			out.Push.Subscriptions = append(out.Push.Subscriptions, api.PushSubscription{ID: p.ID, Label: p.Label, Service: webpush.Service(p.Endpoint),
				EndpointSHA256: sha256Hex([]byte(p.Endpoint)), CreatedAt: p.Created, LastSuccessAt: p.LastSuccess, LastFailureAt: p.LastFailure, LastError: p.LastError})
		}
	}
	if out.Apple, err = s.appleView(r.Context()); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func pushUnavailable() *apiErr {
	return &apiErr{http.StatusNotFound, "not_found", "Web Push is not available while the broker runs in this mode"}
}

// testAllowed rate-limits test sends per channel ("push" for every browser together, so that
// adding and removing browsers cannot get around it, and "ntfy").
func (s *Server) testAllowed(key string) bool {
	p := s.push
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if last, ok := p.tested[key]; ok && now.Sub(last) < pushTestEvery {
		return false
	}
	p.tested[key] = now
	return true
}

func errTestTooSoon() *apiErr {
	return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "one test every few seconds: wait a moment"}
}

func (s *Server) handleNtfyTest(w http.ResponseWriter, r *http.Request, _ string) {
	if s.notify.Topic() == "" {
		s.writeErr(w, r, errConflict("no ntfy topic is configured (docs/NOTIFICATIONS.md)"))
		return
	}
	if !s.testAllowed("ntfy") {
		s.writeErr(w, r, errTestTooSoon())
		return
	}
	err := s.notify.Deliver(r.Context(), "aqmas: test notification", "A test from the approval page: ntfy notices reach you.", s.cfg.PublicBaseURL+"/#/settings")
	outcome := "sent"
	if err != nil {
		outcome = "failed"
	}
	if aerr := s.store.Q().Audit(r.Context(), s.now(), "owner", "ntfy_test", "ntfy", outcome); aerr != nil {
		s.writeErr(w, r, aerr)
		return
	}
	if err != nil {
		s.writeErr(w, r, &apiErr{http.StatusBadGateway, "push_failed", "the ntfy server did not accept the test (check the topic URL and its access token)"})
		return
	}
	writeJSON(w, http.StatusOK, api.OK{OK: true})
}

// ---- the ntfy topic, shown after a passkey tap (decision 261201-234500-03) ----

// ntfyHost is the topic URL's host name exactly as the page shows it (ntfy.host) and as the
// reveal signs and checks it: one helper for all three, so a port, upper case or an IDN host
// reads the same everywhere ("" when no topic is configured).
func (s *Server) ntfyHost() string { return topicHost(s.notify.Topic()) }

// topicHost is the host name of one topic URL value ("" for none): callers that read the
// topic once derive its host from that same value.
func topicHost(topic string) string {
	if topic != "" {
		if u, err := url.Parse(topic); err == nil {
			return u.Hostname()
		}
	}
	return ""
}

// ntfyRevealText is what the owner signs to see the topic URL: the v3 review fields
// (installation and epoch on a sealed broker) and the topic's host as the card shows it.
// The topic itself is bound by the challenge record, not by this text: the page could not
// check a hash of it, and the text is handed to the session before any tap (decision
// 261202-001254-01).
func (s *Server) ntfyRevealText(host string) (string, error) {
	return s.ntfyReviewText("ntfy-reveal", map[string]any{"host": host})
}

// ntfyRevealBegin is POST /api/ui/notifications/ntfy/reveal/challenge {"host"}: the host the
// page shows must still be the topic's.
func (s *Server) ntfyRevealBegin(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Host string `json:"host"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	// Before organisations, every session is the owner's and every passkey is one.
	if s.store.Q().Scoped() {
		if err := s.configOwner(ctx, sess); err != nil {
			return nil, err
		}
	}
	topic := s.notify.Topic()
	host := topicHost(topic)
	if topic == "" {
		return nil, errConflict("no ntfy topic is configured (docs/NOTIFICATIONS.md)")
	}
	if in.Host != host {
		return nil, errConflict("the ntfy topic changed since this page loaded it: reload and try again")
	}
	text, err := s.ntfyRevealText(host)
	if err != nil {
		return nil, err
	}
	// The challenge record (server side only) holds which topic this tap is for: a topic
	// changed on the same host before the finish (aqmasd notice-topic) is not shown.
	return s.beginReview(ctx, sess, "notifications", ntfyRevealObject(topic), text, nil)
}

// ntfyRevealObject is the challenge's object ID: the action and the SHA-256 of the topic URL.
// It stays in the broker's challenge row; no answer carries it.
func ntfyRevealObject(topic string) string {
	return "ntfy-reveal:" + sha256Hex([]byte(topic))
}

// ntfyRevealFinish is POST /api/ui/notifications/ntfy/reveal/finish: after the tap, the topic
// URL itself, to this session only (no-store). Audited and announced with the host only: the
// URL is never logged, audited or put in a notice.
func (s *Server) ntfyRevealFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, err := s.takeNtfyTap(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	var m struct{ Object, Action, Host string }
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != "notifications" || m.Action != "ntfy-reveal" {
		return nil, errBad("invalid ntfy reveal")
	}
	topic := s.notify.Topic() // read once: the host and the binding come from this value
	if topic == "" || m.Host != topicHost(topic) || c.ObjectID != ntfyRevealObject(topic) {
		return nil, errConflict("the ntfy topic changed since the review: reload and try again")
	}
	if err = s.store.Q().Audit(ctx, s.now(), "owner", "ntfy_reveal", "ntfy", fmt.Sprintf("host=%s passkey=%d", m.Host, pk)); err != nil {
		return nil, err
	}
	// A tripwire, like a browser added: whoever listens on the topic, and every enabled
	// browser, learns that it was shown, and where from.
	s.settingsNotice(fmt.Sprintf("aqmas: the ntfy topic was shown on the approval page, %s. If this was not you, choose a new topic (docs/NOTIFICATIONS.md) and sign out everywhere (Settings).", s.whereFrom(r)), "")
	return map[string]string{"topic_url": topic, "host": m.Host}, nil
}

// takeNtfyTap consumes a notifications challenge (the reveal, or a change of the address
// phones subscribe at; each finish checks its own action) and verifies the tap: takeReview
// where there are organisations (the signer must be the owner); before them, the passkey alone.
func (s *Server) takeNtfyTap(ctx context.Context, sess string, in api.DecideRequest) (*store.Challenge, int64, error) {
	if s.store.Q().Scoped() {
		c, pk, settle, err := s.takeReview(ctx, sess, "notifications", in)
		settle(false) // the tap opens nothing
		return c, pk, err
	}
	c, err := s.consume(ctx, in.ChallengeID, "action", s.now())
	if err != nil {
		return nil, 0, err
	}
	if c.SessionHash != sess || c.ObjectType != "notifications" {
		return nil, 0, errConflict("wrong ceremony")
	}
	if in.Open != nil {
		return nil, 0, errBad("this approval opens no bucket")
	}
	pk, err := s.verifyAssertion(ctx, sha256Bytes(c.Canonical), in.Assertion)
	return c, pk, err
}

func validLabel(l string) string {
	l = strings.TrimSpace(l)
	if l == "" || utf8.RuneCountInString(l) > 64 || hasControl(l, false) || !utf8.ValidString(l) {
		return ""
	}
	return l
}

// handlePushSubscribe adds a browser, or re-registers one: the same endpoint again (keys and
// label refreshed), or a new endpoint that names the browser's previous one in `replaces`
// (the browser rotated its subscription). Only the endpoint URL proves a re-registration, and
// the page never sees another browser's endpoint, so a stolen session cannot pass a new
// browser off as an old one. A re-registration is audited but not announced; a new browser is
// announced on ntfy and to the other browsers (decision 261130-120000-01).
func (s *Server) handlePushSubscribe(w http.ResponseWriter, r *http.Request, _ string) {
	if s.push == nil {
		s.writeErr(w, r, pushUnavailable())
		return
	}
	var in api.PushSubscribe
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	label := validLabel(in.Label)
	if label == "" {
		s.writeErr(w, r, errBad("label must be 1 to 64 printable characters"))
		return
	}
	if !s.push.sender.AllowPrivate {
		if err := webpush.CheckEndpoint(in.Endpoint); err != nil {
			s.writeErr(w, r, errBad(err.Error()))
			return
		}
	}
	if len(in.Replaces) > webpush.MaxEndpointLen {
		s.writeErr(w, r, errBad("replaces is not an endpoint"))
		return
	}
	key, secret, err := webpush.ParseKeys(in.Keys.P256DH, in.Keys.Auth)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	ctx, now := r.Context(), s.now()
	out := api.PushSubscribed{}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		service := "service=" + webpush.Service(in.Endpoint)
		// The previous endpoint of this browser, when it names one we know.
		var prev *store.PushSubscription
		if in.Replaces != "" && in.Replaces != in.Endpoint {
			p, err := q.PushSubscriptionByEndpoint(ctx, in.Replaces)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			prev = p
		}
		cur, err := q.PushSubscriptionByEndpoint(ctx, in.Endpoint)
		switch {
		case err == nil:
			out.ID = cur.ID
			if err := q.RefreshPushSubscription(ctx, cur.ID, key, secret, label); err != nil {
				return err
			}
			if prev != nil && prev.ID != cur.ID {
				if err := q.DeletePushSubscription(ctx, prev.ID); err != nil {
					return err
				}
			}
			return q.Audit(ctx, now, "owner", "push_resubscribe", "push:"+cur.ID, "label="+label+" "+service)
		case !errors.Is(err, store.ErrNotFound):
			return err
		case prev != nil:
			// The same browser under a new endpoint: it keeps its id and label.
			out.ID = prev.ID
			if err := q.ReplacePushEndpoint(ctx, prev.ID, in.Endpoint, key, secret); err != nil {
				return err
			}
			return q.Audit(ctx, now, "owner", "push_resubscribe", "push:"+prev.ID, "label="+prev.Label+" new endpoint "+service)
		}
		n, err := q.CountPushSubscriptions(ctx)
		if err != nil {
			return err
		}
		if n >= MaxPushSubscriptions {
			return errConflict(fmt.Sprintf("at most %d browsers can receive notifications: remove one first", MaxPushSubscriptions))
		}
		if !s.push.changeAllowed() {
			return errTooManyChanges()
		}
		out.ID, out.Created = ids.New(), true
		if err := q.InsertPushSubscription(ctx, &store.PushSubscription{ID: out.ID, Endpoint: in.Endpoint, P256DH: key, Auth: secret, Label: label, Created: now}); err != nil {
			return err
		}
		return q.Audit(ctx, now, "owner", "push_subscribe", "push:"+out.ID, "label="+label+" "+service)
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if out.Created {
		// A tripwire, like "passkey added": a browser the owner did not add shows up on ntfy
		// and on the browsers already enabled, with where it was added from.
		s.settingsNotice(fmt.Sprintf("aqmas: notifications enabled on a new browser, %q, %s [id %s]. If this was not you, remove it in Settings → Notifications and sign out everywhere (Settings).", label, s.whereFrom(r), ref(out.ID)), out.ID)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePushRemove(w http.ResponseWriter, r *http.Request, _ string) {
	if s.push == nil {
		s.writeErr(w, r, pushUnavailable())
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	var label string
	err := s.store.Tx(ctx, func(q *store.Q) error {
		p, err := q.PushSubscription(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound()
		} else if err != nil {
			return err
		}
		if !s.push.changeAllowed() {
			return errTooManyChanges()
		}
		label = p.Label
		if err := q.DeletePushSubscription(ctx, id); err != nil {
			return err
		}
		return q.Audit(ctx, s.now(), "owner", "push_remove", "push:"+id, "label="+p.Label+" service="+webpush.Service(p.Endpoint))
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.settingsNotice(fmt.Sprintf("aqmas: notifications turned off on %q, %s [id %s].", label, s.whereFrom(r), ref(id)), id)
	writeJSON(w, http.StatusOK, api.OK{OK: true})
}

func (s *Server) handlePushTest(w http.ResponseWriter, r *http.Request, _ string) {
	if s.push == nil {
		s.writeErr(w, r, pushUnavailable())
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	sub, err := s.store.Q().PushSubscription(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.writeErr(w, r, errNotFound())
		return
	} else if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.testAllowed("push") {
		s.writeErr(w, r, errTestTooSoon())
		return
	}
	res := s.deliver(ctx, sub, testPayload())
	outcome := "sent"
	if !res.OK() {
		outcome = "failed"
	}
	if err := s.store.Q().Audit(ctx, s.now(), "owner", "push_test", "push:"+id, outcome); err != nil {
		s.writeErr(w, r, err)
		return
	}
	switch {
	case res.Gone:
		s.writeErr(w, r, errExpired("the push service no longer knows this browser's subscription; it was removed: enable notifications on that browser again"))
	case !res.OK():
		msg := "the push service did not accept the test"
		if res.Err != nil {
			msg += " (" + sanitizeLine(res.Err.Error(), 80) + ")"
		}
		s.writeErr(w, r, &apiErr{http.StatusBadGateway, "push_failed", msg})
	default:
		writeJSON(w, http.StatusOK, api.PushTested{OK: true, Status: res.Status})
	}
}
