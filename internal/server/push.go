package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/server/webpush"
)

// Alerts for waiting requests (docs/NOTIFICATIONS.md): every new pending item goes through
// announce, which publishes the ntfy notice it always had and queues a Web Push for every
// subscribed browser. Pushes are coalesced, sent in the background with short timeouts and
// never hold up the request that caused them.

// Web Push tunables.
const (
	MaxPushSubscriptions = 10
	pushWindow           = 500 * time.Millisecond // gather a burst into one push
	pushGap              = 10 * time.Second       // at most one push per gap
	pushTimeout          = 5 * time.Second        // per push service request
	pushTestEvery        = 5 * time.Second        // one test per channel (or browser) per this
	pushQueueMax         = 50
	pushTopic            = "aqmas-pending" // RFC 8030 Topic: replaces an undelivered earlier push
)

// Pending kinds, as the push payload names them (web/src/sw.ts has the same list).
const (
	pkSSH         = "ssh"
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
)

var pendingWords = map[string]string{
	pkSSH: "SSH access", pkCloudflare: "Cloudflare access", pkBastion: "to read logs on the bastion", pkBastionRoot: "ROOT on the bastion",
	pkSetup: "to run a maintenance task", pkEnrollment: "to enrol", pkEnvRelease: "env values", pkEnvProposal: "to store values",
	pkSign: "signatures", pkSSHKey: "SSH logins with a key", pkSSHHandout: "a private SSH key handed out",
}

// notice is one new pending item: the ntfy notice as it has always read, and what the push
// says (host, kind, the card's id; never a reason, a path or a value).
type notice struct {
	Title, Text, URL string // ntfy
	ID, Host, Kind   string // push
}

// announce tells the owner about a new pending item on every configured channel. Call it
// after the item's transaction has committed.
func (s *Server) announce(n notice) {
	s.notify.Send(n.Title, n.Text, n.URL)
	s.push.enqueue(pushItem{ID: n.ID, Host: n.Host, Kind: n.Kind}, s.flushPush)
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

	mu     sync.Mutex
	queue  []pushItem
	timer  *time.Timer
	last   time.Time
	closed bool
	tested map[string]time.Time
	// flushed is closed and replaced after every background flush (tests wait on it).
	flushed chan struct{}
}

// setupPush creates the table and loads (or creates, once) the VAPID key. It runs in the
// serving modes only: never in recovery, seal staging or the personal cutover.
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

func (p *pushState) enqueue(it pushItem, flush func()) {
	if p == nil || it.ID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.queue) >= pushQueueMax {
		return
	}
	p.queue = append(p.queue, it)
	if p.timer != nil {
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

// flushPush sends what is queued as one push to every subscription.
func (s *Server) flushPush() {
	p := s.push
	p.mu.Lock()
	items := p.queue
	p.queue, p.timer, p.last = nil, nil, time.Now()
	closed := p.closed
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		close(p.flushed)
		p.flushed = make(chan struct{})
		p.mu.Unlock()
	}()
	if closed || len(items) == 0 {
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
	payload := pushPayload(items)
	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.deliver(ctx, sub, payload)
		}()
	}
	wg.Wait()
}

// deliver sends one push and records the outcome; a subscription its service no longer knows
// (404, 410) is removed.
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
		if err != nil && !errors.Is(err, store.ErrConflict) {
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

// pushPayload is what the service worker receives: short, no reason text, no path, no value.
func pushPayload(items []pushItem) []byte {
	for i := range items {
		items[i].Host = cleanHost(items[i].Host)
		items[i].Ref = ref(items[i].ID)
	}
	n := len(items)
	p := struct {
		V     int        `json:"v"`
		Title string     `json:"title"`
		Body  string     `json:"body"`
		URL   string     `json:"url"`
		Items []pushItem `json:"items"`
		Test  bool       `json:"test"`
	}{V: 1, Title: fmt.Sprintf("aqmas: %d requests waiting", n), URL: "/", Items: items}
	if n == 1 {
		it := items[0]
		p.Title = "aqmas: 1 request waiting"
		p.Body = it.Host + " wants " + pendingWords[it.Kind] + " · Ref " + it.Ref
		if validCardID(it.ID) {
			p.URL = "/#r=" + it.ID
		}
	} else {
		var parts []string
		for i, it := range items {
			if i == 4 {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, it.Host+": "+pendingWords[it.Kind])
		}
		p.Body = strings.Join(parts, "; ")
	}
	// Bounded: at most pushQueueMax items, each with a capped host name.
	for {
		b, _ := json.Marshal(p)
		if len(b) <= 3000 || len(p.Items) <= 1 {
			return b
		}
		p.Items = p.Items[:len(p.Items)/2]
	}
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

// cleanHost keeps a host name (agent-chosen for enrolments) short and printable.
func cleanHost(h string) string {
	h = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, h)
	if utf8.RuneCountInString(h) > 64 {
		h = string([]rune(h)[:64]) + "…"
	}
	if h == "" {
		h = "a host"
	}
	return h
}

// ---- owner web API ----

func (s *Server) notificationRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/notifications", s.requireSession(s.handleNotifications))
	m.Handle("POST /api/ui/notifications/ntfy/test", s.requireSession(s.handleNtfyTest))
	m.Handle("POST /api/ui/notifications/push/subscribe", s.requireSession(s.handlePushSubscribe))
	m.Handle("POST /api/ui/notifications/push/{id}/remove", s.requireSession(s.handlePushRemove))
	m.Handle("POST /api/ui/notifications/push/{id}/test", s.requireSession(s.handlePushTest))
}

func (s *Server) ntfyView() api.NtfyView {
	t := s.notify.Topic()
	if t == "" {
		return api.NtfyView{}
	}
	v := api.NtfyView{Configured: true, Source: "config"}
	if s.sealServing() {
		v.Source = "database"
	}
	if u, err := url.Parse(t); err == nil {
		v.Host = u.Hostname()
	}
	return v
}

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request, _ string) {
	out := api.Notifications{Ntfy: s.ntfyView(), Push: api.PushView{MaxSubscriptions: MaxPushSubscriptions, Subscriptions: []api.PushSubscription{}}}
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
	writeJSON(w, http.StatusOK, out)
}

func pushUnavailable() *apiErr {
	return &apiErr{http.StatusNotFound, "not_found", "Web Push is not available while the broker runs in this mode"}
}

// testAllowed rate-limits test sends per key.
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
	for k, t := range p.tested {
		if now.Sub(t) > time.Minute {
			delete(p.tested, k)
		}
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
	if s.push != nil && !s.testAllowed("ntfy") {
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

func validLabel(l string) string {
	l = strings.TrimSpace(l)
	if l == "" || utf8.RuneCountInString(l) > 64 || hasControl(l, false) || !utf8.ValidString(l) {
		return ""
	}
	return l
}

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
	key, secret, err := webpush.ParseKeys(in.Keys.P256DH, in.Keys.Auth)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	ctx, now := r.Context(), s.now()
	out := api.PushSubscribed{}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		old, err := q.PushSubscriptionByEndpoint(ctx, in.Endpoint)
		switch {
		case err == nil:
			out.ID = old.ID
			if err := q.RefreshPushSubscription(ctx, old.ID, key, secret, label); err != nil {
				return err
			}
			return q.Audit(ctx, now, "owner", "push_resubscribe", "push:"+old.ID, "label="+label+" service="+webpush.Service(in.Endpoint))
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		n, err := q.CountPushSubscriptions(ctx)
		if err != nil {
			return err
		}
		if n >= MaxPushSubscriptions {
			return errConflict(fmt.Sprintf("at most %d browsers can receive notifications: remove one first", MaxPushSubscriptions))
		}
		out.ID, out.Created = ids.New(), true
		if err := q.InsertPushSubscription(ctx, &store.PushSubscription{ID: out.ID, Endpoint: in.Endpoint, P256DH: key, Auth: secret, Label: label, Created: now}); err != nil {
			return err
		}
		return q.Audit(ctx, now, "owner", "push_subscribe", "push:"+out.ID, "label="+label+" service="+webpush.Service(in.Endpoint))
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if out.Created {
		// A tripwire, like "passkey added": a browser the owner did not add shows up on ntfy.
		s.notify.Send("aqmas: notifications", fmt.Sprintf("aqmas: notifications enabled on %q [id %s]", label, ref(out.ID)), s.cfg.PublicBaseURL+"/#/settings")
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
	s.notify.Send("aqmas: notifications", fmt.Sprintf("aqmas: notifications turned off on %q [id %s]", label, ref(id)), s.cfg.PublicBaseURL+"/#/settings")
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
	if !s.testAllowed("push:" + id) {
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
