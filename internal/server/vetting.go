package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/server/cfproxy"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// LLM vetting, shadow mode (docs/LLM-VETTING.md). The decision paths call vetEnqueue AFTER
// their transaction has committed; it never blocks and never fails. Everything else happens in
// one goroutine: building the input from committed rows, handing it to the vetting service,
// and later attaching the owner's outcome as a label. Nothing here is read by any code that
// decides, and the vetting service has no way to write to the broker.

// vetQueueSize bounds the in-memory queue; a full queue drops events (counted, shown).
const vetQueueSize = 1024

// vetBuilder names the input builder version recorded in every input.
var vetBuilder = "aqmasd " + vetVersion

// vetVersion is the broker version for vetBuilder (set from main through SetVetVersion).
var vetVersion = "dev"

// SetVetVersion records the broker's version in vetting inputs.
func SetVetVersion(v string) { vetVersion = v; vetBuilder = "aqmasd " + v }

// vetClient is what the feeder needs from the vetting service (tests replace it).
type vetClient interface {
	PostInput(ctx context.Context, in vetapi.Input) error
	PostLabel(ctx context.Context, l vetapi.Label) error
	KnownSince(ctx context.Context, since time.Time) ([]string, error)
	PutSettings(ctx context.Context, s vetapi.Settings) error
}

type vetFeed struct {
	s       *Server
	client  vetClient
	api     *vetapi.Client // the socket client for the owner's Shadow page (nil in some tests)
	ch      chan vetEvent
	kick    chan struct{}
	dropped atomic.Int64
	sent    atomic.Int64
	failed  atomic.Int64
	// needCatchUp: an input was not delivered (or the service may have restarted); the next
	// successful settings push runs a catch-up.
	needCatchUp atomic.Bool
	// execLookup reads a command-bound exec request (the exec kind installs it).
	execLookup func(ctx context.Context, id string) (*vetExec, error)
	keyOnce    sync.Once
	key        []byte
	// reachSeen/reachState: what noteReach last recorded in this process.
	reachSeen  atomic.Bool
	reachState atomic.Value
	// writes counts each host's Cloudflare writes handed over in its current window
	// (admitWrite).
	writeMu sync.Mutex
	writes  map[int64]*vetWriteCount
}

// vetWriteCount is one host's Cloudflare writes since the start of its window: forwarded ones
// and refused ones, counted apart.
type vetWriteCount struct {
	since time.Time
	n     [2]int
}

type vetEvent struct {
	kind, id, event string
	write           *cfproxy.WriteEvent
	cut             bool // the write's fields or path were cut at enqueue
	at              time.Time
}

// vetExec is what the vetting input needs from a command-bound exec request.
type vetExec struct {
	HostID      int64
	PeerAddress string
	Target      string
	LoginUser   string
	Command     string
	Parsed      json.RawMessage // optional, from the exec kind's own analyser
	TTLSeconds  int
	Reason      string
	Requester   json.RawMessage
	Status      string
	// DecidedBy is how an approved exec request was decided ("owner", "standing",
	// "template:NAME"; "" while pending), for facts.decision_path.
	DecidedBy string
	CreatedAt time.Time
}

func newVetFeed(s *Server, socket string) *vetFeed {
	c := vetapi.NewClient(socket)
	return &vetFeed{s: s, client: c, api: c, ch: make(chan vetEvent, vetQueueSize), kick: make(chan struct{}, 1)}
}

// vetEnqueue hands a committed request to vetting. It never blocks and never fails.
func (s *Server) vetEnqueue(kind, id string) {
	s.vetEnqueueEvent(vetEvent{kind: kind, id: id, event: vetapi.EventCreated})
}

func (s *Server) vetEnqueueEvent(e vetEvent) {
	v := s.vet
	if v == nil {
		return
	}
	if e.at.IsZero() {
		e.at = s.now()
	}
	select {
	case v.ch <- e:
	default:
		v.dropped.Add(1)
	}
}

// vetAfter enqueues an object once the transaction of a v2 agent route has committed (the
// route's post-commit hook). Call it last: it wraps whatever hook the handler set.
func (s *Server) vetAfter(ctx context.Context, kind, id string) {
	if s.vet == nil {
		return
	}
	c, _ := ctx.Value(signCallKey{}).(*signCall)
	if c == nil {
		return
	}
	prev := c.after
	c.after = func() {
		if prev != nil {
			prev()
		}
		s.vetEnqueue(kind, id)
	}
}

// vetOnWrite is the proxy's write hook: nil (no hook, nothing computed) unless vetting is
// configured.
func (s *Server) vetOnWrite() func(cfproxy.WriteEvent) {
	if s.vet == nil {
		return nil
	}
	return s.vetCFWrite
}

// vetMaxWriteFields bounds what one Cloudflare write keeps in the queue.
const vetMaxWriteFields = 16 << 10

// A host's Cloudflare writes become inputs only up to vetWriteLimit forwarded and vetWriteLimit
// refused ones per vetWriteWindow. The proxy lets a host make hundreds of calls a minute, and a
// write it refuses needs no grant at all, while every input is a model call per vetter and
// prompt: without a bound one enrolled host could keep the vetters' queues full (the inputs of
// every other host then go stale without a vote) and run up provider cost. Writes over the
// bound are dropped and counted like events a full queue drops. Refused writes are counted
// apart so that they cannot use up the room of the host's forwarded ones.
const (
	vetWriteLimit  = 20
	vetWriteWindow = 10 * time.Minute
)

// admitWrite reports whether one more Cloudflare write of the host may become an input, and
// counts it.
func (v *vetFeed) admitWrite(host int64, refused bool, now time.Time) bool {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	over := func(c *vetWriteCount) bool { return now.Sub(c.since) >= vetWriteWindow || now.Before(c.since) }
	c := v.writes[host]
	if c == nil || over(c) {
		// A new window for this host; the windows of other hosts that are over are forgotten,
		// so the map holds only hosts that wrote in the last window.
		for id, o := range v.writes {
			if over(o) {
				delete(v.writes, id)
			}
		}
		if v.writes == nil {
			v.writes = map[int64]*vetWriteCount{}
		}
		c = &vetWriteCount{since: now}
		v.writes[host] = c
	}
	i := 0
	if refused {
		i = 1
	}
	if c.n[i] >= vetWriteLimit {
		return false
	}
	c.n[i]++
	return true
}

// vetCFWrite is the Cloudflare proxy's write hook (installed only when vetting is configured).
// The allow-listed fields are capped here, before the event is queued. The proxy calls it in
// the request's own goroutine, so it recovers like every step of the feeder: nothing that goes
// wrong here may reach the proxy's answer.
func (s *Server) vetCFWrite(e cfproxy.WriteEvent) {
	v := s.vet
	if v == nil {
		return
	}
	defer v.recovered("cf-write")
	if !v.admitWrite(e.HostID, e.Refused, s.now()) {
		v.dropped.Add(1)
		return
	}
	cut := false
	if len(e.Fields) > vetMaxWriteFields {
		e.Fields, cut = nil, true
	}
	if len(e.Path) > 2048 || len(e.Query) > 2048 {
		e.Path, e.Query, cut = e.Path[:min(len(e.Path), 2048)], e.Query[:min(len(e.Query), 2048)], true
	}
	s.vetEnqueueEvent(vetEvent{kind: vetapi.KindCFWrite, id: ids.New(), event: vetapi.EventWrite, write: &e, cut: cut})
}

// pushSettings asks the feeder to push the settings now.
func (v *vetFeed) pushSoon() {
	select {
	case v.kick <- struct{}{}:
	default:
	}
}

func (v *vetFeed) run(ctx context.Context) {
	v.needCatchUp.Store(true)
	v.pushAndCatchUp(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-v.ch:
			v.handle(ctx, e)
		case <-v.kick:
			v.pushAndCatchUp(ctx)
		case <-t.C:
			v.pushAndCatchUp(ctx)
			v.labels(ctx)
			v.prune(ctx)
		}
	}
}

// recovered keeps the feeder alive through a panic in one of its steps (logged; the step is
// skipped). Vetting is never worth losing the broker's goroutine, let alone the broker.
func (v *vetFeed) recovered(where string) {
	if r := recover(); r != nil {
		v.s.log.Error("vetting: recovered from a panic", "where", where, "panic", fmt.Sprint(r))
	}
}

func (v *vetFeed) prune(ctx context.Context) {
	defer v.recovered("prune")
	_ = v.s.store.Q().PruneVetObjects(ctx, v.s.now().Add(-8*24*time.Hour))
}

// pushAndCatchUp pushes the settings and, after the first successful push that follows a
// delivery failure or a refused input (the vetting service restarted or was down), hands over
// what it missed.
func (v *vetFeed) pushAndCatchUp(ctx context.Context) {
	defer v.recovered("push")
	if v.push(ctx) && v.needCatchUp.Swap(false) {
		v.catchUp(ctx)
	}
}

// ---- settings ----

const vetStateEnabled = "enabled"

// vetSettings returns the effective settings: every scope (installation first, then each
// organisation), the owner's switch and the caps.
func (s *Server) vetSettings(ctx context.Context) (vetapi.Settings, map[string]bool, error) {
	q := s.store.Q()
	out := vetapi.Settings{Enabled: true, Caps: map[string]int{}}
	if st, err := q.VetState(ctx, vetStateEnabled); err != nil {
		return out, nil, err
	} else if st == "false" {
		out.Enabled = false
	}
	stored, err := q.VetSettings(ctx)
	if err != nil {
		return out, nil, err
	}
	defaults := map[string]bool{}
	add := func(scope, label string, archived bool) {
		if st, ok := stored[scope]; ok {
			out.Scopes = append(out.Scopes, vetapi.ScopeSetting{Scope: scope, Label: label, Mode: st.Mode, Vetters: st.Vetters, Withheld: st.Withheld, RetentionDays: st.RetentionDays, Revision: st.Revision, Archived: archived})
			return
		}
		defaults[scope] = true
		d := vetapi.DefaultSetting(scope, label)
		d.Archived = archived
		out.Scopes = append(out.Scopes, d)
	}
	add(vetapi.Installation, vetapi.Installation, false)
	if q.HasTable(ctx, "organisations") {
		// Archived organisations too: their stored votes keep their retention and allowed
		// vetters and can be purged, although they make no new requests.
		type org struct {
			id, slug string
			archived bool
		}
		var orgs []org
		if err := q.VetRows(ctx, `SELECT id,slug,archived FROM organisations ORDER BY archived,slug`, func(rs *sql.Rows) error {
			var o org
			err := rs.Scan(&o.id, &o.slug, &o.archived)
			orgs = append(orgs, o)
			return err
		}); err != nil {
			return out, nil, err
		}
		for _, o := range orgs {
			add(o.id, o.slug, o.archived)
		}
	}
	caps, err := q.VetCaps(ctx)
	if err != nil {
		return out, nil, err
	}
	for _, p := range []string{vetapi.VetterAnthropic, vetapi.VetterOpenAI} {
		out.Caps[p] = caps[p]
	}
	return out, defaults, nil
}

func scopeOf(st vetapi.Settings, scope string) (vetapi.ScopeSetting, bool) {
	for _, x := range st.Scopes {
		if x.Scope == scope {
			return x, true
		}
	}
	return vetapi.ScopeSetting{}, false
}

// push sends the settings; false when the vetting service did not take them (then a catch-up
// follows the next successful push).
func (v *vetFeed) push(ctx context.Context) bool {
	st, _, err := v.s.vetSettings(ctx)
	if err != nil {
		v.s.log.Warn("vetting: settings unavailable", "error", err)
		return false
	}
	err = v.client.PutSettings(ctx, st)
	v.noteReach(ctx, err)
	if err != nil {
		v.needCatchUp.Store(true)
		v.s.log.Debug("vetting: settings push failed", "error", err)
		return false
	}
	return true
}

// vetStateSocket is where the broker records whether it reaches the vetting socket.
const vetStateSocket = "socket"

// noteReach records, for the root runner's "Set up LLM vetting" check (through setup-facts),
// whether this broker process reached the socket: after its first push, and whenever that
// changes. Only this process, inside its own sandbox (PrivateUsers=yes), can tell.
func (v *vetFeed) noteReach(ctx context.Context, err error) {
	state, detail := "ok", ""
	var op *net.OpError
	if errors.As(err, &op) {
		switch {
		case errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
			state = "permission"
		case errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED):
			state = "unavailable"
		default:
			state = "error"
		}
		detail = op.Error()
	} else if err != nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded)) {
		// Connected, then closed without an answer: the service refused this peer.
		state, detail = "error", err.Error()
	}
	if v.reachSeen.Load() && v.reachState.Load() == state {
		return
	}
	b, _ := json.Marshal(maint.VetSocketFact{State: state, At: v.s.now().UTC().Format(time.RFC3339Nano), Detail: detail})
	if werr := v.s.store.Q().SetVetState(ctx, vetStateSocket, string(b)); werr != nil {
		v.s.log.Warn("vetting: could not record whether the socket is reachable", "error", werr)
		return
	}
	v.reachSeen.Store(true)
	v.reachState.Store(state)
}

// ---- events ----

func (v *vetFeed) handle(ctx context.Context, e vetEvent) {
	_ = v.deliver(ctx, e)
}

// deliver builds and hands over one event. A refusal as "disabled" while the broker's settings
// say the scope is in shadow mode means the vetting service lost its settings (it restarted):
// the event counts as not delivered and a catch-up follows the next push.
func (v *vetFeed) deliver(ctx context.Context, e vetEvent) (err error) {
	defer v.recovered("handle")
	st, _, err := v.s.vetSettings(ctx)
	if err != nil || !st.Enabled {
		return err
	}
	in, obj, err := v.build(ctx, e, st)
	if err != nil {
		v.s.log.Debug("vetting: input not built", "kind", e.kind, "error", err)
		return nil
	}
	q := v.s.store.Q()
	if obj != nil {
		if err := q.AddVetObject(ctx, *obj); err != nil {
			v.s.log.Debug("vetting: ledger", "error", err)
		}
	}
	sc, ok := scopeOf(st, in.Scope.ID)
	if !ok || sc.Mode != vetapi.ModeShadow {
		return nil
	}
	if err = v.client.PostInput(ctx, *in); err != nil {
		v.failed.Add(1)
		if e.kind != vetapi.KindCFWrite { // a write cannot be rebuilt: catch-up cannot bring it back
			v.needCatchUp.Store(true)
		}
		v.s.log.Debug("vetting: input not delivered", "kind", in.Kind, "error", err)
		return err
	}
	v.sent.Add(1)
	return nil
}

// catchUp hands over requests of the last 24 hours the vetting service does not hold (a
// restart of either side, or a full queue).
func (v *vetFeed) catchUp(ctx context.Context) {
	defer v.recovered("catch-up")
	now := v.s.now()
	since := now.Add(-24 * time.Hour)
	known, err := v.client.KnownSince(ctx, since)
	if err != nil {
		return
	}
	have := map[string]bool{}
	for _, id := range known {
		have[id] = true
	}
	q := v.s.store.Q()
	type cand struct{ kind, id string }
	var cands []cand
	collect := func(query string, kindOf func(string) string, args ...any) {
		_ = q.VetRows(ctx, query, func(rs *sql.Rows) error {
			var id, k string
			if err := rs.Scan(&id, &k); err != nil {
				return err
			}
			if kind := kindOf(k); kind != "" {
				cands = append(cands, cand{kind, id})
			}
			return nil
		}, args...)
	}
	same := func(k string) string {
		if slices.Contains([]string{vetapi.KindSSH, vetapi.KindCloudflare, vetapi.KindBastion, vetapi.KindExec}, k) {
			return k
		}
		return ""
	}
	collect(`SELECT id,kind FROM requests WHERE created_at>=? ORDER BY created_at LIMIT 500`, same, since.UnixMilli())
	fixed := func(kind string) func(string) string { return func(string) string { return kind } }
	if q.HasTable(ctx, "setup_requests") {
		collect(`SELECT id,'' FROM setup_requests WHERE created_at>=? LIMIT 200`, fixed(vetapi.KindSetup), since.UnixMilli())
	}
	collect(`SELECT id,'' FROM enrollments WHERE created_at>=? LIMIT 200`, fixed(vetapi.KindEnrollment), since.UnixMilli())
	if q.HasTable(ctx, "env_releases") {
		collect(`SELECT id,'' FROM env_releases WHERE deadline>=? LIMIT 500`, fixed(vetapi.KindEnvRelease), since.UnixMilli())
	}
	if q.HasTable(ctx, "env_proposals") {
		collect(`SELECT id,'' FROM env_proposals WHERE expires>=? LIMIT 200`, fixed(vetapi.KindEnvProposal), since.UnixMilli())
	}
	if q.HasTable(ctx, "sign_requests") {
		collect(`SELECT id,coalesce(use,'') FROM sign_requests WHERE deadline>=? LIMIT 500`, func(use string) string {
			if use != "" {
				return vetapi.KindSSHKey
			}
			return vetapi.KindSign
		}, since.UnixMilli())
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}
		if !have[vetapi.InputID(c.kind, vetapi.EventCreated, c.id)] {
			if err := v.deliver(ctx, vetEvent{kind: c.kind, id: c.id, event: vetapi.EventCreated, at: now}); err != nil {
				return // still refused or unreachable: the next successful push tries again
			}
		}
	}
}

// ---- building inputs ----

type vetParts struct {
	scope     vetapi.Scope
	hostID    int64
	host      map[string]any
	facts     map[string]any
	action    map[string]any
	claims    map[string]any
	object    string // the history label (target, scope, task, path, name)
	ttl       int
	created   time.Time
	pathKind  bool // object is a catalogue path
	truncated []string
}

func (p *vetParts) text(field, s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return '�'
		}
		return r
	}, s)
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
		p.truncated = append(p.truncated, field)
	}
	return s
}

func (p *vetParts) requester(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var r struct {
		Tool      string `json:"tool"`
		SessionID string `json:"session_id"`
		CWD       string `json:"cwd"`
		PID       int    `json:"pid"`
		User      string `json:"user"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return
	}
	p.claims["requester"] = map[string]any{"tool": p.text("requester.tool", r.Tool, 64), "session_id": p.text("requester.session_id", r.SessionID, 128),
		"cwd": p.text("requester.cwd", r.CWD, 256), "user": p.text("requester.user", r.User, 64), "pid": r.PID}
}

func (v *vetFeed) hostFacts(ctx context.Context, p *vetParts, hostID int64, address string, at time.Time) {
	p.hostID = hostID
	p.host = map[string]any{"id": hostID, "address": address}
	if h, err := v.s.store.Q().GetHost(ctx, hostID); err == nil {
		p.host["name"], p.host["class"] = h.Name, h.Class
		p.host["enrolled_days"] = int(at.Sub(h.CreatedAt).Hours() / 24)
	}
}

// setScope resolves a credential set's organisation and path.
func (v *vetFeed) setScope(ctx context.Context, setID string) (vetapi.Scope, string) {
	var org, orgSlug, svc, set string
	if err := v.s.store.Q().VetRow(ctx, `SELECT o.id,o.slug,v.slug,s.slug FROM credential_sets s JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id WHERE s.id=?`, setID).Scan(&org, &orgSlug, &svc, &set); err != nil {
		return vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}, ""
	}
	return vetapi.Scope{ID: org, Label: orgSlug}, orgSlug + "/" + svc + "/" + set
}

func (v *vetFeed) requestScope(ctx context.Context, requestID string) vetapi.Scope {
	q := v.s.store.Q()
	if !q.HasTable(ctx, "request_bindings") {
		return vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	}
	var set string
	if err := q.VetRow(ctx, `SELECT set_id FROM request_bindings WHERE request_id=?`, requestID).Scan(&set); err != nil {
		return vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	}
	sc, _ := v.setScope(ctx, set)
	return sc
}

func dur(sec int) string {
	if sec <= 0 {
		return "no fixed time (until revoked)"
	}
	return (time.Duration(sec) * time.Second).String()
}

// build turns one event into an input. It reads committed rows only.
func (v *vetFeed) build(ctx context.Context, e vetEvent, st vetapi.Settings) (*vetapi.Input, *store.VetObject, error) {
	p := &vetParts{facts: map[string]any{}, claims: map[string]any{}, created: e.at}
	var err error
	switch e.kind {
	case vetapi.KindSSH, vetapi.KindCloudflare, vetapi.KindBastion:
		err = v.buildRequest(ctx, e, p)
	case vetapi.KindExec:
		err = v.buildExec(ctx, e, p)
	case vetapi.KindSetup:
		err = v.buildSetup(ctx, e, p)
	case vetapi.KindEnrollment:
		err = v.buildEnrollment(ctx, e, p)
	case vetapi.KindEnvRelease:
		err = v.buildEnvRelease(ctx, e, p)
	case vetapi.KindEnvProposal:
		err = v.buildProposal(ctx, e, p)
	case vetapi.KindSign, vetapi.KindSSHKey:
		err = v.buildSign(ctx, e, p)
	case vetapi.KindCFWrite:
		err = v.buildCFWrite(ctx, e, p)
	default:
		err = fmt.Errorf("unknown kind %q", e.kind)
	}
	if err != nil {
		return nil, nil, err
	}
	sc, _ := scopeOf(st, p.scope.ID)
	withheld := slices.Clone(sc.Withheld)
	if withheld == nil {
		withheld = []string{}
	}
	sort.Strings(withheld)
	if slices.Contains(withheld, vetapi.GroupPaths) {
		p.scope.Label = v.pseudonym(ctx, p.scope.ID)
	}
	rawObject := p.object // the ledger and the history keep the real label (local only)
	v.withhold(ctx, p, withheld)
	p.object = rawObject
	if p.host != nil {
		p.facts["host"] = p.host
	}
	cx := v.context(ctx, e.kind, e.id, p, st, withheld)
	in := &vetapi.Input{Schema: vetapi.InputSchema, Builder: vetBuilder, InputID: vetapi.InputID(e.kind, e.event, e.id), Kind: e.kind, Event: e.event, ObjectID: e.id,
		At: p.created.UTC().Format(time.RFC3339), Scope: p.scope, Withheld: withheld, Truncated: p.truncated}
	if p.truncated == nil {
		in.Truncated = []string{}
	}
	if in.Facts, err = json.Marshal(p.facts); err != nil {
		return nil, nil, err
	}
	if len(p.action) > 0 {
		in.Action, _ = json.Marshal(p.action)
	}
	if len(p.claims) > 0 {
		in.Claims, _ = json.Marshal(p.claims)
	}
	in.Context, _ = json.Marshal(cx)
	var obj *store.VetObject
	if e.kind != vetapi.KindCFWrite {
		obj = &store.VetObject{Kind: e.kind, ObjectID: e.id, HostID: p.hostID, Scope: p.scope.ID, Object: p.object, TTL: p.ttl, CreatedAt: p.created}
	}
	return in, obj, nil
}

// createdFromDeadline recovers when an env release or signing request was made: those rows keep
// only their pending deadline, set to creation plus the pending expiry.
func (v *vetFeed) createdFromDeadline(deadline int64) time.Time {
	return time.UnixMilli(deadline).UTC().Add(-secs(v.s.cfg.TTL.PendingExpirySeconds))
}

func decisionPath(status, standing, note string) string {
	switch {
	case status == "approved" && standing != "":
		return vetapi.ByStandingRule
	case status == "approved" && strings.HasPrefix(note, "auto-approved"):
		return vetapi.ByPolicyAuto
	}
	return vetapi.PathOwner
}

func (v *vetFeed) buildRequest(ctx context.Context, e vetEvent, p *vetParts) error {
	r, err := v.s.store.Q().GetRequest(ctx, e.id)
	if err != nil {
		return err
	}
	// The catalogue of the request's own Cloudflare item.
	rt := v.s.cfRTOrEmpty(v.s.cfSetOfRequest(ctx, v.s.store.Q(), e.id))
	if r.Kind != e.kind {
		return fmt.Errorf("request %s is of kind %s", e.id, r.Kind)
	}
	p.created = r.CreatedAt
	v.hostFacts(ctx, p, r.HostID, r.PeerAddress, r.CreatedAt)
	p.ttl = r.TTLRequested
	p.facts["ttl_seconds"] = r.TTLRequested
	p.facts["decision_path"] = decisionPath(r.Status, r.StandingID, r.DecisionNote)
	p.claims["reason"] = p.text("reason", r.Reason, 500)
	rq, _ := json.Marshal(r.Requester)
	p.requester(rq)
	switch r.Kind {
	case vetapi.KindSSH:
		p.scope = v.requestScope(ctx, r.ID)
		target := map[string]any{"name": r.TargetHost, "high_risk": v.s.highRisk(r)}
		unbound := false
		if t, err := v.s.cfg.Resolve(r.TargetHost, r.LoginUser); err == nil {
			target["max_ttl_seconds"] = t.MaxTTLSeconds
			unbound = t.Unbound()
		}
		p.facts["target"] = target
		p.facts["login_user"] = r.LoginUser
		p.facts["login_is_root"] = r.LoginUser == "root"
		p.facts["cert_profile"] = "permit-pty;permit-port-forwarding"
		p.facts["grant"] = fmt.Sprintf("an SSH certificate for %s@%s valid %s from %s: a shell and port forwarding; the certificate is cached and reused by any process of the same user on the requesting host",
			r.LoginUser, r.TargetHost, dur(r.TTLRequested), r.PeerAddress)
		if unbound {
			// source_address = false (docs/HOSTS.md): the certificate is not bound to the
			// requesting host's address.
			target["not_address_bound"] = true
			p.facts["cert_profile"] = "no-source-address;permit-pty;permit-port-forwarding"
			p.facts["grant"] = fmt.Sprintf("an SSH certificate for %s@%s valid %s, NOT bound to the requesting host's address (%s): whoever holds a copy can use it from anywhere until it expires; a shell and port forwarding; the certificate is cached and reused by any process of the same user on the requesting host",
				r.LoginUser, r.TargetHost, dur(r.TTLRequested), r.PeerAddress)
		}
		p.object = r.TargetHost
	case vetapi.KindCloudflare:
		p.scope = v.requestScope(ctx, r.ID)
		p.facts["scope"], p.facts["scope_params"], p.facts["mode"] = r.Scope, r.ScopeParams, r.Mode
		if rt.cat != nil {
			if sc, ok := rt.cat.Lookup(r.Scope); ok {
				p.facts["risk"] = sc.Risk
			}
		}
		what := "calls to the Cloudflare API through the broker's proxy"
		if r.Mode == "token" {
			what = "a Cloudflare API token minted for the requester"
		}
		p.facts["grant"] = fmt.Sprintf("%s under scope %s (%s) for %s, from %s", what, r.Scope, r.ScopeParams, dur(r.TTLRequested), r.PeerAddress)
		p.object = r.Scope
	case vetapi.KindBastion:
		p.scope = vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
		level := config.LevelRoot
		if r.LoginUser == config.InspectUser {
			level = config.LevelInspect
		}
		p.facts["level"] = level
		p.facts["sealed"] = v.s.seal != nil
		if level == config.LevelRoot {
			p.facts["grant"] = fmt.Sprintf("a root login (the owner's admin account with sudo) on the credential broker's own machine for %s", dur(r.TTLRequested))
		} else {
			p.facts["grant"] = fmt.Sprintf("the broker machine's read-only inspect account (fixed log and status commands, no shell) for %s", dur(r.TTLRequested))
		}
		p.object = level
	}
	return nil
}

func (v *vetFeed) buildExec(ctx context.Context, e vetEvent, p *vetParts) error {
	if v.execLookup == nil {
		return errors.New("exec requests are not available")
	}
	x, err := v.execLookup(ctx, e.id)
	if err != nil {
		return err
	}
	p.created = x.CreatedAt
	v.hostFacts(ctx, p, x.HostID, x.PeerAddress, x.CreatedAt)
	p.scope = v.requestScope(ctx, e.id)
	target := map[string]any{"name": x.Target}
	if t, err := v.s.cfg.Resolve(x.Target, x.LoginUser); err == nil {
		target["high_risk"] = t.HighRisk
	}
	p.facts["target"] = target
	p.facts["login_user"] = x.LoginUser
	p.facts["login_is_root"] = x.LoginUser == "root"
	p.facts["ttl_seconds"] = x.TTLSeconds
	p.facts["decision_path"] = vetapi.PathOwner
	switch {
	case x.DecidedBy == "standing":
		p.facts["decision_path"] = vetapi.ByStandingRule
	case strings.HasPrefix(x.DecidedBy, "template:"):
		// An auto command template: an owner-signed policy that approves without a card.
		p.facts["decision_path"] = vetapi.ByPolicyAuto
	}
	p.facts["grant"] = fmt.Sprintf("run the command in action.command once as %s on %s; its output returns to the requesting host", x.LoginUser, x.Target)
	p.action = map[string]any{"command": p.text("command", x.Command, 4096), "bound": true}
	if len(x.Parsed) > 0 && json.Valid(x.Parsed) {
		p.action["parsed"] = x.Parsed
	}
	p.claims["reason"] = p.text("reason", x.Reason, 500)
	p.requester(x.Requester)
	p.ttl, p.object = x.TTLSeconds, x.Target
	return nil
}

func (v *vetFeed) buildSetup(ctx context.Context, e vetEvent, p *vetParts) error {
	r, err := v.s.store.Q().GetSetupRequest(ctx, e.id)
	if err != nil {
		return err
	}
	p.created = r.CreatedAt
	v.hostFacts(ctx, p, r.HostID, r.PeerAddress, r.CreatedAt)
	p.scope = vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	p.facts["task"] = r.Task
	title := r.Task
	if t, ok := maint.Lookup(r.Task); ok {
		title = t.Title
	}
	p.facts["decision_path"] = vetapi.PathOwner
	p.facts["grant"] = fmt.Sprintf("the broker machine's root maintenance runner carries out the fixed task %q (%s) with the parameters in action.params", r.Task, title)
	p.action = map[string]any{"params": json.RawMessage(r.Params)}
	if !json.Valid([]byte(r.Params)) {
		p.action["params"] = r.Params
	}
	p.claims["reason"] = p.text("reason", r.Reason, 500)
	rq, _ := json.Marshal(r.Requester)
	p.requester(rq)
	p.object = r.Task
	return nil
}

func (v *vetFeed) buildEnrollment(ctx context.Context, e vetEvent, p *vetParts) error {
	q := v.s.store.Q()
	r, err := q.GetEnrollment(ctx, e.id)
	if err != nil {
		return err
	}
	p.created = r.CreatedAt
	p.scope = vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	_, err = q.ActiveHostByName(ctx, r.Hostname)
	p.facts["name"], p.facts["address"], p.facts["class"] = r.Hostname, r.PeerAddress, r.Class
	p.facts["replaces_existing"] = err == nil
	p.facts["decision_path"] = vetapi.PathOwner
	p.facts["grant"] = fmt.Sprintf("a client certificate that makes the machine at %s an enrolled host named %s; it can then ask for access in the organisations it is admitted to", r.PeerAddress, r.Hostname)
	if r.Note != "" {
		p.claims["reason"] = p.text("reason", r.Note, 500)
	}
	p.object = r.Hostname
	return nil
}

func (v *vetFeed) buildEnvRelease(ctx context.Context, e vetEvent, p *vetParts) error {
	q := v.s.store.Q()
	var host, deadline int64
	var set, binding, mode, delivery, peer, reason, status, standing string
	var ttl int
	if err := q.VetRow(ctx, `SELECT host,set_id,binding,mode,coalesce(delivery,''),peer,reason,ttl,status,coalesce(standing,''),deadline FROM env_releases WHERE id=?`, e.id).
		Scan(&host, &set, &binding, &mode, &delivery, &peer, &reason, &ttl, &status, &standing, &deadline); err != nil {
		return err
	}
	p.created = v.createdFromDeadline(deadline)
	var b envset.Binding
	_ = json.Unmarshal([]byte(binding), &b)
	if delivery != "" {
		mode = delivery
	}
	v.hostFacts(ctx, p, host, peer, p.created)
	var path string
	p.scope, path = v.setScope(ctx, set)
	if path == "" {
		path = b.Path
	}
	itemKind := "env-set"
	var n int
	if q.HasTable(ctx, "secret_sets") && q.VetRow(ctx, `SELECT count(*) FROM secret_sets WHERE set_id=?`, set).Scan(&n) == nil && n > 0 {
		itemKind = "secret"
	}
	names := b.Names
	if names == nil {
		names = []string{}
	}
	p.facts["path"], p.facts["item_kind"], p.facts["revision"], p.facts["key_names"] = path, itemKind, b.Revision, names
	p.facts["mode"], p.facts["ttl_seconds"], p.facts["indefinite"] = mode, ttl, ttl == 0
	dp := vetapi.PathOwner
	if standing != "" {
		dp = vetapi.ByEnvRule
	}
	p.facts["decision_path"] = dp
	how := map[string]string{"process": "in the environment of one command the requester starts", "file": "as a .env file on a RAM-backed filesystem",
		"shell": "as export statements evaluated by the requester's shell", "get": "printed to the requesting process"}[mode]
	p.facts["grant"] = fmt.Sprintf("the values of %s (%s, revision %d) delivered once to the requesting host %s; once delivered they are on that host and cannot be recalled", path, itemKind, b.Revision, how)
	p.claims["reason"] = p.text("reason", reason, 500)
	p.ttl, p.object, p.pathKind = ttl, path, true
	return nil
}

func (v *vetFeed) buildProposal(ctx context.Context, e vetEvent, p *vetParts) error {
	x, err := v.s.store.Q().EnvProposal(ctx, e.id)
	if err != nil {
		return err
	}
	pr := x.P
	p.created = time.UnixMilli(pr.Created).UTC()
	v.hostFacts(ctx, p, x.Host, pr.Peer, p.created)
	var org, orgSlug string
	if err := v.s.store.Q().VetRow(ctx, `SELECT o.id,o.slug FROM env_proposals e JOIN organisations o ON o.id=e.org_id WHERE e.id=?`, e.id).Scan(&org, &orgSlug); err == nil {
		p.scope = vetapi.Scope{ID: org, Label: orgSlug}
	} else {
		p.scope = vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	}
	changes := []map[string]any{}
	for _, c := range strings.Split(pr.Changes, ",") {
		if name, op, ok := strings.Cut(strings.TrimSpace(c), ":"); ok {
			changes = append(changes, map[string]any{"op": op, "key": name})
		}
	}
	p.facts["path"], p.facts["new_service"], p.facts["new_set"], p.facts["operation"], p.facts["changes"] = pr.Path, pr.NewService, pr.NewSet, pr.Operation, changes
	p.facts["decision_path"] = vetapi.PathOwner
	p.facts["grant"] = fmt.Sprintf("store values the requesting host supplies as a new revision of %s (operation %s); every later request for the set gets these values", pr.Path, pr.Operation)
	p.claims["reason"] = p.text("reason", pr.Reason, 500)
	p.object, p.pathKind = pr.Path, true
	return nil
}

func (v *vetFeed) buildSign(ctx context.Context, e vetEvent, p *vetParts) error {
	q := v.s.store.Q()
	var host, deadline int64
	var set, binding, items, peer, reason, status, use string
	var ttl, max int
	if err := q.VetRow(ctx, `SELECT host,set_id,binding,items,peer,reason,ttl,max,status,coalesce(use,''),deadline FROM sign_requests WHERE id=?`, e.id).
		Scan(&host, &set, &binding, &items, &peer, &reason, &ttl, &max, &status, &use, &deadline); err != nil {
		return err
	}
	p.created = v.createdFromDeadline(deadline)
	if (use != "") != (e.kind == vetapi.KindSSHKey) {
		return fmt.Errorf("sign request %s is not of kind %s", e.id, e.kind)
	}
	var b signer.Binding
	_ = json.Unmarshal([]byte(binding), &b)
	v.hostFacts(ctx, p, host, peer, p.created)
	var path string
	p.scope, path = v.setScope(ctx, set)
	if path == "" {
		path = b.Path
	}
	p.facts["path"], p.facts["ttl_seconds"], p.facts["decision_path"] = path, ttl, vetapi.PathOwner
	p.claims["reason"] = p.text("reason", reason, 500)
	p.ttl, p.object, p.pathKind = ttl, path, true
	if e.kind == vetapi.KindSSHKey {
		p.facts["use"], p.facts["max_logins"] = use, max
		if use == signer.UseSSHHandout {
			p.facts["grant"] = fmt.Sprintf("the private SSH key %s delivered once to the requesting host as a file; it cannot be recalled", path)
		} else {
			p.facts["grant"] = fmt.Sprintf("up to %d SSH logins signed with the key %s for %s, wherever that key is accepted; the key stays in the broker", max, path, dur(ttl))
		}
		return nil
	}
	var its []signer.Item
	_ = json.Unmarshal([]byte(items), &its)
	arts := []map[string]any{}
	digests := []string{}
	names := []string{}
	for _, it := range its {
		arts = append(arts, map[string]any{"size": it.Size, "sha256": it.SHA256})
		digests = append(digests, it.SHA256)
		names = append(names, p.text("artifact_names", it.Name, 128))
	}
	grant := "single"
	if ttl > 0 {
		grant = "time-boxed"
	}
	p.facts["scheme"], p.facts["grant_kind"], p.facts["max_signatures"], p.facts["artifacts"] = b.Scheme, grant, max, arts
	if grant == "single" {
		p.facts["grant"] = fmt.Sprintf("signatures with the key %s over exactly the digests in action.digests, once", path)
	} else {
		p.facts["grant"] = fmt.Sprintf("up to %d signatures with the key %s over anything the requesting host submits for %s", max, path, dur(ttl))
	}
	p.action = map[string]any{"digests": digests}
	p.claims["artifact_names"] = names
	return nil
}

func (v *vetFeed) buildCFWrite(ctx context.Context, e vetEvent, p *vetParts) error {
	w := e.write
	if w == nil {
		return errors.New("no write")
	}
	v.hostFacts(ctx, p, w.HostID, w.PeerAddress, e.at)
	p.scope = vetapi.Scope{ID: vetapi.Installation, Label: vetapi.Installation}
	if w.GrantID != "" {
		var req string
		if err := v.s.store.Q().VetRow(ctx, `SELECT request_id FROM grants WHERE id=?`, w.GrantID).Scan(&req); err == nil {
			p.scope = v.requestScope(ctx, req)
		}
	}
	p.facts["grant_scope"], p.facts["refused"], p.facts["decision_path"] = w.Scope, w.Refused, vetapi.PathProxy
	if w.Refused {
		p.facts["refusal"] = w.Refusal
		p.facts["grant"] = "a Cloudflare API write the broker's proxy refused (deny-list, guard rail or scope)"
	} else {
		p.facts["upstream_status"] = w.Status
		p.facts["grant"] = fmt.Sprintf("a Cloudflare API write forwarded by the broker's proxy under an approved %s grant", w.Scope)
	}
	p.action = map[string]any{"method": w.Method, "path": p.text("path", w.Path, 2048), "query": p.text("query", w.Query, 2048), "route": w.Route}
	if w.BodySize > 0 {
		// Never the body itself: its digest and size, and the fields the proxy's allow-list
		// names for this route (cfproxy.vetAllow). The digest and the fields are the field
		// group cloudflare-bodies: withhold replaces them by these keys.
		p.action["body_sha256"], p.action["body_size"] = w.BodySHA256, w.BodySize
	}
	if len(w.Fields) > 0 {
		p.action["fields"] = json.RawMessage(w.Fields)
	}
	if e.cut {
		p.truncated = append(p.truncated, "fields")
	}
	return nil
}

// withhold applies the scope's withheld field groups.
func (v *vetFeed) withhold(ctx context.Context, p *vetParts, groups []string) {
	for _, g := range groups {
		switch g {
		case vetapi.GroupPaths:
			if path, ok := p.facts["path"].(string); ok {
				p.facts["path"] = v.pseudonym(ctx, path)
			}
			if p.pathKind && p.object != "" {
				orig := p.object
				p.object = v.pseudonym(ctx, orig)
				p.facts["grant"] = strings.ReplaceAll(fmt.Sprint(p.facts["grant"]), orig, p.object)
			}
		case vetapi.GroupKeyNames:
			if _, ok := p.facts["key_names"]; ok {
				p.facts["key_names"] = vetapi.Withheld
			}
			if cs, ok := p.facts["changes"].([]map[string]any); ok {
				for _, c := range cs {
					c["key"] = vetapi.Withheld
				}
			}
		case vetapi.GroupReason:
			if _, ok := p.claims["reason"]; ok {
				p.claims["reason"] = vetapi.Withheld
			}
		case vetapi.GroupRequester:
			if _, ok := p.claims["requester"]; ok {
				p.claims["requester"] = vetapi.Withheld
			}
		case vetapi.GroupCommands:
			if _, ok := p.action["command"]; ok {
				p.action["command"] = vetapi.Withheld
				delete(p.action, "parsed")
			}
		case vetapi.GroupCFBodies:
			// Everything buildCFWrite takes from the write's body: the allow-listed fields, and
			// the digest (a short body can be confirmed from its digest). The size stays.
			for _, k := range []string{"fields", "body_sha256"} {
				if _, ok := p.action[k]; ok {
					p.action[k] = vetapi.Withheld
				}
			}
		case vetapi.GroupArtifactNames:
			if _, ok := p.claims["artifact_names"]; ok {
				p.claims["artifact_names"] = vetapi.Withheld
			}
		}
	}
}

// pseudonym maps a path or label to a stable per-installation pseudonym.
func (v *vetFeed) pseudonym(ctx context.Context, s string) string {
	v.keyOnce.Do(func() {
		q := v.s.store.Q()
		k, _ := q.VetState(ctx, "pseudonym_key")
		if b, err := hex.DecodeString(k); err == nil && len(b) == 32 {
			v.key = b
			return
		}
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		_ = q.SetVetState(ctx, "pseudonym_key", hex.EncodeToString(b))
		v.key = b
	})
	m := hmac.New(sha256.New, v.key)
	m.Write([]byte(s))
	return "p-" + hex.EncodeToString(m.Sum(nil))[:12]
}

// context computes the bounded, structured history of the requesting host.
func (v *vetFeed) context(ctx context.Context, kind, id string, p *vetParts, st vetapi.Settings, withheld []string) vetapi.Context {
	cx := vetapi.Context{WindowHours: 24, History: []vetapi.HistoryItem{}}
	if p.hostID == 0 {
		return cx
	}
	q := v.s.store.Q()
	at := p.created
	objs, err := q.HostVetObjects(ctx, p.hostID, at.Add(-7*24*time.Hour), at, kind, id)
	if err != nil {
		return cx
	}
	perDay := make([]int, 7)
	for _, o := range objs {
		age := at.Sub(o.CreatedAt)
		if d := int(age.Hours() / 24); d >= 0 && d < 7 {
			perDay[d]++
		}
		if o.Outcome == vetapi.OutcomeDenied {
			cx.OwnerDenials7d++
		}
		if o.Outcome == vetapi.OutcomeRevoked {
			cx.OwnerRevocations7d++
		}
		if age > 24*time.Hour {
			continue
		}
		cx.Requests24h++
		if age <= time.Hour {
			cx.Requests1h++
		}
		sc, ok := scopeOf(st, o.Scope)
		if !ok || sc.Mode != vetapi.ModeShadow {
			cx.OtherScopesRequests24h++
			continue
		}
		if len(cx.History) >= 20 {
			continue
		}
		object := o.Object
		if isPathKind(o.Kind) && (slices.Contains(withheld, vetapi.GroupPaths) || slices.Contains(sc.Withheld, vetapi.GroupPaths)) {
			object = v.pseudonym(ctx, object)
		}
		// The vetting service shows this item only to the vetters its own scope allows, and
		// strips Scope and Vetters before sending (vetapi.HistoryItem).
		vs := slices.Clone(sc.Vetters)
		sort.Strings(vs)
		cx.History = append(cx.History, vetapi.HistoryItem{Kind: o.Kind, Object: object, TTLSeconds: o.TTL, Outcome: orDash(o.Outcome, "pending"), DecidedBy: o.DecidedBy, AgeSeconds: int64(age.Seconds()),
			Scope: o.Scope, Vetters: vs})
	}
	sort.Ints(perDay)
	cx.MedianRequestsPerDay7d = perDay[3]
	seenKind, _ := q.HostVetSeen(ctx, p.hostID, kind, "", at, id)
	seenObj, _ := q.HostVetSeen(ctx, p.hostID, kind, p.object, at, id)
	cx.FirstKindByHost, cx.FirstForObjectByHost = !seenKind, !seenObj
	return cx
}

func isPathKind(k string) bool {
	return k == vetapi.KindEnvRelease || k == vetapi.KindEnvProposal || k == vetapi.KindSign || k == vetapi.KindSSHKey
}

func orDash(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ---- labels ----

// vetStatus is what the labeler reads about one object.
type vetStatus struct {
	status, standing, note string
	decidedAt              time.Time
	notAfter               time.Time
	ttl                    int
	ownerRevoked           bool
}

func (v *vetFeed) status(ctx context.Context, o store.VetObject) (vetStatus, error) {
	q := v.s.store.Q()
	var st vetStatus
	var decided sql.NullInt64
	switch o.Kind {
	case vetapi.KindSSH, vetapi.KindCloudflare, vetapi.KindBastion, vetapi.KindExec:
		if err := q.VetRow(ctx, `SELECT status,coalesce(standing_id,''),decision_note,decided_at FROM requests WHERE id=?`, o.ObjectID).Scan(&st.status, &st.standing, &st.note, &decided); err != nil {
			return st, err
		}
		var gid string
		var nb, na int64
		if q.VetRow(ctx, `SELECT id,not_before,not_after FROM grants WHERE request_id=?`, o.ObjectID).Scan(&gid, &nb, &na) == nil {
			st.notAfter = time.UnixMilli(na).UTC()
			st.ttl = int((na - nb) / 1000)
			if st.status == "revoked" {
				st.ownerRevoked, _ = q.VetOwnerRevoked(ctx, "grant:"+gid)
			}
		}
	case vetapi.KindSetup:
		if err := q.VetRow(ctx, `SELECT status,decided_at FROM setup_requests WHERE id=?`, o.ObjectID).Scan(&st.status, &decided); err != nil {
			return st, err
		}
	case vetapi.KindEnrollment:
		if err := q.VetRow(ctx, `SELECT status,decided_at FROM enrollments WHERE id=?`, o.ObjectID).Scan(&st.status, &decided); err != nil {
			return st, err
		}
	case vetapi.KindEnvRelease:
		var until int64
		if err := q.VetRow(ctx, `SELECT status,coalesce(standing,''),until_ms,ttl FROM env_releases WHERE id=?`, o.ObjectID).Scan(&st.status, &st.standing, &until, &st.ttl); err != nil {
			return st, err
		}
		st.notAfter = time.UnixMilli(until).UTC()
		if st.status == "revoked" {
			// Revoked by the owner (Vault → Revoke), not ended by a policy or admission change.
			st.ownerRevoked, _ = q.VetOwnerRevoked(ctx, "env:"+o.ObjectID)
		}
	case vetapi.KindSign, vetapi.KindSSHKey:
		var until int64
		if err := q.VetRow(ctx, `SELECT status,until_ms,ttl FROM sign_requests WHERE id=?`, o.ObjectID).Scan(&st.status, &until, &st.ttl); err != nil {
			return st, err
		}
		if st.status == "used" {
			st.status = "approved"
		}
		st.notAfter = time.UnixMilli(until).UTC()
		if st.status == "revoked" {
			st.ownerRevoked, _ = q.VetOwnerRevoked(ctx, "request:"+o.ObjectID)
		}
	case vetapi.KindEnvProposal:
		if err := q.VetRow(ctx, `SELECT status FROM env_proposals WHERE id=?`, o.ObjectID).Scan(&st.status); err != nil {
			return st, err
		}
		if st.status == "superseded" {
			st.status = "expired"
		}
	default:
		return st, fmt.Errorf("unknown kind %q", o.Kind)
	}
	if decided.Valid {
		st.decidedAt = time.UnixMilli(decided.Int64).UTC()
	}
	return st, nil
}

// decidedBy classifies an approval.
func (v *vetFeed) decidedBy(ctx context.Context, o store.VetObject, st vetStatus) string {
	switch {
	case st.standing != "" && o.Kind == vetapi.KindEnvRelease:
		return vetapi.ByEnvRule
	case st.standing != "":
		return vetapi.ByStandingRule
	case strings.HasPrefix(st.note, "auto-approved"):
		return vetapi.ByPolicyAuto
	case o.Kind == vetapi.KindExec && strings.HasPrefix(st.note, "approved by template:"):
		// An auto command template (exec.go): an owner-signed policy, no card.
		return vetapi.ByPolicyAuto
	}
	if o.Kind == vetapi.KindSSH || o.Kind == vetapi.KindCloudflare || o.Kind == vetapi.KindExec {
		if detail, ok, _ := v.s.store.Q().VetAuditDetail(ctx, "request:"+o.ObjectID, "decision_evidence", ""); ok {
			switch {
			case strings.HasPrefix(detail, "batch="):
				return vetapi.ByBatch
			case strings.Contains(detail, "under window"):
				return vetapi.ByWindow
			}
		}
	}
	return vetapi.ByOwnerTap
}

// Bounds of one labeling pass: the oldest open objects first, at most this many, for at most
// this long (the rest wait for the next pass).
const (
	vetLabelBatch = 200
	vetLabelTime  = 2 * time.Second
)

// labels sends the outcome of every object that reached one.
func (v *vetFeed) labels(ctx context.Context) {
	defer v.recovered("labels")
	st, _, err := v.s.vetSettings(ctx)
	if err != nil {
		return
	}
	q := v.s.store.Q()
	objs, err := q.OpenVetObjects(ctx, vetLabelBatch)
	if err != nil {
		return
	}
	now := v.s.now()
	stop := time.Now().Add(vetLabelTime)
	for _, o := range objs {
		if time.Now().After(stop) || ctx.Err() != nil {
			return
		}
		sc, ok := scopeOf(st, o.Scope)
		if !st.Enabled || !ok || sc.Mode != vetapi.ModeShadow {
			_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, o.Outcome, o.DecidedBy, true, now)
			continue
		}
		s, err := v.status(ctx, o)
		if err != nil {
			_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, o.Outcome, o.DecidedBy, true, now)
			continue
		}
		at := s.decidedAt
		if at.IsZero() {
			at = now
		}
		send := func(outcome, by string, ttl int) bool {
			err := v.client.PostLabel(ctx, vetapi.Label{ObjectKind: o.Kind, ObjectID: o.ObjectID, Outcome: outcome, DecidedBy: by, TTLGrantedSeconds: ttl, DecidedAt: at, Source: "broker"})
			return err == nil
		}
		switch s.status {
		case "pending":
			if now.Sub(o.CreatedAt) > 48*time.Hour {
				_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, vetapi.OutcomeExpired, "", true, now)
			}
		case "approved", "revoked", "committed":
			if o.Outcome == "" {
				outcome := vetapi.OutcomeApproved
				if s.status == "committed" {
					outcome = vetapi.OutcomeCommitted
				}
				by := v.decidedBy(ctx, o, s)
				ttl := s.ttl
				if ttl == 0 {
					ttl = o.TTL
				}
				if !send(outcome, by, ttl) {
					continue
				}
				watch := s.notAfter
				if watch.IsZero() || watch.Before(now) || s.status == "committed" {
					watch = now
				}
				if watch.After(now.Add(25 * time.Hour)) {
					watch = now.Add(25 * time.Hour)
				}
				o.Outcome, o.DecidedBy = outcome, by
				_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, outcome, by, s.status == "committed", watch)
				if s.status == "committed" {
					continue
				}
				o.WatchUntil = watch
			}
			if s.ownerRevoked {
				if send(vetapi.OutcomeRevoked, vetapi.ByOwnerTap, 0) {
					_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, vetapi.OutcomeRevoked, o.DecidedBy, true, now)
				}
				continue
			}
			if !now.Before(o.WatchUntil) {
				_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, o.Outcome, o.DecidedBy, true, now)
			}
		default:
			outcome := map[string]string{"denied": vetapi.OutcomeDenied, "expired": vetapi.OutcomeExpired, "cancelled": vetapi.OutcomeCancelled, "discarded": vetapi.OutcomeDiscarded}[s.status]
			if outcome == "" {
				outcome = vetapi.OutcomeExpired
			}
			by := vetapi.BySystem
			if outcome == vetapi.OutcomeDenied || outcome == vetapi.OutcomeDiscarded {
				by = vetapi.ByOwnerTap
			}
			if send(outcome, by, 0) {
				_ = q.UpdateVetObject(ctx, o.Kind, o.ObjectID, outcome, by, true, now)
			}
		}
	}
}
