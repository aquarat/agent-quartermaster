// Package vet is the vetting service of LLM vetting, Phase 1 (shadow votes): `aqmasd vet`. The
// broker sends it a structured description of every request over a Unix socket; it asks three
// LLM vetters for a risk verdict, logs the exact inputs and outputs to its own SQLite database,
// stores the owner's decisions as labels and answers the Shadow page's queries. Nothing it does
// can influence a decision: it has no way to write to the broker. docs/LLM-VETTING.md is the
// design and docs/API.md, "LLM vetting (shadow mode)", the contract.
package vet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// queueSize bounds each vetter's queue. A live call that finds it full is logged as stale.
const queueSize = 4096

// Options are the knobs tests turn; the zero value is production.
type Options struct {
	Logger *slog.Logger
	// Now is the clock for stored times, budget periods, staleness and retention.
	Now func() time.Time
	// RetryDelay is the pause before the one retry (default 2 s).
	RetryDelay time.Duration
	// ModelsCheckEvery is how often the local /v1/models check is repeated (default 1 h).
	ModelsCheckEvery time.Duration
	// RetentionEvery and VacuumEvery schedule the retention purge (default 1 h) and VACUUM
	// (default 24 h).
	RetentionEvery time.Duration
	VacuumEvery    time.Duration
	// Ready, if set, is called once the socket is listening.
	Ready func()
}

// Service is a running vetting service.
type Service struct {
	cfg     *Config
	cfgPath string
	log     *slog.Logger
	db      *sql.DB
	opt     Options
	kill    *killSwitch
	vetters map[string]*vetter   // enabled vetters with a key
	queues  map[string]chan *job // live shadow calls, served first
	replayQ map[string]chan *job // replay and synthetic calls, served when no live call waits
	peers   map[int]bool         // uids allowed on the socket
	shadow  string               // this start's shadow run
	// unavailable: configured vetters that are not called because their credential is missing,
	// and why (fixed at start; a plan vetter's sign-in is checked live instead).
	unavailable map[string]string
	// disabled: vetters the configuration switches off on purpose.
	disabled []string

	mu        sync.Mutex
	settings  *vetapi.Settings // nil until the broker's first push
	lastOK    map[string]string
	lastError map[string]string
	runs      map[string]*runState
	dropped   int

	signIns signIns // ChatGPT sign-ins started from the Shadow votes page
	models  modelsCache

	workers sync.WaitGroup
	feeders sync.WaitGroup
	stop    chan struct{}
}

// runState is the in-memory state of a replay or synthetic run.
type runState struct {
	id         string
	maxCost    int64 // micro-USD, 0 = none
	cost       atomic.Int64
	pending    atomic.Int64
	fed        atomic.Bool
	stopped    atomic.Bool
	finishOnce sync.Once
}

// job is one queued call.
type job struct {
	run      string
	rs       *runState // nil for the shadow run
	inputID  string
	scope    string
	input    []byte
	vetter   string
	prompt   string
	model    string
	params   map[string]string
	queuedAt time.Time
}

// New opens the database, reads the keys and prepares the vetters. It does not listen yet.
func New(cfgPath string, opt Options) (*Service, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	if opt.Logger == nil {
		opt.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.RetryDelay == 0 {
		opt.RetryDelay = 2 * time.Second
	}
	if opt.ModelsCheckEvery == 0 {
		opt.ModelsCheckEvery = time.Hour
	}
	if opt.RetentionEvery == 0 {
		opt.RetentionEvery = time.Hour
	}
	if opt.VacuumEvery == 0 {
		opt.VacuumEvery = 24 * time.Hour
	}
	s := &Service{cfg: cfg, cfgPath: cfgPath, log: opt.Logger, opt: opt,
		kill:    &killSwitch{path: cfgPath, log: opt.Logger},
		vetters: map[string]*vetter{}, queues: map[string]chan *job{}, replayQ: map[string]chan *job{},
		lastOK: map[string]string{}, lastError: map[string]string{}, runs: map[string]*runState{},
		stop: make(chan struct{}), unavailable: map[string]string{},
		models: modelsCache{at: map[string]time.Time{}, list: map[string]vetapi.ModelList{}}}
	for _, vs := range cfg.vetters() {
		if !vs.enabled {
			s.log.Info("vetter disabled in the configuration", "vetter", vs.name)
			s.disabled = append(s.disabled, vs.name)
			continue
		}
		var key string
		if vs.tokenFile != "" {
			// The ChatGPT plan: registered whether or not it is signed in. It is not called (and
			// leaves no rows) while it is not; a sign-in is picked up from the file at once.
			if _, _, err := readTokenFile(vs.tokenFile); err != nil {
				s.log.Info("vetter is not signed in to ChatGPT yet: not called until it is", "vetter", vs.name, "err", err)
			}
		} else {
			key, err = readKey(vs.keyRef)
			if err != nil || key == "" {
				s.log.Warn("vetter has no key: not called", "vetter", vs.name, "err", err)
				s.unavailable[vs.name] = "no API key: the key file is missing or empty"
				continue
			}
		}
		v, err := newVetter(vs, key, cfg.EgressProxy)
		if err != nil {
			return nil, err
		}
		if vs.tokenFile != "" {
			v.chatgpt = &chatgptAuth{path: vs.tokenFile, issuer: vs.authURL, client: v.client, now: opt.Now, log: opt.Logger}
		}
		s.vetters[vs.name] = v
		s.queues[vs.name] = make(chan *job, queueSize)
		s.replayQ[vs.name] = make(chan *job, 64)
	}
	if s.peers, err = cfg.peerUIDs(); err != nil {
		return nil, err
	}
	s.kill.Enabled()
	s.db, err = openDB(cfg.DB)
	if err != nil {
		return nil, err
	}
	now := s.now()
	// Runs left running by an earlier process are over.
	if _, err := s.db.Exec(`UPDATE runs SET state = CASE kind WHEN 'shadow' THEN 'done' ELSE 'stopped' END WHERE state = 'running'`); err != nil {
		s.db.Close()
		return nil, err
	}
	s.shadow = newRunID(now)
	snap, _ := json.Marshal(s.snapshot())
	if _, err := s.db.Exec(`INSERT INTO runs(id, kind, started_at, started_by, note, config_json, state) VALUES(?,?,?,?,?,?,?)`,
		s.shadow, vetapi.RunShadow, ts(now), "service", "live shadow votes", string(snap), "running"); err != nil {
		s.db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Service) now() time.Time { return s.opt.Now() }

// snapshot is the configuration recorded with the shadow run (no keys: Config never holds one).
func (s *Service) snapshot() any {
	type prompt struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	}
	var ps []prompt
	for _, p := range vetapi.Prompts {
		_, sum, _ := PromptText(p)
		ps = append(ps, prompt{p, sum})
	}
	vs := []string{}
	for _, n := range vetapi.Vetters {
		if s.vetters[n] != nil {
			vs = append(vs, n)
		}
	}
	return map[string]any{"config": s.cfg.redacted(), "vetters": vs, "prompts": ps}
}

// Serve runs the vetting service with the configuration at cfgPath until ctx ends. It is what
// `aqmasd vet serve` runs (after refusing root); tests call it directly.
func Serve(ctx context.Context, cfgPath string, opt Options) error {
	s, err := New(cfgPath, opt)
	if err != nil {
		return err
	}
	return s.Run(ctx)
}

// Run serves until ctx ends, then closes the service. Under systemd socket activation it takes
// over the sockets systemd made (the broker's root:aqmas socket and the operator socket);
// otherwise it creates its own (tests, a start by hand).
func (s *Service) Run(ctx context.Context) error {
	defer s.close()
	lns, err := activationListeners()
	if err != nil {
		return err
	}
	activated := len(lns) > 0
	if !activated {
		sock, err := listenSocket(s.cfg.Socket, s.cfg.SocketGroup, 0o660)
		if err != nil {
			return err
		}
		lns = append(lns, sock)
		if op := s.cfg.OperatorSocket; op != "" && op != s.cfg.Socket {
			opl, err := listenSocket(op, "", 0o600)
			if err != nil {
				sock.Close()
				return err
			}
			lns = append(lns, opl)
		}
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn)}
	for name, v := range s.vetters {
		for range v.concurrency {
			s.workers.Add(1)
			go s.worker(name)
		}
	}
	s.workers.Add(1)
	go s.housekeeping()
	errc := make(chan error, len(lns))
	for _, l := range lns {
		ln := &peerListener{Listener: l, allowed: s.peers, log: s.log}
		go func() { errc <- srv.Serve(ln) }()
	}
	s.log.Info("vetting service listening", "socket", s.cfg.Socket, "socket_activation", activated, "listeners", len(lns), "vetters", len(s.vetters), "run", s.shadow)
	if s.opt.Ready != nil {
		s.opt.Ready()
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(sctx)
	cancel()
	if !activated {
		_ = os.Remove(s.cfg.Socket)
		if s.cfg.OperatorSocket != "" {
			_ = os.Remove(s.cfg.OperatorSocket)
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func (s *Service) close() {
	close(s.stop)
	s.feeders.Wait()
	s.workers.Wait()
	if v, ok := s.planVetter(); ok {
		// A renewed sign-in held only in memory must not die with the process unrevoked.
		ctx, cancel := context.WithTimeout(context.Background(), chatgptRevokeBound+time.Second)
		v.chatgpt.flush(ctx)
		cancel()
	}
	_, _ = s.db.Exec(`UPDATE runs SET state = CASE kind WHEN 'shadow' THEN 'done' ELSE 'stopped' END WHERE state = 'running'`)
	s.db.Close()
	s.log.Info("vetting service stopped")
}

// listenSocket removes a stale socket file, listens, and sets the mode and the group.
func listenSocket(path, group string, mode os.FileMode) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(true)
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("socket_group: %w", err)
		}
		gid, err := strconv.Atoi(g.Gid)
		if err == nil {
			err = os.Chown(path, -1, gid)
		}
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("socket_group: %w", err)
		}
	}
	return ln, nil
}

// currentSettings returns the pushed settings (nil before the first push).
func (s *Service) currentSettings() *vetapi.Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

func scopeSetting(set *vetapi.Settings, scope string) *vetapi.ScopeSetting {
	if set == nil {
		return nil
	}
	for i := range set.Scopes {
		if set.Scopes[i].Scope == scope {
			return &set.Scopes[i]
		}
	}
	return nil
}

// promptsFor lists the prompts an input is judged with: story/1 only when it carries claims
// and its scope does not withhold the reason.
func promptsFor(fields map[string]json.RawMessage, sc *vetapi.ScopeSetting, want []string) []string {
	var out []string
	withheld := sc != nil && slices.Contains(sc.Withheld, vetapi.GroupReason)
	if w, ok := fields["withheld"]; ok {
		var groups []string
		if json.Unmarshal(w, &groups) == nil && slices.Contains(groups, vetapi.GroupReason) {
			withheld = true
		}
	}
	for _, p := range vetapi.Prompts {
		if len(want) > 0 && !slices.Contains(want, p) {
			continue
		}
		if p == vetapi.PromptStory && (withheld || !hasClaims(fields)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// enqueueLive queues the shadow calls for a freshly accepted input.
func (s *Service) enqueueLive(inputID, scope string, raw []byte, fields map[string]json.RawMessage, sc vetapi.ScopeSetting) {
	now := s.now()
	for _, name := range vetapi.Vetters {
		v := s.vetters[name]
		if v == nil || !slices.Contains(sc.Vetters, name) || !v.callable() {
			continue
		}
		for _, p := range promptsFor(fields, &sc, nil) {
			j := &job{run: s.shadow, inputID: inputID, scope: scope, input: raw, vetter: name, prompt: p,
				model: v.model, params: v.params, queuedAt: now}
			select {
			case s.queues[name] <- j:
			default:
				s.mu.Lock()
				s.dropped++
				s.mu.Unlock()
				s.record(j, &callRow{Outcome: "skipped", SkipReason: "stale"}, now)
			}
		}
	}
}

// permitted reports whether a call of vetter for an input may be sent under the settings in
// force now: root's switch and the owner's, the input's scope in shadow mode and allowing the
// vetter, and the input withholding at least every field group the scope withholds now (an
// input built under wider settings is not sent). Live calls queued before a push that narrowed
// things and replays are both held to it.
func (s *Service) permitted(set *vetapi.Settings, scope, vetterName string, fields map[string]json.RawMessage) bool {
	if !s.kill.Enabled() || set == nil || !set.Enabled {
		return false
	}
	sc := scopeSetting(set, scope)
	if sc == nil || sc.Mode != vetapi.ModeShadow || !slices.Contains(sc.Vetters, vetterName) {
		return false
	}
	var withheld []string
	if w, ok := fields["withheld"]; ok && json.Unmarshal(w, &withheld) != nil {
		return false
	}
	for _, g := range sc.Withheld {
		if !slices.Contains(withheld, g) {
			return false
		}
	}
	return true
}

// worker serves one vetter: a live call whenever one waits, else a replay call.
func (s *Service) worker(name string) {
	defer s.workers.Done()
	live, replay := s.queues[name], s.replayQ[name]
	run := func(j *job) {
		s.execute(j)
		if j.rs != nil {
			s.jobDone(j.rs)
		}
	}
	for {
		select {
		case <-s.stop:
			return
		case j := <-live:
			run(j)
			continue
		default:
		}
		select {
		case <-s.stop:
			return
		case j := <-live:
			run(j)
		case j := <-replay:
			run(j)
		}
	}
}

// execute runs one call and records it, whatever happens. Each HTTP attempt is its own row.
func (s *Service) execute(j *job) {
	v := s.vetters[j.vetter]
	now := s.now()
	if !v.callable() {
		// Signed out of ChatGPT since the call was queued: like a vetter that is not there.
		return
	}
	skip := func(reason string) { s.record(j, &callRow{Outcome: "skipped", SkipReason: reason}, now) }
	fields, err := inputFields(j.input)
	if err != nil {
		s.record(j, &callRow{Outcome: "schema"}, now)
		return
	}
	set := s.currentSettings()
	switch {
	case !s.permitted(set, j.scope, j.vetter, fields):
		skip("disabled")
		return
	case now.Sub(j.queuedAt) > time.Duration(s.cfg.MaxQueueAgeSeconds)*time.Second:
		skip("stale")
		return
	case j.rs != nil && j.rs.stopped.Load():
		skip("budget")
		return
	}
	var price pricing
	if v.cloud() {
		price = s.priceOf(v, j.model)
	}
	switch {
	case v.chatgpt != nil:
		// On the plan: no money cost, no cap, and no model check (its token is sent to the
		// Responses API only).
	case v.cloud():
		// Without a price the call's cost is unknown. That is logged as such, unless a cost
		// limit applies (the provider's cap, a replay's maximum): a limit that cannot count
		// the call must not let it through (decision 261201-100000-03).
		if !price.known() && (s.capOf(j.vetter) > 0 || (j.rs != nil && j.rs.maxCost > 0)) {
			skip("price")
			return
		}
		if s.overBudget(j.vetter, now) {
			if j.rs != nil {
				j.rs.stopped.Store(true)
			}
			skip("budget")
			return
		}
	default:
		listed, err := v.checkModel(context.Background(), j.model, now, s.opt.ModelsCheckEvery)
		if err != nil {
			s.noteError(j.vetter, err.Error())
			s.record(j, &callRow{Outcome: "http"}, now)
			return
		}
		if !listed {
			s.noteError(j.vetter, "model "+j.model+" is not listed by the server")
			s.record(j, &callRow{Outcome: "model-mismatch"}, now)
			return
		}
	}
	system, _, _ := PromptText(j.prompt)
	user, err := userMessage(j.input, j.prompt, j.vetter, set)
	if err != nil {
		s.record(j, &callRow{Outcome: "schema"}, now)
		return
	}
	body, err := v.buildBody(j.model, j.params, system, user)
	if err != nil {
		s.record(j, &callRow{Outcome: "schema"}, now)
		return
	}
	for attempt := 1; ; attempt++ {
		startedAt, start := s.now(), time.Now()
		x := v.do(context.Background(), http.MethodPost, v.endpoint(), body)
		res := s.attempt(j, v, price, body, x, start, startedAt)
		// A refused plan token (expired early, or revoked and re-signed) is refreshed once; the
		// request was not processed, so a second attempt cannot double it. A 401 that says the
		// account or the request is not eligible is final: refreshing cannot change it.
		reauth := v.chatgpt != nil && x.err == nil && x.status == http.StatusUnauthorized && !planRefusal(x.body)
		if reauth {
			v.chatgpt.invalidate(x.bearer)
		}
		if attempt == 1 && (v.retryable(x) || reauth) {
			select {
			case <-time.After(s.opt.RetryDelay):
			case <-s.stop:
				return
			}
			// The settings, the budget and the run may have changed meanwhile. The plan has no
			// money budget (its calls cost 0), so an OpenAI cap never stops its retry.
			if !s.permitted(s.currentSettings(), j.scope, j.vetter, fields) || (j.rs != nil && j.rs.stopped.Load()) ||
				(v.cloud() && v.chatgpt == nil && s.overBudget(j.vetter, s.now())) {
				return
			}
			continue
		}
		if res.outcome == "ok" {
			s.mu.Lock()
			s.lastOK[j.vetter] = ts(s.now())
			s.mu.Unlock()
		}
		return
	}
}

// attempt records one HTTP attempt as a row (exact bytes, usage and cost when the answer
// carries them) and counts its cost against the run.
func (s *Service) attempt(j *job, v *vetter, price pricing, body []byte, x exchange, start, startedAt time.Time) result {
	row := &callRow{RequestJSON: string(body), ResponseJSON: string(x.body), HTTPStatus: x.status, TLSPeerSHA256: x.tlsPeer,
		LatencyMS: int(time.Since(start) / time.Millisecond)}
	var res result
	switch {
	case x.timedOut:
		res.outcome, res.errText = "timeout", "timeout"
	case x.signIn:
		// Nothing was sent: the row keeps the body that would have been, for a replay.
		res.outcome, res.errText = "http", x.err.Error()
	case x.err != nil:
		res.outcome, res.errText = "http", "request failed"
	case x.status != http.StatusOK:
		res.outcome, res.errText = "http", fmt.Sprintf("HTTP %d", x.status)
	default:
		res = v.interpret(j.model, x.body)
	}
	if res.outcome == "http" && len(x.body) > 0 {
		// An error answer may still report usage (and so cost).
		u := v.interpret(j.model, x.body)
		res.providerID, res.inTok, res.outTok, res.cacheRead, res.cacheWrite = u.providerID, u.inTok, u.outTok, u.cacheRead, u.cacheWrite
	}
	row.Outcome = res.outcome
	row.ModelReturned, row.ProviderRequestID, row.StopReason = res.modelReturned, res.providerID, res.stopReason
	row.InputTokens, row.OutputTokens, row.CacheReadTokens, row.CacheWriteTokens = res.inTok, res.outTok, res.cacheRead, res.cacheWrite
	if v.cloud() {
		var known bool
		billed := res
		if unanswered(x) && res.inTok+res.outTok+res.cacheRead+res.cacheWrite == 0 {
			// The provider may have done the work and billed it, and nothing says for how
			// much. Never 0: the most it can have been (a token per byte sent, every output
			// token allowed), so that a cap or a replay's limit can only overcount. The row's
			// token columns stay as reported: empty.
			billed = result{inTok: len(body), outTok: v.outputLimit(j.params)}
		}
		row.CostMicroUSD, known = costOf(j.vetter, price, billed)
		row.CostUnknown = !known
		row.PriceVersion = price.version()
	}
	if res.verdict != nil {
		c, _ := json.Marshal(res.verdict.Concerns)
		row.Risk, row.ConcernsJSON, row.Story, row.Note = res.verdict.Risk, string(c), res.verdict.Story, res.verdict.Note
	}
	s.record(j, row, startedAt)
	if res.outcome != "ok" {
		if res.errText == "" {
			res.errText = res.outcome
		}
		s.noteError(j.vetter, res.errText)
	}
	s.log.Debug("vet call", "vetter", j.vetter, "prompt", j.prompt, "input", j.inputID, "outcome", res.outcome, "latency_ms", row.LatencyMS)
	if j.rs != nil {
		total := j.rs.cost.Add(row.CostMicroUSD)
		if j.rs.maxCost > 0 && total >= j.rs.maxCost {
			j.rs.stopped.Store(true)
		}
	}
	return res
}

func (s *Service) noteError(vetterName, text string) {
	s.mu.Lock()
	s.lastError[vetterName] = ts(s.now()) + " " + text
	s.mu.Unlock()
}

// capOf is a cloud provider's monthly cap in USD as last pushed (0: none).
func (s *Service) capOf(vetterName string) int {
	set := s.currentSettings()
	if set == nil {
		return 0
	}
	return max(set.Caps[vetterName], 0)
}

// overBudget reports whether a cloud provider has reached its cap this month or a tenth of it
// today. Caps are optional; 0 or absent is none.
func (s *Service) overBudget(vetterName string, now time.Time) bool {
	c := s.capOf(vetterName)
	if c <= 0 {
		return false
	}
	capMicro := int64(c) * 1_000_000
	month, day, err := spendMicro(context.Background(), s.db, vetterName, now)
	if err != nil {
		s.log.Warn("spend query failed: provider treated as over budget", "vetter", vetterName, "err", err)
		return true
	}
	return month >= capMicro || day*10 >= capMicro
}

// record writes a call row, filling the job's columns.
func (s *Service) record(j *job, r *callRow, startedAt time.Time) {
	r.ID = newID()
	r.InputID, r.RunID, r.Vetter, r.Prompt = j.inputID, j.run, j.vetter, j.prompt
	_, r.PromptSHA256, _ = PromptText(j.prompt)
	r.QueuedAt, r.StartedAt = ts(j.queuedAt), ts(startedAt)
	r.ModelRequested = j.model
	if v := s.vetters[j.vetter]; v != nil {
		r.ModelDigest = v.modelDigest
	}
	p, _ := json.Marshal(j.params)
	r.ParamsJSON = string(p)
	if err := insertCall(context.Background(), s.db, r); err != nil {
		s.log.Error("recording a call failed", "vetter", j.vetter, "input", j.inputID, "err", err)
	}
}

// jobDone counts a run's finished job and closes the run when it was the last.
func (s *Service) jobDone(rs *runState) {
	if rs.pending.Add(-1) == 0 && rs.fed.Load() {
		s.finishRun(rs)
	}
}

func (s *Service) finishRun(rs *runState) {
	rs.finishOnce.Do(func() {
		state := "done"
		if rs.stopped.Load() {
			state = "stopped"
		}
		if _, err := s.db.Exec(`UPDATE runs SET state = ? WHERE id = ?`, state, rs.id); err != nil {
			s.log.Error("closing a run failed", "run", rs.id, "err", err)
		}
		s.log.Info("run finished", "run", rs.id, "state", state)
	})
}

// housekeeping applies retention hourly and vacuums daily.
func (s *Service) housekeeping() {
	defer s.workers.Done()
	ret := time.NewTicker(s.opt.RetentionEvery)
	vac := time.NewTicker(s.opt.VacuumEvery)
	defer ret.Stop()
	defer vac.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ret.C:
			if res, err := s.applyRetention(context.Background()); err != nil {
				s.log.Error("retention failed", "err", err)
			} else if res.Inputs+res.Labels > 0 {
				s.log.Info("retention", "inputs", res.Inputs, "calls", res.Calls, "labels", res.Labels)
			}
		case <-vac.C:
			if err := s.vacuum(); err != nil {
				s.log.Error("vacuum failed", "err", err)
			}
		}
	}
}

func (s *Service) vacuum() error {
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	_, err := s.db.Exec(`VACUUM`)
	return err
}

// health builds GET /v1/health.
func (s *Service) health(ctx context.Context) (vetapi.Health, error) {
	h := vetapi.Health{ConfigEnabled: s.kill.Enabled(), Queue: map[string]int{}, LastOK: map[string]string{},
		LastError: map[string]string{}, Models: map[string]string{}, Spend: map[string]vetapi.Spend{}}
	s.mu.Lock()
	if s.settings != nil {
		h.Enabled = s.settings.Enabled
	}
	h.Dropped = s.dropped
	for k, v := range s.lastOK {
		h.LastOK[k] = v
	}
	for k, v := range s.lastError {
		h.LastError[k] = v
	}
	var caps map[string]int
	if s.settings != nil {
		caps = s.settings.Caps
	}
	s.mu.Unlock()
	for name, v := range s.vetters {
		h.Queue[name] = len(s.queues[name]) + len(s.replayQ[name])
		h.Models[name] = v.model
		if v.cloud() {
			if h.Auth == nil {
				h.Auth, h.Prices = map[string]string{}, map[string]vetapi.PriceInfo{}
			}
			h.Auth[name] = AuthKey
			if v.chatgpt != nil {
				h.Auth[name] = AuthChatGPT
			}
			h.Prices[name] = s.priceOf(v, v.model).info()
		}
	}
	if len(s.unavailable) > 0 {
		h.Unavailable = maps.Clone(s.unavailable)
	}
	if len(s.disabled) > 0 {
		h.Disabled = slices.Clone(s.disabled)
	}
	if v := s.vetters[vetapi.VetterOpenAI]; v != nil && v.chatgpt != nil {
		h.ChatGPT = v.chatgpt.status()
		if !h.ChatGPT.SignedIn {
			if h.Unavailable == nil {
				h.Unavailable = map[string]string{}
			}
			h.Unavailable[vetapi.VetterOpenAI] = "not signed in to ChatGPT"
			if h.ChatGPT.Error != "" && h.ChatGPT.Error != "not signed in" {
				h.Unavailable[vetapi.VetterOpenAI] = "ChatGPT sign-in: " + h.ChatGPT.Error
			}
		}
	}
	now := s.now()
	for _, p := range []string{vetapi.VetterAnthropic, vetapi.VetterOpenAI} {
		month, day, err := spendMicro(ctx, s.db, p, now)
		if err != nil {
			return h, err
		}
		unknown, err := unknownCostCalls(ctx, s.db, p, now)
		if err != nil {
			return h, err
		}
		c := float64(max(caps[p], 0))
		h.Spend[p] = vetapi.Spend{MonthUSD: float64(month) / 1e6, CapUSD: c, DayUSD: float64(day) / 1e6, DayCapUSD: c / 10, UnknownCostCalls: unknown}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM inputs), (SELECT COUNT(*) FROM calls)`).Scan(&h.Inputs, &h.Calls); err != nil {
		return h, err
	}
	return h, nil
}
