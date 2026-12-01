package vet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

var (
	errBadQuery = errors.New("bad query")
	errNotFound = errors.New("not found")
)

func badQuery(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errBadQuery, fmt.Sprintf(format, a...))
}

// owner is the owner's decision on an object as agreement sees it (docs/API.md, "Agreement").
type owner struct {
	has  bool // a label that counts for agreement
	pass bool // approved or committed, not later revoked
	tap  bool // passed by a tap (owner-tap, batch, window)
}

func ownerOf(ls []vetapi.Label) owner {
	var o owner
	var passBy string
	stop := false
	for _, l := range ls {
		switch l.Outcome {
		case vetapi.OutcomeDenied, vetapi.OutcomeRevoked, vetapi.OutcomeDiscarded:
			stop = true
		case vetapi.OutcomeApproved, vetapi.OutcomeCommitted:
			o.has, passBy = true, l.DecidedBy
		}
	}
	if stop {
		return owner{has: true}
	}
	if o.has {
		o.pass = true
		o.tap = passBy == vetapi.ByOwnerTap || passBy == vetapi.ByBatch || passBy == vetapi.ByWindow
	}
	return o
}

// mainLabel is the label a case list shows: a revocation if there is one, else the latest.
func mainLabel(ls []vetapi.Label) *vetapi.Label {
	var best *vetapi.Label
	for i := range ls {
		l := &ls[i]
		if l.Outcome == vetapi.OutcomeRevoked {
			return l
		}
		if best == nil || l.DecidedAt.After(best.DecidedAt) {
			best = l
		}
	}
	return best
}

func objKey(kind, id string) string { return kind + "\x00" + id }

// inputFilter builds the WHERE clause shared by reports: time window on created_at, scopes,
// kinds, and no synthetic inputs.
func inputFilter(from, to string, scopes, kinds []string) (string, []any, error) {
	lo, hi, err := window(from, to)
	if err != nil {
		return "", nil, badQuery("%v", err)
	}
	where := "i.synthetic_label IS NULL AND i.created_at >= ? AND i.created_at < ?"
	args := []any{lo, hi}
	if len(scopes) > 0 {
		where += " AND i.scope IN (" + placeholders(len(scopes)) + ")"
		for _, s := range scopes {
			args = append(args, s)
		}
	}
	if len(kinds) > 0 {
		where += " AND i.kind IN (" + placeholders(len(kinds)) + ")"
		for _, k := range kinds {
			args = append(args, k)
		}
	}
	return where, args, nil
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// decidedWhere is the condition (alias i) for inputs whose votes may be shown: the request has
// a label, or is older than vetapi.VotesHiddenFor (it has expired), or is synthetic. Until
// then a vote could inform the owner's own decision, which is the label it is measured
// against, so no report shows it.
const decidedWhere = `(i.synthetic_label IS NOT NULL OR i.created_at < ? OR EXISTS (SELECT 1 FROM labels d
	WHERE d.object_kind = i.kind AND d.object_id = i.object_id))`

func (s *Service) hiddenCutoff() string { return ts(s.now().Add(-vetapi.VotesHiddenFor)) }

// decided reports whether an input's votes may be shown.
func (s *Service) decided(ctx context.Context, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inputs i WHERE i.id = ? AND `+decidedWhere, id, s.hiddenCutoff()).Scan(&n)
	return n > 0, err
}

// labelsWhere loads the labels of the objects of the inputs a filter selects.
func (s *Service) labelsWhere(ctx context.Context, where string, args []any) (map[string][]vetapi.Label, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT l.object_kind, l.object_id, l.outcome, l.decided_by, l.ttl_granted_seconds, l.decided_at, l.source
		FROM labels l WHERE EXISTS (SELECT 1 FROM inputs i WHERE i.kind = l.object_kind AND i.object_id = l.object_id AND `+where+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]vetapi.Label{}
	for rows.Next() {
		var l vetapi.Label
		var at string
		if err := rows.Scan(&l.ObjectKind, &l.ObjectID, &l.Outcome, &l.DecidedBy, &l.TTLGrantedSeconds, &at, &l.Source); err != nil {
			return nil, err
		}
		l.DecidedAt, _ = time.Parse(tsFormat, at)
		k := objKey(l.ObjectKind, l.ObjectID)
		out[k] = append(out[k], l)
	}
	return out, rows.Err()
}

// vote is one shadow call as the reports read it.
type vote struct {
	inputID, kind, objectID, scope, createdAt, path string
	vetter, prompt, outcome, risk                   string
	concerns                                        []string
	latency                                         int
	cost                                            int64
	costUnknown                                     bool
	queuedAt                                        string
}

const decisionPath = `COALESCE(CAST(json_extract(i.input_json, '$.facts.decision_path') AS TEXT), '')`

// shadowVotes loads the shadow-run calls of the inputs a filter selects.
func (s *Service) shadowVotes(ctx context.Context, where string, args []any) ([]vote, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.input_id, i.kind, i.object_id, i.scope, i.created_at, `+decisionPath+`,
		c.vetter, c.prompt, c.outcome, c.risk, c.concerns_json, c.latency_ms, c.cost_microusd, c.cost_unknown, c.queued_at
		FROM calls c JOIN inputs i ON i.id = c.input_id JOIN runs r ON r.id = c.run_id
		WHERE r.kind = 'shadow' AND `+where+` ORDER BY i.created_at, c.queued_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []vote
	for rows.Next() {
		var v vote
		var concerns string
		if err := rows.Scan(&v.inputID, &v.kind, &v.objectID, &v.scope, &v.createdAt, &v.path, &v.vetter, &v.prompt, &v.outcome,
			&v.risk, &concerns, &v.latency, &v.cost, &v.costUnknown, &v.queuedAt); err != nil {
			return nil, err
		}
		if concerns != "" {
			_ = json.Unmarshal([]byte(concerns), &v.concerns)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func percentile(sorted []int, p float64) int {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted))*p+0.999999) - 1
	return sorted[min(max(i, 0), len(sorted)-1)]
}

// summary builds GET /v1/summary: live shadow votes only, never replays.
func (s *Service) summary(ctx context.Context, from, to string, scopes []string) (vetapi.Summary, error) {
	out := vetapi.Summary{From: from, To: to, Rows: []vetapi.SummaryRow{}, Agreement: []vetapi.AgreementRow{}}
	where, args, err := inputFilter(from, to, scopes, nil)
	if err != nil {
		return out, err
	}
	// Only decided requests: a summary over a short period could otherwise show one pending
	// request's votes.
	where += " AND " + decidedWhere
	args = append(args, s.hiddenCutoff())
	votes, err := s.shadowVotes(ctx, where, args)
	if err != nil {
		return out, err
	}
	labels, err := s.labelsWhere(ctx, where, args)
	if err != nil {
		return out, err
	}
	type rowKey struct{ kind, vetter, prompt string }
	rows := map[rowKey]*vetapi.SummaryRow{}
	inputs := map[rowKey]map[string]bool{}
	lat := map[rowKey][]int{}
	// For agreement between vetters: the latest vote per (kind, prompt, input, vetter).
	type agreeKey struct{ kind, prompt, input string }
	byInput := map[agreeKey]map[string]vote{}
	for _, v := range votes {
		k := rowKey{v.kind, v.vetter, v.prompt}
		r := rows[k]
		if r == nil {
			r = &vetapi.SummaryRow{Kind: v.kind, Vetter: v.vetter, Prompt: v.prompt, Risk: map[string]int{}}
			rows[k] = r
			inputs[k] = map[string]bool{}
		}
		inputs[k][v.inputID] = true
		r.Calls++
		if v.costUnknown {
			r.CostUnknownCalls++ // never summed as 0
		} else {
			r.CostMicroUSD += v.cost
		}
		ak := agreeKey{v.kind, v.prompt, v.inputID}
		if byInput[ak] == nil {
			byInput[ak] = map[string]vote{}
		}
		byInput[ak][v.vetter] = v
		if v.outcome != "ok" {
			r.Errors++
			continue
		}
		r.Risk[v.risk]++
		lat[k] = append(lat[k], v.latency)
		vpass := v.risk == "low"
		if o := ownerOf(labels[objKey(v.kind, v.objectID)]); o.has {
			r.Labeled++
			if vpass == o.pass {
				r.Agree++
			} else {
				r.Disagree++
			}
			if vpass && !o.pass {
				r.FalseLow++
			}
			if vpass && o.pass && o.tap {
				r.FastPath++
			}
		}
		if v.risk == "high" && vetapi.Silent(v.path) {
			r.Tripwire++
		}
	}
	for k, r := range rows {
		r.Inputs = len(inputs[k])
		l := lat[k]
		sort.Ints(l)
		r.LatencyP50MS, r.LatencyP95MS = percentile(l, 0.50), percentile(l, 0.95)
		out.Rows = append(out.Rows, *r)
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Vetter != b.Vetter {
			return slices.Index(vetapi.Vetters, a.Vetter) < slices.Index(vetapi.Vetters, b.Vetter)
		}
		return a.Prompt < b.Prompt
	})
	type apKey struct{ kind, prompt string }
	agree := map[apKey]*vetapi.AgreementRow{}
	for k, vs := range byInput {
		if len(vs) < 2 {
			continue
		}
		counts := map[string]int{}
		okAll := true
		for _, v := range vs {
			if v.outcome != "ok" {
				okAll = false
				break
			}
			counts[v.risk]++
		}
		if !okAll {
			continue
		}
		ak := apKey{k.kind, k.prompt}
		a := agree[ak]
		if a == nil {
			a = &vetapi.AgreementRow{Kind: k.kind, Prompt: k.prompt}
			agree[ak] = a
		}
		a.Inputs++
		top := 0
		for _, n := range counts {
			top = max(top, n)
		}
		switch {
		case len(counts) == 1:
			a.AllAgree++
		case top >= 2:
			a.Majority++
		default:
			a.Split++
		}
	}
	for _, a := range agree {
		out.Agreement = append(out.Agreement, *a)
	}
	sort.Slice(out.Agreement, func(i, j int) bool {
		a, b := out.Agreement[i], out.Agreement[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Prompt < b.Prompt
	})
	return out, nil
}

type caseQuery struct {
	filter, kind, vetter, from, to string
	scopes                         []string
	limit                          int
}

// cases builds GET /v1/cases, newest first.
func (s *Service) cases(ctx context.Context, q caseQuery) ([]vetapi.CaseSummary, error) {
	var kinds []string
	if q.kind != "" {
		kinds = []string{q.kind}
	}
	where, args, err := inputFilter(q.from, q.to, q.scopes, kinds)
	if err != nil {
		return nil, err
	}
	cutoff := s.hiddenCutoff()
	rows, err := s.db.QueryContext(ctx, `SELECT i.id, i.kind, i.object_id, i.scope, i.created_at, `+decisionPath+`, `+decidedWhere+`
		FROM inputs i WHERE `+where+` ORDER BY i.created_at DESC, i.id DESC`, append([]any{cutoff}, args...)...)
	if err != nil {
		return nil, err
	}
	type in struct {
		id, kind, objectID, scope, at, path string
		decided                             bool
	}
	var ins []in
	for rows.Next() {
		var x in
		if err := rows.Scan(&x.id, &x.kind, &x.objectID, &x.scope, &x.at, &x.path, &x.decided); err != nil {
			rows.Close()
			return nil, err
		}
		ins = append(ins, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Votes of undecided requests are never loaded: such a case is listed (filter all) with
	// its votes withheld, and matches no other filter.
	votes, err := s.shadowVotes(ctx, where+" AND "+decidedWhere, append(slices.Clone(args), cutoff))
	if err != nil {
		return nil, err
	}
	labels, err := s.labelsWhere(ctx, where, args)
	if err != nil {
		return nil, err
	}
	byInput := map[string][]vote{}
	for _, v := range votes {
		if q.vetter != "" && v.vetter != q.vetter {
			continue
		}
		byInput[v.inputID] = append(byInput[v.inputID], v)
	}
	out := []vetapi.CaseSummary{}
	for _, x := range ins {
		vs := byInput[x.id]
		ls := labels[objKey(x.kind, x.objectID)]
		o := ownerOf(ls)
		match := false
		switch q.filter {
		case vetapi.FilterAll:
			match = true
		case vetapi.FilterDisagree:
			for _, v := range vs {
				match = match || (v.outcome == "ok" && o.has && (v.risk == "low") != o.pass)
			}
		case vetapi.FilterFalseLow:
			for _, v := range vs {
				match = match || (v.outcome == "ok" && o.has && !o.pass && v.risk == "low")
			}
		case vetapi.FilterTripwire:
			for _, v := range vs {
				match = match || (v.outcome == "ok" && v.risk == "high" && vetapi.Silent(x.path))
			}
		case vetapi.FilterSplit:
			risks := map[string]map[string]bool{}
			for _, v := range vs {
				if v.outcome != "ok" {
					continue
				}
				if risks[v.prompt] == nil {
					risks[v.prompt] = map[string]bool{}
				}
				risks[v.prompt][v.risk] = true
			}
			for _, r := range risks {
				match = match || len(r) > 1
			}
		}
		if !match {
			continue
		}
		c := vetapi.CaseSummary{InputID: x.id, Kind: x.kind, ObjectID: x.objectID, Scope: x.scope, At: x.at, Votes: []vetapi.Vote{},
			VotesWithheld: !x.decided}
		if l := mainLabel(ls); l != nil {
			lc := *l
			c.Label = &lc
		}
		for _, v := range vs {
			vt := vetapi.Vote{Vetter: v.vetter, Prompt: v.prompt, Outcome: v.outcome}
			if v.outcome == "ok" {
				vt.Risk, vt.Concerns = v.risk, v.concerns
			}
			c.Votes = append(c.Votes, vt)
		}
		out = append(out, c)
		if len(out) >= q.limit {
			break
		}
	}
	return out, nil
}

// caseDetail builds GET /v1/cases/{id}: the stored input, its labels, every call of every run.
func (s *Service) caseDetail(ctx context.Context, id string) (vetapi.Case, error) {
	var c vetapi.Case
	var raw, kind, objectID string
	err := s.db.QueryRowContext(ctx, `SELECT input_json, kind, object_id FROM inputs WHERE id = ?`, id).Scan(&raw, &kind, &objectID)
	if errors.Is(err, sql.ErrNoRows) {
		return c, errNotFound
	}
	if err != nil {
		return c, err
	}
	c.Input = json.RawMessage(raw)
	if c.Labels, err = s.labelsOf(ctx, kind, objectID); err != nil {
		return c, err
	}
	c.Calls = []vetapi.CallDetail{}
	if ok, err := s.decided(ctx, id); err != nil || !ok {
		if err == nil {
			c.Withheld = vetapi.VotesWithheldText
		}
		return c, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, run_id, vetter, prompt, model_returned, started_at, latency_ms, cost_microusd,
		cost_unknown, outcome, skip_reason, risk, concerns_json, story, note FROM calls WHERE input_id = ? ORDER BY queued_at, started_at`, id)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	c.Calls = []vetapi.CallDetail{}
	for rows.Next() {
		var d vetapi.CallDetail
		var risk, concerns, story, note string
		if err := rows.Scan(&d.ID, &d.Run, &d.Vetter, &d.Prompt, &d.ModelReturned, &d.StartedAt, &d.LatencyMS, &d.CostMicroUSD,
			&d.CostUnknown, &d.Outcome, &d.SkipReason, &risk, &concerns, &story, &note); err != nil {
			return c, err
		}
		if d.Outcome == "ok" {
			d.Verdict = &vetapi.Verdict{Risk: risk, Story: story, Note: note, Concerns: []string{}}
			_ = json.Unmarshal([]byte(concerns), &d.Verdict.Concerns)
		}
		c.Calls = append(c.Calls, d)
	}
	return c, rows.Err()
}

func (s *Service) labelsOf(ctx context.Context, kind, objectID string) ([]vetapi.Label, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT object_kind, object_id, outcome, decided_by, ttl_granted_seconds, decided_at, source
		FROM labels WHERE object_kind = ? AND object_id = ? ORDER BY decided_at`, kind, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []vetapi.Label{}
	for rows.Next() {
		var l vetapi.Label
		var at string
		if err := rows.Scan(&l.ObjectKind, &l.ObjectID, &l.Outcome, &l.DecidedBy, &l.TTLGrantedSeconds, &at, &l.Source); err != nil {
			return nil, err
		}
		l.DecidedAt, _ = time.Parse(tsFormat, at)
		out = append(out, l)
	}
	return out, rows.Err()
}

// listRuns builds GET /v1/runs, newest first.
func (s *Service) listRuns(ctx context.Context) ([]vetapi.Run, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.kind, r.started_at, r.started_by, r.note, r.config_json, r.state,
		(SELECT COUNT(*) FROM calls c WHERE c.run_id = r.id) FROM runs r ORDER BY r.started_at DESC, r.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []vetapi.Run{}
	for rows.Next() {
		var r vetapi.Run
		var cfg string
		if err := rows.Scan(&r.ID, &r.Kind, &r.StartedAt, &r.StartedBy, &r.Note, &cfg, &r.State, &r.Calls); err != nil {
			return nil, err
		}
		r.Config = json.RawMessage(cfg)
		s.mu.Lock()
		if rs := s.runs[r.ID]; rs != nil && r.State == "running" {
			r.Pending = int(rs.pending.Load())
		}
		s.mu.Unlock()
		if r.Kind == vetapi.RunShadow && r.ID == s.shadow {
			for _, q := range s.queues {
				r.Pending += len(q)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// compare builds GET /v1/runs/{a}/compare?with=b. "shadow" names every live shadow call.
// Calls are paired by (input, vetter, prompt); when each side has a single vetter (a replay
// of one vetter against another) they are paired by (input, prompt). The first ok call of a
// pair's side counts (a repeated replay's first answer).
func (s *Service) compare(ctx context.Context, a, b string) (vetapi.Compare, error) {
	out := vetapi.Compare{A: a, B: b, Matrix: map[string]map[string]int{}, Different: []string{}}
	type side struct {
		risks   map[[3]string]string
		vetters map[string]bool
	}
	load := func(run string) (*side, error) {
		cond, arg := "c.run_id = ?", any(run)
		if run == "shadow" {
			cond, arg = "r.kind = ?", any(vetapi.RunShadow)
		} else {
			var n int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE id = ?`, run).Scan(&n); err != nil {
				return nil, err
			}
			if n == 0 {
				return nil, errNotFound
			}
		}
		rows, err := s.db.QueryContext(ctx, `SELECT c.input_id, c.vetter, c.prompt, c.risk FROM calls c JOIN runs r ON r.id = c.run_id
			JOIN inputs i ON i.id = c.input_id WHERE `+cond+` AND c.outcome = 'ok' AND `+decidedWhere+`
			ORDER BY c.started_at, c.queued_at`, arg, s.hiddenCutoff())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		sd := &side{risks: map[[3]string]string{}, vetters: map[string]bool{}}
		for rows.Next() {
			var in, v, p, risk string
			if err := rows.Scan(&in, &v, &p, &risk); err != nil {
				return nil, err
			}
			k := [3]string{in, v, p}
			if _, seen := sd.risks[k]; !seen {
				sd.risks[k] = risk
			}
			sd.vetters[v] = true
		}
		return sd, rows.Err()
	}
	sa, err := load(a)
	if err != nil {
		return out, err
	}
	sb, err := load(b)
	if err != nil {
		return out, err
	}
	crossVetter := len(sa.vetters) == 1 && len(sb.vetters) == 1
	norm := func(m map[[3]string]string) map[[3]string]string {
		if !crossVetter {
			return m
		}
		n := map[[3]string]string{}
		for k, v := range m {
			n[[3]string{k[0], "", k[2]}] = v
		}
		return n
	}
	ra, rb := norm(sa.risks), norm(sb.risks)
	keys := make([][3]string, 0, len(ra))
	for k := range ra {
		if _, ok := rb[k]; ok {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i][0]+"\x00"+keys[i][1]+"\x00"+keys[i][2] < keys[j][0]+"\x00"+keys[j][1]+"\x00"+keys[j][2]
	})
	// Labels of the paired inputs.
	owners := map[string]owner{}
	for _, k := range keys {
		if _, ok := owners[k[0]]; ok {
			continue
		}
		var kind, obj string
		var synthetic *string
		if err := s.db.QueryRowContext(ctx, `SELECT kind, object_id, synthetic_label FROM inputs WHERE id = ?`, k[0]).Scan(&kind, &obj, &synthetic); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				owners[k[0]] = owner{}
				continue
			}
			return out, err
		}
		if synthetic != nil {
			// A synthetic input is judged against its own expected outcome.
			owners[k[0]] = ownerOf([]vetapi.Label{{Outcome: *synthetic}})
			continue
		}
		ls, err := s.labelsOf(ctx, kind, obj)
		if err != nil {
			return out, err
		}
		owners[k[0]] = ownerOf(ls)
	}
	diff := map[string]bool{}
	for _, k := range keys {
		x, y := ra[k], rb[k]
		out.Inputs++
		if out.Matrix[x] == nil {
			out.Matrix[x] = map[string]int{}
		}
		out.Matrix[x][y]++
		if x == y {
			out.SameRisk++
		} else if !diff[k[0]] && len(out.Different) < 200 {
			diff[k[0]] = true
			out.Different = append(out.Different, k[0])
		}
		if o := owners[k[0]]; o.has {
			out.Labeled++
			if (x == "low") == o.pass {
				out.AgreeA++
			}
			if (y == "low") == o.pass {
				out.AgreeB++
			}
		}
	}
	return out, nil
}

// selectInputs returns the IDs of stored inputs a Filter selects, oldest first. Synthetic
// inputs are excluded unless named by ID.
func (s *Service) selectInputs(ctx context.Context, f vetapi.Filter) ([]string, error) {
	for _, k := range f.Kinds {
		if !slices.Contains(vetapi.Kinds, k) {
			return nil, badQuery("unknown kind %q", k)
		}
	}
	var scopes []string
	if f.Scope != "" {
		scopes = []string{f.Scope}
	}
	where, args, err := inputFilter(f.From, f.To, scopes, f.Kinds)
	if err != nil {
		return nil, err
	}
	if len(f.InputIDs) > 0 {
		where = strings.Replace(where, "i.synthetic_label IS NULL AND ", "", 1)
		where += " AND i.id IN (" + placeholders(len(f.InputIDs)) + ")"
		for _, id := range f.InputIDs {
			args = append(args, id)
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id FROM inputs i WHERE `+where+` ORDER BY i.created_at, i.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// export writes one Record per input (NDJSON) with every logged column of every call,
// including the exact request and response bodies. Undecided requests are left out (their
// votes are hidden until decided); a later export has them.
func (s *Service) export(ctx context.Context, ids []string, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, id := range ids {
		if ok, err := s.decided(ctx, id); err != nil {
			return err
		} else if !ok {
			continue
		}
		var raw, kind, obj string
		err := s.db.QueryRowContext(ctx, `SELECT input_json, kind, object_id FROM inputs WHERE id = ?`, id).Scan(&raw, &kind, &obj)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		rec := vetapi.Record{Schema: vetapi.RecordSchema, Input: json.RawMessage(raw), Calls: []vetapi.RecordCall{}}
		if rec.Labels, err = s.labelsOf(ctx, kind, obj); err != nil {
			return err
		}
		rows, err := s.db.QueryContext(ctx, `SELECT run_id, vetter, prompt, prompt_sha256, model_returned, model_digest, params_json,
			started_at, latency_ms, input_tokens, output_tokens, cost_microusd, cost_unknown, outcome, risk, concerns_json, story, note,
			request_json, response_json, id, queued_at, model_requested, http_status, provider_request_id, cache_read_tokens,
			cache_write_tokens, price_version, stop_reason, skip_reason, tls_peer_sha256
			FROM calls WHERE input_id = ? ORDER BY queued_at, started_at`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c vetapi.RecordCall
			var params, risk, concerns, story, note string
			if err := rows.Scan(&c.Run, &c.Vetter, &c.Prompt, &c.PromptSHA256, &c.ModelReturned, &c.ModelDigest, &params,
				&c.StartedAt, &c.LatencyMS, &c.InputTokens, &c.OutputTokens, &c.CostMicroUSD, &c.CostUnknown, &c.Outcome, &risk, &concerns,
				&story, &note, &c.Request, &c.Response, &c.ID, &c.QueuedAt, &c.ModelRequested, &c.HTTPStatus, &c.ProviderRequestID,
				&c.CacheReadTokens, &c.CacheWriteTokens, &c.PriceVersion, &c.StopReason, &c.SkipReason, &c.TLSPeerSHA256); err != nil {
				rows.Close()
				return err
			}
			c.Params = map[string]string{}
			_ = json.Unmarshal([]byte(params), &c.Params)
			if c.Outcome == "ok" {
				c.Verdict = &vetapi.Verdict{Risk: risk, Story: story, Note: note, Concerns: []string{}}
				_ = json.Unmarshal([]byte(concerns), &c.Verdict.Concerns)
			}
			rec.Calls = append(rec.Calls, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return nil
}

// purge deletes inputs, their calls and the labels of their objects. Scope "" and Before ""
// delete everything (labels without an input too).
func (s *Service) purge(ctx context.Context, p vetapi.PurgeRequest) (vetapi.PurgeResult, error) {
	res, err := s.purgeRows(ctx, p)
	if err != nil {
		return res, err
	}
	// The deleted rows must not linger in the WAL either (secure_delete zeroes the pages).
	_, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return res, err
}

func (s *Service) purgeRows(ctx context.Context, p vetapi.PurgeRequest) (vetapi.PurgeResult, error) {
	var res vetapi.PurgeResult
	if p.Scope == "" && p.Before == "" {
		return s.deleteWhere(ctx, "1=1", nil, true)
	}
	where, args := "1=1", []any{}
	if p.Scope != "" {
		where += " AND i.scope = ?"
		args = append(args, p.Scope)
	}
	if p.Before != "" {
		t, err := time.Parse(time.DateOnly, p.Before)
		if err != nil {
			return res, badQuery("before must be YYYY-MM-DD")
		}
		where += " AND i.created_at < ?"
		args = append(args, ts(t))
	}
	return s.deleteWhere(ctx, where, args, false)
}

// deleteWhere deletes the inputs matching where (alias i), their calls and their objects'
// labels, in one transaction. all also deletes labels that have no input.
func (s *Service) deleteWhere(ctx context.Context, where string, args []any, all bool) (vetapi.PurgeResult, error) {
	var res vetapi.PurgeResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	count := func(q string, a ...any) (int, error) {
		r, err := tx.ExecContext(ctx, q, a...)
		if err != nil {
			return 0, err
		}
		n, err := r.RowsAffected()
		return int(n), err
	}
	if all {
		if res.Calls, err = count(`DELETE FROM calls`); err != nil {
			return res, err
		}
		if res.Labels, err = count(`DELETE FROM labels`); err != nil {
			return res, err
		}
		if res.Inputs, err = count(`DELETE FROM inputs`); err != nil {
			return res, err
		}
		return res, tx.Commit()
	}
	if res.Calls, err = count(`DELETE FROM calls WHERE input_id IN (SELECT i.id FROM inputs i WHERE `+where+`)`, args...); err != nil {
		return res, err
	}
	if res.Labels, err = count(`DELETE FROM labels WHERE EXISTS (SELECT 1 FROM inputs i WHERE i.kind = labels.object_kind
		AND i.object_id = labels.object_id AND `+where+`)`, args...); err != nil {
		return res, err
	}
	if res.Inputs, err = count(`DELETE FROM inputs AS i WHERE `+where, args...); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

// applyRetention deletes inputs older than their scope's retention (the pushed setting, else
// the configuration's retention_days), and labels without an input older than the latter.
func (s *Service) applyRetention(ctx context.Context) (vetapi.PurgeResult, error) {
	var total vetapi.PurgeResult
	now := s.now()
	add := func(r vetapi.PurgeResult) {
		total.Inputs += r.Inputs
		total.Calls += r.Calls
		total.Labels += r.Labels
	}
	var pushed []any
	if set := s.currentSettings(); set != nil {
		for _, sc := range set.Scopes {
			pushed = append(pushed, sc.Scope)
			days := sc.RetentionDays
			if days <= 0 {
				days = s.cfg.RetentionDays
			}
			r, err := s.deleteWhere(ctx, "i.scope = ? AND i.created_at < ?", []any{sc.Scope, ts(now.AddDate(0, 0, -days))}, false)
			if err != nil {
				return total, err
			}
			add(r)
		}
	}
	cutoff := ts(now.AddDate(0, 0, -s.cfg.RetentionDays))
	where, args := "i.created_at < ?", []any{cutoff}
	if len(pushed) > 0 {
		where += " AND i.scope NOT IN (" + placeholders(len(pushed)) + ")"
		args = append(args, pushed...)
	}
	r, err := s.deleteWhere(ctx, where, args, false)
	if err != nil {
		return total, err
	}
	add(r)
	res, err := s.db.ExecContext(ctx, `DELETE FROM labels WHERE decided_at < ? AND NOT EXISTS (SELECT 1 FROM inputs i
		WHERE i.kind = labels.object_kind AND i.object_id = labels.object_id)`, cutoff)
	if err != nil {
		return total, err
	}
	n, _ := res.RowsAffected()
	total.Labels += int(n)
	if total.Inputs+total.Labels > 0 {
		if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return total, err
		}
	}
	return total, nil
}
