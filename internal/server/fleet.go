package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/release"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Fleet CLI upgrades (docs/UPDATES.md "Automatic fleet upgrades", decisions
// 261130-213545-01 to -05). The bastion never reaches out to a host: a host whose owner ran
// `aqmas autoupgrade enable` checks in every few minutes with its own mTLS identity, learns
// whether the owner ordered fleet upgrades and to which verified release, and upgrades
// itself through the same verified path as `aqmas upgrade`. Every CLI also says which
// version it runs on each request (User-Agent, plus the X-Aqmas-Client header from 0.13.0),
// so the Hosts page can show hosts that have no agent too.

// FleetInterval is how often a host checks in.
const FleetInterval = 5 * time.Minute

// fleetSeenEvery throttles recording the client headers of ordinary requests.
const fleetSeenEvery = time.Minute

// fleetReportEvery is how often the same upgrade outcome of one host is recorded again.
const fleetReportEvery = time.Hour

type fleetState struct {
	mu   sync.Mutex
	seen map[int64]fleetSeen
}

type fleetSeen struct {
	key string
	at  time.Time
}

// noteClient records what an authenticated host's CLI said about itself in the headers of
// this request. Only an aqmas User-Agent counts: a command's own requests that a local
// proxy forwards (curl, git) carry their own and say nothing about the CLI.
func (s *Server) noteClient(r *http.Request, h *store.Host) {
	if !s.fleetOn {
		return
	}
	version, ok := api.ClientVersion(r.Header.Get("User-Agent"))
	if !ok {
		return
	}
	var info *api.ClientInfo
	if c, ok := api.ParseClientHeader(r.Header.Get(api.ClientHeader)); ok {
		info = &c
	}
	key := version
	if info != nil {
		key += "|" + info.Header()
	}
	now := s.now()
	if !s.fleetFresh(h.ID, key, now) {
		return
	}
	if err := s.store.Q().FleetSeen(r.Context(), h.ID, version, info, now); err != nil {
		s.log.Warn("fleet: recording the client version failed", "host", h.Name, "error", err)
	}
}

// fleetFresh reports whether this host's client report is worth writing now (it changed, or
// the last write is older than fleetSeenEvery) and marks it written.
func (s *Server) fleetFresh(host int64, key string, now time.Time) bool {
	s.fleet.mu.Lock()
	defer s.fleet.mu.Unlock()
	if s.fleet.seen == nil {
		s.fleet.seen = map[int64]fleetSeen{}
	}
	if last, ok := s.fleet.seen[host]; ok && last.key == key && now.Sub(last.at) < fleetSeenEvery && !now.Before(last.at) {
		return false
	}
	s.fleet.seen[host] = fleetSeen{key: key, at: now}
	return true
}

// fleetTarget is the verified release record fleet CLIs upgrade to: the one this bastion
// installed itself and serves at /v1/releases/latest (nil without one).
func (s *Server) fleetTarget() *release.Metadata {
	return maint.ReadInstalled(s.cfg.Updates.Cache())
}

// cleanReport makes a host's error text safe to store and show: one line, valid UTF-8, no
// control or bidi characters, at most api.MaxFleetError bytes.
func cleanReport(t string) string {
	t = strings.ToValidUTF8(t, "?")
	t = strings.Map(func(r rune) rune {
		if hasControl(string(r), false) {
			return ' '
		}
		return r
	}, t)
	for len(t) > api.MaxFleetError {
		_, n := utf8.DecodeLastRuneInString(t)
		t = t[:len(t)-n]
	}
	return strings.TrimSpace(t)
}

func validClientVersion(v string) bool {
	_, ok := api.ClientVersion("aqmas/" + v)
	return ok
}

// fleetCheckin is POST /v1/fleet/checkin (agent API, any enrolled host: upgrading the CLI
// hands out no credential, so no admission is needed).
func (s *Server) fleetCheckin(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.fleetOn {
		s.writeErr(w, r, &apiErr{http.StatusServiceUnavailable, "unavailable", "fleet upgrades are paused while the broker is not serving normally (maintenance or migration); try again later"})
		return
	}
	var in api.FleetCheckin
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !validClientVersion(in.Version) || !in.ClientInfo.Valid() {
		s.writeErr(w, r, errBad("invalid version or client fields"))
		return
	}
	if res := in.Result; res != nil {
		if res.Outcome != api.FleetUpgraded && res.Outcome != api.FleetFailed || res.From != "" && !validClientVersion(res.From) || res.To != "" && !validClientVersion(res.To) {
			s.writeErr(w, r, errBad("invalid result"))
			return
		}
		res.Error = cleanReport(res.Error)
	}
	// A CLI that has just replaced itself reports from the old process: what it installed is
	// what the host runs now (a CLI of this release already sends that version).
	if res := in.Result; res != nil && res.Outcome == api.FleetUpgraded && res.To != "" {
		in.Version = res.To
	}
	ctx := r.Context()
	now := s.now()
	// An outcome that differs from the last one is recorded whatever it says, so equality
	// bounds nothing by itself: past fleetReportsPerHour recorded outcomes in an hour, a
	// report only counts as a check-in too. The place is taken here and given back when
	// nothing was recorded.
	took := in.Result != nil && s.hourly.fleetReports.take(h.ID, now, fleetReportsPerHour)
	if !took {
		in.Result = nil
	}
	recorded := false
	defer func() {
		if took && !recorded {
			s.hourly.fleetReports.giveBack(h.ID, now)
		}
	}()
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		if res := in.Result; res != nil {
			// The same outcome again (a release that keeps failing) is recorded, audited and
			// announced at most once an hour per host.
			last, at, err := q.FleetLastResult(ctx, h.ID)
			if err != nil {
				return err
			}
			if last == *res && at != nil && now.Sub(*at) < fleetReportEvery && !now.Before(*at) {
				in.Result = nil
			}
		}
		if err := q.FleetCheckin(ctx, h.ID, in, now); err != nil {
			return err
		}
		if res := in.Result; res != nil {
			recorded = true
			detail := fmt.Sprintf("%s %s -> %s", res.Outcome, res.From, res.To)
			if res.Error != "" {
				detail += ": " + res.Error
			}
			return q.Audit(ctx, now, "host:"+h.Name, "fleet_upgrade_"+res.Outcome, "host:"+h.Name, detail)
		}
		return nil
	}); err != nil {
		s.writeErr(w, r, err)
		return
	}
	// The check-in is the newest report: the header throttle starts from it.
	s.fleetFresh(h.ID, in.Version+"|"+in.ClientInfo.Header(), now)
	if recorded {
		s.bcast.notify()
	}
	order, err := s.fleetOrderFor(ctx, in.ClientInfo)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, order)
}

// fleetOrderFor is what a host of this platform is to do now.
func (s *Server) fleetOrderFor(ctx context.Context, c api.ClientInfo) (api.FleetOrder, error) {
	out := api.FleetOrder{Mode: api.FleetOff, IntervalSeconds: int(FleetInterval / time.Second)}
	o, err := s.store.Q().GetFleetOrder(ctx)
	if err != nil {
		return out, err
	}
	if o.Mode != api.FleetFollow {
		return out, nil
	}
	out.Mode = api.FleetFollow
	m := s.fleetTarget()
	if m == nil {
		out.Note = "the bastion holds no verified release record (self-update is not set up, or its record is unreadable): nothing to upgrade to"
		return out, nil
	}
	out.Version = m.Version
	if asset := "aqmas-" + c.OS + "-" + c.Arch; slices.Contains(release.CLIAssets[:], asset) {
		out.Asset, out.SHA256 = asset, m.Hash(asset)
	}
	return out, nil
}

// ---- web API ----

func (s *Server) fleetRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/fleet", s.requireSession(s.fleetView))
	m.Handle("POST /api/ui/fleet/off", s.requireSession(s.fleetOff))
	m.Handle("POST /api/ui/fleet/challenge", s.requireSession(s.fleetChallenge))
	m.Handle("POST /api/ui/fleet/decide", s.requireSession(s.fleetDecide))
}

func (s *Server) fleetAvailable(w http.ResponseWriter, r *http.Request) bool {
	if !s.fleetOn {
		s.writeErr(w, r, errConflict("fleet upgrades are not available in this mode"))
		return false
	}
	return true
}

func (s *Server) buildFleetView(ctx context.Context) (api.FleetView, error) {
	v := api.FleetView{Mode: api.FleetOff, Hosts: []api.FleetHost{}}
	if release.ValidVersion(release.Version) {
		v.BastionVersion = release.Version
	}
	if m := s.fleetTarget(); m != nil {
		v.Target, v.TargetSHA256 = m.Version, map[string]string{}
		for _, a := range release.CLIAssets {
			if h := m.Hash(a); h != "" {
				v.TargetSHA256[a] = h
			}
		}
	}
	o, err := s.store.Q().GetFleetOrder(ctx)
	if err != nil {
		return v, err
	}
	v.Mode, v.Revision = o.Mode, o.Revision
	if o.Mode == api.FleetFollow {
		v.OrderVersion, v.OrderSetAt = o.Version, o.SetAt
	}
	hosts, err := s.store.Q().FleetHosts(ctx)
	if err != nil {
		return v, err
	}
	for i := range hosts {
		hosts[i].Behind = v.Target != "" && release.Newer(v.Target, hosts[i].Version)
	}
	v.Hosts = hosts
	return v, nil
}

func (s *Server) fleetView(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.fleetAvailable(w, r) {
		return
	}
	v, err := s.buildFleetView(r.Context())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// fleetOff stops automatic upgrades. It only reduces what happens, so a session is enough.
func (s *Server) fleetOff(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.fleetAvailable(w, r) {
		return
	}
	var in struct {
		ExpectedRevision int `json:"expected_revision"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		return s.fleetOffQ(ctx, q, in.ExpectedRevision, "automatic fleet CLI upgrades stopped (session)")
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.fleetView(w, r, "")
}

// fleetOffQ stops automatic upgrades inside the caller's transaction, if the order is still
// at revision expected. It is the one place the order is turned off: the owner's session
// (fleetOff) and an approved tree write (treewrite.go) both come here.
func (s *Server) fleetOffQ(ctx context.Context, q *store.Q, expected int, detail string) error {
	o, err := q.GetFleetOrder(ctx)
	if err != nil {
		return err
	}
	if o.Revision != expected {
		return errConflict("the setting changed meanwhile: reload")
	}
	if o.Mode == api.FleetOff {
		return nil
	}
	if err := q.SetFleetOrder(ctx, api.FleetOff, "", 0, o.Revision, s.now()); err != nil {
		return errConflict("the setting changed meanwhile: reload")
	}
	return q.Audit(ctx, s.now(), "owner", "fleet_upgrade_off", "fleet:cli", detail)
}

// fleetParams checks a requested order against the bastion's current verified release.
func (s *Server) fleetParams(raw json.RawMessage) (string, error) {
	var p struct {
		Mode    string `json:"mode"`
		Version string `json:"version"`
	}
	if err := strictJSON(raw, &p); err != nil || p.Mode != canon.FleetFollow || !release.ValidVersion(p.Version) {
		return "", errBad(`a signed fleet order is {"mode":"follow","version":"X.Y.Z"}; turning it off needs no passkey`)
	}
	m := s.fleetTarget()
	if m == nil {
		return "", errConflict("the bastion holds no verified release record for hosts to upgrade to: set up self-update first (Settings → Setup)")
	}
	if m.Version != p.Version {
		return "", errConflict(fmt.Sprintf("the bastion's verified release is %s now, not %s: review again", m.Version, p.Version))
	}
	return canon.FleetParams(p.Version), nil
}

func (s *Server) fleetChallenge(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.fleetAvailable(w, r) {
		return
	}
	var in struct {
		Action string          `json:"action"`
		ID     string          `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if in.Action != canon.ActionSet || in.ID != canon.FleetID {
		s.writeErr(w, r, errBad("unknown fleet action"))
		return
	}
	ctx := r.Context()
	params, err := s.fleetParams(in.Params)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	a := canon.Action{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: params}
	now := s.now()
	text, err := canon.Build(a, canon.NewNonce(), now)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	o, err := s.loadOwner(ctx)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	opts, err := s.requestOptions(o, canon.Challenge(text))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	c := &store.Challenge{ID: ids.New(), Purpose: "action", ObjectType: canon.ObjectFleet, ObjectID: canon.FleetID, Canonical: text,
		SessionHash: sess, CreatedAt: now, ExpiresAt: now.Add(ChallengeTTL)}
	if err := s.store.Q().InsertChallenge(ctx, c); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ChallengeResponse{ChallengeID: c.ID, Canonical: text, PublicKey: opts})
}

func (s *Server) fleetDecide(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.fleetAvailable(w, r) {
		return
	}
	var in struct {
		ChallengeID string          `json:"challenge_id"`
		Assertion   json.RawMessage `json:"assertion"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	sg, pkID, settle, err := s.verifyAction(ctx, sess, canon.ObjectFleet, canon.FleetID, in.ChallengeID, in.Assertion, nil)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	settle(false)
	version, ok := canon.FleetVersion(sg.Params)
	if !ok || sg.Action.Action != canon.ActionSet {
		s.writeErr(w, r, errBad("unknown fleet action"))
		return
	}
	// The release must still be the one the owner saw.
	if m := s.fleetTarget(); m == nil || m.Version != version {
		s.writeErr(w, r, errConflict("the bastion's verified release changed since the challenge: review again"))
		return
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if s.seal != nil {
			if err := s.sealOwner(ctx, q, sess, pkID); err != nil {
				return err
			}
		}
		o, err := q.GetFleetOrder(ctx)
		if err != nil {
			return err
		}
		if err := q.SetFleetOrder(ctx, api.FleetFollow, version, pkID, o.Revision, s.now()); err != nil {
			return errConflict("the setting changed meanwhile: reload")
		}
		return q.Audit(ctx, s.now(), "owner", "fleet_upgrade_set", "fleet:cli", fmt.Sprintf("passkey=%d %s", pkID, s.textOf(sg)))
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.notify.Send("aqmas: fleet CLI upgrades on", "Hosts with aqmas autoupgrade enabled follow the bastion's release, now "+version, s.cfg.PublicBaseURL)
	s.fleetView(w, r, "")
}
