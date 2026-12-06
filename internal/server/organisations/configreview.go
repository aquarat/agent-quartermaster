package organisations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// A configuration change review (docs/ORGANISATIONS.md "Configuration
// changes"). The cut-over pins a fingerprint of the public configuration. When
// the file no longer matches it, the broker serves what did not change and
// holds back what did; Settings shows the difference computed here, and one
// owner tap over exactly that difference re-pins (Repin).

// FieldChange is one key whose value differs. Old and New are the value's JSON
// text in the fingerprinted form; "" means the key is not set on that side.
type FieldChange struct {
	Key string `json:"key"`
	Old string `json:"old"`
	New string `json:"new"`
}

// TargetChange is one SSH target ([[targets]] entry) that was added, removed
// or changed. Fields lists every key of an added or removed target that has a
// value (booleans and numbers always), and the keys that differ for a
// changed one.
type TargetChange struct {
	Name   string        `json:"name"`
	Change string        `json:"change"` // added, removed, changed
	Fields []FieldChange `json:"fields"`
}

// SectionChange is a non-target part of the fingerprint that differs:
// "ttl" ([ttl]), "cloudflare" ([cloudflare], absent while it is disabled) and
// "cloudflare_scopes" (the effective scopes, by name; derived, shown for
// information).
type SectionChange struct {
	Section string        `json:"section"`
	Fields  []FieldChange `json:"fields"`
}

// SetEffect is what the re-pin does to one personal catalogue object:
// "add" (create it, or restore it if it was archived, with the default
// policy), "archive" or "revise" (a new revision). Every effect ends the
// requests, grants and auto-approvals bound to the object's old revision.
type SetEffect struct {
	Path   string `json:"path"`
	Effect string `json:"effect"`
}

// Held is what the broker does not serve (or serves from the pin) until the
// review is signed.
type Held struct {
	Targets    []string `json:"targets"`     // SSH targets, by name
	AllTargets bool     `json:"all_targets"` // every SSH target (the pin could not be read back, or the difference is incomplete)
	Cloudflare bool     `json:"cloudflare"`  // Cloudflare: requests, decisions, proxy calls, token delivery
	// TTL: [ttl] changed; the broker keeps using the pinned [ttl] everywhere
	// until the re-pin and the restart after it.
	TTL bool `json:"ttl"`
}

// ConfigReview is the difference between the pinned and the loaded
// configuration, exactly as the owner signs it.
type ConfigReview struct {
	Pinned string `json:"pinned_sha256"`
	Config string `json:"config_sha256"`
	// Verified: the pinned configuration was read back from the store and
	// its fingerprint is the pin. When false (a binary that encodes the
	// configuration differently), everything the fingerprint covers is held
	// and every set is revised.
	Verified bool `json:"pinned_verified"`
	// Complete: applying exactly the changes below to the pinned
	// configuration gives the loaded one's fingerprint. A review that is not
	// complete cannot be approved: something changed that it cannot show.
	Complete bool            `json:"complete"`
	Targets  []TargetChange  `json:"targets"`
	Sections []SectionChange `json:"sections"`
	Effects  []SetEffect     `json:"effects"`
	Held     Held            `json:"held"`
	// CommandTemplates lists, in the signed review, the SSH sets the re-pin removes from every
	// command template that names them (docs/EXEC.md §7): an archived target's, and a target
	// whose own definition changed. A set revised only because [ttl] changed keeps its
	// templates (exec certificates live a fixed 60 s, whatever [ttl] says). The re-pin acts on
	// exactly this list. Absent when empty.
	CommandTemplates []string `json:"command_templates,omitempty"`
}

// ErrNotReviewable is a change the review cannot approve: the CA pins or the
// approval origin (passkeys are bound to it).
var ErrNotReviewable = errors.New("not reviewable")

// ErrRepinConflict: the store changed under a re-pin (the pin, the catalogue).
var ErrRepinConflict = errors.New("the configuration pin or the catalogue changed")

// ErrForgedHistory: a re-pin row is not signed by this broker's SSH CA, or its
// configuration does not hash to its fingerprint.
var ErrForgedHistory = errors.New("configuration re-pin history is not signed by this broker's SSH CA")

// change is a FieldChange with the JSON key it was computed on (for the
// completeness check).
type change struct {
	json string
	FieldChange
}

func public(cs []change) []FieldChange {
	out := []FieldChange{}
	for _, c := range cs {
		out = append(out, c.FieldChange)
	}
	return out
}

// Diff compares the pinned configuration with the loaded one. Both must be
// non-nil; verified says whether old's fingerprint is the pin. handle is the
// owner's WebAuthn handle (the catalogue object IDs derive from it).
func Diff(handle []byte, pin string, old *PublicConfig, verified bool, cur *PublicConfig) (*ConfigReview, error) {
	if old.SSH != cur.SSH || old.TLS != cur.TLS {
		return nil, fmt.Errorf("%w: the SSH CA or the internal CA differs from the cut-over's pin", ErrNotReviewable)
	}
	if old.Origin != cur.Origin {
		return nil, fmt.Errorf("%w: public_base_url differs from the pin; passkeys are bound to it", ErrNotReviewable)
	}
	h, err := cur.Fingerprint()
	if err != nil {
		return nil, err
	}
	r := &ConfigReview{Pinned: pin, Config: h, Verified: verified, Targets: []TargetChange{}, Sections: []SectionChange{}, Effects: []SetEffect{}, Held: Held{Targets: []string{}}}
	oldT, curT := targets(old), targets(cur)
	names := unionKeys(oldT, curT)
	changed := map[string]bool{}
	patches := map[string][]change{}
	for _, n := range names {
		o, c := oldT[n], curT[n]
		var tc TargetChange
		var cs []change
		switch {
		case o == nil:
			cs = informative(fields(nil, c, "Name"))
			tc = TargetChange{n, "added", public(cs)}
		case c == nil:
			cs = informative(fields(o, nil, "Name"))
			tc = TargetChange{n, "removed", public(cs)}
		default:
			cs = fields(o, c, "Name")
			if len(cs) == 0 {
				continue
			}
			tc = TargetChange{n, "changed", public(cs)}
		}
		r.Targets = append(r.Targets, tc)
		r.Held.Targets = append(r.Held.Targets, n)
		changed[n] = true
		if tc.Change != "removed" {
			patches[n] = cs
		} else {
			patches[n] = nil
		}
	}
	ttl := fields(old.TTL, cur.TTL)
	if len(ttl) > 0 {
		r.Sections = append(r.Sections, SectionChange{"ttl", public(ttl)})
	}
	var oc, cc any
	if old.Cloudflare != nil {
		oc = *old.Cloudflare
	}
	if cur.Cloudflare != nil {
		cc = *cur.Cloudflare
	}
	cf := fields(oc, cc)
	if len(cf) > 0 {
		r.Sections = append(r.Sections, SectionChange{"cloudflare", public(cf)})
	}
	scopes := scopeChanges(old, cur)
	if len(scopes) > 0 {
		r.Sections = append(r.Sections, SectionChange{"cloudflare_scopes", scopes})
	}
	// Completeness by construction: the pinned configuration with exactly
	// the changes shown must give the loaded configuration's fingerprint.
	r.Complete = reconstructs(handle, old, oldT, patches, ttl, cf) == h
	everything := !verified || !r.Complete
	r.Held.TTL = len(ttl) > 0
	r.Held.AllTargets = everything
	r.Held.Cloudflare = len(cf) > 0 || len(scopes) > 0 || everything
	reviseAll := everything || r.Held.TTL
	// The catalogue objects: every set of both sides by path.
	oldS, curS := setPaths(old), setPaths(cur)
	for _, p := range unionKeys(oldS, curS) {
		o, c := oldS[p], curS[p]
		e := ""
		switch {
		case o == nil:
			e = "add"
		case c == nil:
			e = "archive"
		case o.isService:
			// A service present on both sides keeps its revision: bumping it
			// would end the approvals of every set in it.
		case o.set.Target != nil && (changed[o.set.Target.Name] || reviseAll),
			o.set.Target == nil && (r.Held.Cloudflare || reviseAll):
			e = "revise"
		}
		if e != "" {
			r.Effects = append(r.Effects, SetEffect{p, e})
			// Templates lose a set whose target was removed or whose own definition changed
			// (or when the pinned definitions cannot be trusted), never for [ttl] alone.
			if o != nil && !o.isService && o.set.Kind == "ssh-ca" && (e == "archive" || e == "revise" && (everything || o.set.Target != nil && changed[o.set.Target.Name])) {
				r.CommandTemplates = append(r.CommandTemplates, p)
			}
		}
	}
	return r, nil
}

// reconstructs applies the changes to the pinned configuration, derives the
// catalogue from it as the cut-over does and returns its fingerprint ("" when
// the changes cannot be applied).
func reconstructs(handle []byte, old *PublicConfig, oldT map[string]*config.Target, patches map[string][]change, ttl, cf []change) string {
	cfg := config.Config{PublicBaseURL: old.Origin}
	if !patch(old.TTL, ttl, &cfg.TTL) {
		return ""
	}
	var base any
	if old.Cloudflare != nil {
		base = *old.Cloudflare
	}
	if !patch(base, cf, &cfg.Cloudflare) {
		return ""
	}
	for _, n := range unionKeys(oldT, patches) {
		cs, touched := patches[n]
		var b any
		if t := oldT[n]; t != nil {
			b = *t
		}
		if !touched {
			cfg.Targets = append(cfg.Targets, *oldT[n])
			continue
		}
		if cs == nil {
			continue // removed
		}
		if b == nil {
			b = map[string]any{"Name": n}
		}
		var t config.Target
		if !patch(b, cs, &t) {
			return ""
		}
		cfg.Targets = append(cfg.Targets, t)
	}
	p, err := configPlan(&cfg, handle, old.SSH, old.TLS)
	if err != nil {
		return ""
	}
	return p.ConfigHash
}

// patch sets each changed key on base's JSON form (deleting the keys whose new
// value is unset) and decodes the result into out, refusing a key out does
// not have.
func patch(base any, cs []change, out any) bool {
	m := jsonFields(base)
	for _, c := range cs {
		if c.New == "" {
			delete(m, c.json)
		} else {
			m[c.json] = json.RawMessage(c.New)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(out) == nil
}

// TargetDefs is the configuration's SSH targets by name.
func (c *PublicConfig) TargetDefs() map[string]config.Target {
	out := map[string]config.Target{}
	for n, t := range targets(c) {
		out[n] = *t
	}
	return out
}

func targets(c *PublicConfig) map[string]*config.Target {
	out := map[string]*config.Target{}
	for _, s := range c.Services {
		for _, set := range s.Sets {
			if set.Target != nil {
				out[set.Target.Name] = set.Target
			}
		}
	}
	return out
}

type pathObject struct {
	isService bool
	service   Service
	set       Set
}

// setPaths names every service and set of the personal catalogue the plan
// describes: personal/<service> and personal/<service>/<set>.
func setPaths(c *PublicConfig) map[string]*pathObject {
	out := map[string]*pathObject{}
	for _, s := range c.Services {
		out["personal/"+s.Slug] = &pathObject{isService: true, service: s}
		for _, set := range s.Sets {
			out["personal/"+s.Slug+"/"+set.Slug] = &pathObject{service: s, set: set}
		}
	}
	return out
}

func unionKeys[V, W any](a map[string]V, b map[string]W) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// fields compares two values (structs, or nil for "absent") on their JSON
// form, over the union of the keys of both sides: exactly what the
// fingerprint covers, so a key added to the struct later (with omitempty
// while unset) shows up without changes here. Keys of the struct come in
// declaration order, named by their TOML tag; any other key follows, sorted.
func fields(old, cur any, skip ...string) []change {
	om, cm := jsonFields(old), jsonFields(cur)
	t := reflect.TypeOf(old)
	if t == nil {
		t = reflect.TypeOf(cur)
	}
	var order []string
	names := map[string]string{} // JSON key -> TOML key
	if t != nil {
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			jn, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || jn == "-" {
				continue
			}
			if jn == "" {
				jn = f.Name
			}
			tn, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
			if tn == "" {
				tn = jn
			}
			if tn == "-" {
				// A key the file cannot set (Source: a target or [cloudflare] made on the
				// approval page) is shown by its own name.
				tn = strings.ToLower(jn)
			}
			names[jn] = tn
			order = append(order, jn)
		}
	}
	for _, k := range unionKeys(om, cm) {
		if !slices.Contains(order, k) {
			order = append(order, k)
		}
	}
	out := []change{}
	for _, k := range order {
		if slices.Contains(skip, k) {
			continue
		}
		o, c := om[k], cm[k]
		if !bytes.Equal(o, c) {
			n := names[k]
			if n == "" {
				n = k
			}
			out = append(out, change{k, FieldChange{n, string(o), string(c)}})
		}
	}
	return out
}

// informative drops, from an added or removed target, the keys that say
// nothing: null and the empty string. Booleans and numbers are kept, so an
// explicit false or 0 (high_risk, max_ttl_seconds, a source_address
// opt-out) is always shown.
func informative(cs []change) []change {
	out := []change{}
	for _, c := range cs {
		switch c.Old + c.New {
		case "null", `""`:
			continue
		}
		out = append(out, c)
	}
	return out
}

func jsonFields(v any) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	if v == nil || reflect.ValueOf(v).Kind() == reflect.Pointer && reflect.ValueOf(v).IsNil() {
		return m
	}
	b, err := json.Marshal(v)
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

func scopeChanges(old, cur *PublicConfig) []FieldChange {
	enc := func(c *PublicConfig) map[string]string {
		out := map[string]string{}
		for _, s := range c.Scopes {
			b, _ := json.Marshal(s)
			out[s.Name] = string(b)
		}
		return out
	}
	o, c := enc(old), enc(cur)
	out := []FieldChange{}
	for _, n := range unionKeys(o, c) {
		if o[n] != c[n] {
			out = append(out, FieldChange{n, o[n], c[n]})
		}
	}
	return out
}

// ---- the pin in the store ----

// repinDDL is the history of reviewed re-pins: a table of its own (created by
// the first re-pin), append-only. Each row is signed with the SSH CA key
// (RepinMessage), so a database writer without the CA cannot add one; the
// owner's WebAuthn assertion is kept for forensics.
const repinDDL = `CREATE TABLE IF NOT EXISTS config_repins(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
 old_sha256 TEXT NOT NULL CHECK(length(old_sha256)=64), new_sha256 TEXT NOT NULL CHECK(length(new_sha256)=64),
 pinned TEXT NOT NULL, signed TEXT NOT NULL, signer INTEGER NOT NULL,
 assertion TEXT NOT NULL, ca_signature BLOB NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS config_repins_no_update BEFORE UPDATE ON config_repins BEGIN SELECT RAISE(ABORT,'configuration pins are append-only'); END;
CREATE TRIGGER IF NOT EXISTS config_repins_no_delete BEFORE DELETE ON config_repins BEGIN SELECT RAISE(ABORT,'configuration pins are append-only'); END;`

// RepinMessage is what the SSH CA signs for re-pin seq: the step from old to
// new and the SHA-256 (hex) of the pinned configuration's text.
func RepinMessage(seq int64, old, new, pinnedSHA string) []byte {
	var b []byte
	for _, f := range [][]byte{[]byte("aqmas-config-repin-v1"), binary.BigEndian.AppendUint64(nil, uint64(seq)), []byte(old), []byte(new), []byte(pinnedSHA)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Execer is a transaction (*sql.Tx, or the store's transaction querier) a re-pin runs in.
type Execer interface {
	querier
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Pinned is the configuration pin of a cut-over store.
type Pinned struct {
	Org string
	SHA string // personal_cutover.config_sha256
	// Config is the pinned public configuration: the cut-over plan's, or the
	// last re-pin's. Verified: its fingerprint is SHA.
	Config   *PublicConfig
	Verified bool
	// Chain is every pin this store has had, the cut-over's first; the last
	// is SHA. A sealed store's activation manifest names one of them.
	Chain []string
	// Repins and Last: how many reviewed re-pins, and when the last was.
	Repins int
	Last   time.Time
}

// LoadPinned reads the pin, the pinned configuration and the re-pin history.
// It refuses a history that does not lead from the cut-over to the pin, a row
// whose signature verify rejects (ErrForgedHistory) and a row whose pinned
// configuration does not hash to its fingerprint.
func LoadPinned(ctx context.Context, db querier, verify func(msg, sig []byte) error) (*Pinned, error) {
	p := &Pinned{}
	var plan string
	if err := db.QueryRowContext(ctx, `SELECT org_id,config_sha256,plan FROM personal_cutover WHERE singleton=1`).Scan(&p.Org, &p.SHA, &plan); err != nil {
		return nil, err
	}
	var cut Plan
	if err := json.Unmarshal([]byte(plan), &cut); err != nil {
		return nil, errors.New("the cut-over plan in the store cannot be read")
	}
	p.Chain = []string{cut.ConfigHash}
	pinned := plan
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='config_repins'`).Scan(&n); err != nil {
		return nil, err
	}
	if n == 1 {
		rows, err := db.QueryContext(ctx, `SELECT seq,at,old_sha256,new_sha256,pinned,ca_signature FROM config_repins ORDER BY seq`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var seq, at int64
			var old, cur, text string
			var sig []byte
			if err := rows.Scan(&seq, &at, &old, &cur, &text, &sig); err != nil {
				return nil, err
			}
			if old != p.Chain[len(p.Chain)-1] {
				return nil, errors.New("configuration re-pin history is broken")
			}
			h := sha256.Sum256([]byte(text))
			if hex.EncodeToString(h[:]) != cur {
				return nil, fmt.Errorf("%w (re-pin %d: its configuration does not match its fingerprint)", ErrForgedHistory, seq)
			}
			if verify == nil || verify(RepinMessage(seq, old, cur, cur), sig) != nil {
				return nil, fmt.Errorf("%w (re-pin %d)", ErrForgedHistory, seq)
			}
			p.Chain = append(p.Chain, cur)
			pinned = text
			p.Repins++
			p.Last = time.UnixMilli(at).UTC()
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if p.Chain[len(p.Chain)-1] != p.SHA {
		return nil, errors.New("configuration pin does not match the cut-over and its reviewed re-pins")
	}
	var c PublicConfig
	if len(p.Chain) == 1 {
		c = *cut.Public()
	} else if err := json.Unmarshal([]byte(pinned), &c); err != nil {
		return nil, errors.New("the pinned configuration cannot be read")
	}
	p.Config = &c
	h, err := c.Fingerprint()
	if err != nil {
		return nil, err
	}
	p.Verified = h == p.SHA
	return p, nil
}

// Repin applies a signed review inside the caller's transaction: the catalogue
// effects, the end of everything bound to the old revisions, the new pin and
// its history row, signed with sign (the SSH CA). The caller has checked that
// review is the difference between the store's pin and cur, now. A changed
// pin or catalogue is ErrRepinConflict; anything else is an internal error.
func Repin(ctx context.Context, tx Execer, review *ConfigReview, old *PublicConfig, cur *Plan, signed, assertion string, signer int64, sign func([]byte) ([]byte, error), now time.Time) error {
	exec := func(query string, args ...any) error { _, err := tx.ExecContext(ctx, query, args...); return err }
	conflict := func(what string) error { return fmt.Errorf("%w: %s", ErrRepinConflict, what) }
	if !review.Complete {
		return conflict("the review is not complete")
	}
	var org string
	var orgRev int
	if err := tx.QueryRowContext(ctx, `SELECT o.id,o.revision FROM personal_cutover c JOIN organisations o ON o.id=c.org_id WHERE c.singleton=1 AND c.config_sha256=?`, review.Pinned).Scan(&org, &orgRev); errors.Is(err, sql.ErrNoRows) {
		return conflict("the configuration pin moved")
	} else if err != nil {
		return err
	}
	var relaxed int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='relaxed_proxy_scopes'`).Scan(&relaxed); err != nil {
		return err
	}
	oldS, curS := setPaths(old), setPaths(cur.Public())
	var archived, sshAffected []string
	for _, e := range review.Effects {
		o := curS[e.Path]
		if e.Effect == "archive" || e.Effect == "revise" {
			o = oldS[e.Path]
		}
		if o == nil {
			return conflict("unknown catalogue object " + e.Path)
		}
		table, id := "credential_sets", o.set.ID
		if o.isService {
			table, id = "services", o.service.ID
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE id=?`, id).Scan(&exists); err != nil {
			return err
		}
		restored := false
		switch e.Effect {
		case "add":
			if exists == 1 {
				// Its deterministic ID came back: restore the archived row.
				if err := exec(`UPDATE `+table+` SET archived=?,revision=revision+1 WHERE id=?`, !o.isService && o.set.Kind == "cloudflare-mint", id); err != nil {
					return err
				}
				restored = true
				break
			}
			provider := "fleet"
			if o.service.Slug == "dns-cdn" {
				provider = "cloudflare"
			}
			if o.isService {
				if err := exec(`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES(?,?,?,?,?,1)`, id, org, o.service.Slug, o.service.Title, provider); err != nil {
					return conflict("the catalogue has another object at " + e.Path)
				}
				break
			}
			// As the cut-over: a mint set only keeps its alias and is archived.
			if err := exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision,archived) VALUES(?,?,?,?,?,?,1,?)`, id, o.service.ID, provider, o.set.Slug, o.set.Title, o.set.Kind, o.set.Kind == "cloudflare-mint"); err != nil {
				return conflict("the catalogue has another object at " + e.Path)
			}
			if err := exec(`INSERT INTO personal_aliases VALUES(?,?,?)`, o.set.Kind, o.set.Slug, id); err != nil {
				return conflict("the catalogue has another alias " + o.set.Slug)
			}
		case "archive":
			if exists != 1 {
				continue
			}
			if err := exec(`UPDATE `+table+` SET archived=1,revision=revision+1 WHERE id=?`, id); err != nil {
				return err
			}
			if !o.isService {
				archived = append(archived, id)
			}
		case "revise":
			if exists != 1 {
				continue
			}
			if err := exec(`UPDATE `+table+` SET revision=revision+1 WHERE id=?`, id); err != nil {
				return err
			}
		default:
			return conflict(fmt.Sprintf("unknown effect %q", e.Effect))
		}
		if o.isService {
			continue
		}
		rows := setPolicies(cur.TTL, cur.Scopes, o.set)
		switch {
		case restored:
			// A restored set starts from the cut-over's defaults, not from the
			// rules it had before it was removed.
			for _, r := range rows {
				if err := exec(`INSERT OR REPLACE INTO set_policies VALUES(?,?,?,?,?,0,?,?)`, id, orgRev, r.scope, min(r.def, r.cap), r.cap, r.auto, r.standing); err != nil {
					return err
				}
			}
			if relaxed == 1 {
				if err := exec(`DELETE FROM relaxed_proxy_scopes WHERE set_id=? AND revision=?`, id, orgRev); err != nil {
					return err
				}
			}
		case e.Effect == "add", e.Effect == "revise" && o.set.Target == nil:
			// A new set, and new Cloudflare scopes, get the cut-over's defaults
			// where the organisation's policy revision has no row.
			for _, r := range rows {
				if err := exec(`INSERT INTO set_policies SELECT ?,?,?,?,?,0,?,? WHERE NOT EXISTS (SELECT 1 FROM set_policies WHERE set_id=? AND scope=? AND revision<=?)`, id, orgRev, r.scope, min(r.def, r.cap), r.cap, r.auto, r.standing, id, r.scope, orgRev); err != nil {
					return err
				}
			}
		case e.Effect == "revise":
			// A revised SSH target whose high-risk or unbound status changed: its standing
			// flag is derived again, as for an added set, in both directions. The rest of
			// the owner's policy row (durations) stays.
			if c := curS[e.Path]; c != nil && c.set.Target != nil && standingOK(o.set.Target) != standingOK(c.set.Target) {
				if err := exec(`INSERT OR REPLACE INTO set_policies SELECT set_id,?,scope,default_seconds,soft_cap,indefinite,auto,? FROM set_policies WHERE set_id=? AND scope='' AND revision=(SELECT max(revision) FROM set_policies WHERE set_id=? AND scope='' AND revision<=?)`,
					orgRev, standingOK(c.set.Target), id, id, orgRev); err != nil {
					return err
				}
			}
		}
		// Exactly the sets the signed review lists leave the command templates.
		if o.set.Kind == "ssh-ca" && slices.Contains(review.CommandTemplates, e.Path) {
			sshAffected = append(sshAffected, id)
		}
		// What was approved against the old definition ends, as when an
		// organisation's policy is replaced.
		const bound = `(SELECT request_id FROM request_bindings WHERE set_id=?)`
		if err := exec(`UPDATE requests SET status=CASE status WHEN 'approved' THEN 'revoked' ELSE 'expired' END,decision_note='configuration change reviewed' WHERE status IN ('approved','pending') AND id IN `+bound, id); err != nil {
			return err
		}
		if err := exec(`UPDATE grants SET revoked_at=? WHERE revoked_at IS NULL AND request_id IN `+bound, now.UnixMilli(), id); err != nil {
			return err
		}
		if err := exec(`UPDATE standing SET revoked_at=? WHERE revoked_at IS NULL AND source_request_id IN `+bound, now.UnixMilli(), id); err != nil {
			return err
		}
	}
	if err := dropFromWindows(ctx, tx, archived); err != nil {
		return err
	}
	if err := dropFromTemplates(ctx, tx, sshAffected, review.Config, now); err != nil {
		return err
	}
	pinned, err := json.Marshal(cur.Public())
	if err != nil {
		return err
	}
	h := sha256.Sum256(pinned)
	if hex.EncodeToString(h[:]) != review.Config {
		return conflict("the loaded configuration is not the reviewed one")
	}
	if err := exec(repinDDL); err != nil {
		return err
	}
	if err := exec(`UPDATE personal_cutover SET config_sha256=? WHERE singleton=1 AND config_sha256=?`, review.Config, review.Pinned); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(seq),0)+1 FROM config_repins`).Scan(&seq); err != nil {
		return err
	}
	sig, err := sign(RepinMessage(seq, review.Pinned, review.Config, review.Config))
	if err != nil {
		return err
	}
	return exec(`INSERT INTO config_repins(seq,at,old_sha256,new_sha256,pinned,signed,signer,assertion,ca_signature) VALUES(?,?,?,?,?,?,?,?,?)`, seq, now.UnixMilli(), review.Pinned, review.Config, string(pinned), signed, signer, assertion, sig)
}

// standingOK is the standing flag a target's set starts with (setPolicies).
func standingOK(t *config.Target) bool { return !t.HighRisk && !t.Unbound() }

// dropFromTemplates removes the SSH sets the signed review lists (ConfigReview.CommandTemplates:
// archived targets and targets whose own definition changed) from every organisation's command
// templates (docs/EXEC.md §7), as a new template revision; a template left with no target is
// deleted. Like the auto-approvals that end with a re-pin, a template the owner signed for the
// old definition of a target must not apply to the new one (or to a set restored later with
// the same deterministic ID); the owner adds it back with a signed template change. The row's
// plan_sha256 names the re-pin ("config-repin:" and the new fingerprint) instead of a plan.
func dropFromTemplates(ctx context.Context, tx Execer, sets []string, fingerprint string, now time.Time) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='exec_templates'`).Scan(&n); err != nil || n == 0 || len(sets) == 0 {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT org_id,revision,templates FROM exec_templates t WHERE revision=(SELECT max(revision) FROM exec_templates WHERE org_id=t.org_id)`)
	if err != nil {
		return err
	}
	type row struct {
		org  string
		rev  int
		text string
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.org, &r.rev, &r.text); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range all {
		var l []api.ExecTemplate
		if err := json.Unmarshal([]byte(r.text), &l); err != nil {
			return fmt.Errorf("corrupt command templates of %s: %w", r.org, err)
		}
		changed := false
		kept := []api.ExecTemplate{}
		for _, t := range l {
			targets := slices.DeleteFunc(slices.Clone(t.Targets), func(id string) bool { return slices.Contains(sets, id) })
			if len(targets) != len(t.Targets) {
				changed = true
			}
			if len(targets) == 0 {
				continue
			}
			t.Targets = targets
			kept = append(kept, t)
		}
		if !changed {
			continue
		}
		text, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exec_templates VALUES(?,?,?,?,?)`, r.org, r.rev+1, string(text), "config-repin:"+fingerprint, now.UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit(at,actor,action,object,detail) VALUES(?,?,?,?,?)`, now.UnixMilli(), "owner", "exec_templates_repin", "organisation:"+r.org,
			fmt.Sprintf("revision=%d->%d templates=%d->%d config=%s", r.rev, r.rev+1, len(l), len(kept), fingerprint)); err != nil {
			return err
		}
	}
	return nil
}

// dropFromWindows removes archived sets from saved approval-window policies.
func dropFromWindows(ctx context.Context, tx Execer, archived []string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='window_config'`).Scan(&n); err != nil || n == 0 || len(archived) == 0 {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT org_id,policy FROM window_config`)
	if err != nil {
		return err
	}
	type row struct{ org, policy string }
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.org, &r.policy); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	for _, r := range all {
		var m map[string]json.RawMessage
		var sets []string
		if json.Unmarshal([]byte(r.policy), &m) != nil || json.Unmarshal(m["sets"], &sets) != nil {
			continue
		}
		kept := slices.DeleteFunc(slices.Clone(sets), func(id string) bool { return slices.Contains(archived, id) })
		if len(kept) == len(sets) {
			continue
		}
		b, _ := json.Marshal(kept)
		m["sets"] = b
		text, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE window_config SET rev=rev+1,policy=? WHERE org_id=?`, string(text), r.org); err != nil {
			return err
		}
	}
	return nil
}
