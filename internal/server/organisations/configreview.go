package organisations

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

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
// or changed. Fields lists every key of an added or removed target that is
// set, and the keys that differ for a changed one.
type TargetChange struct {
	Name   string        `json:"name"`
	Change string        `json:"change"` // added, removed, changed
	Fields []FieldChange `json:"fields"`
}

// SectionChange is a non-target part of the fingerprint that differs:
// "ttl" ([ttl]), "cloudflare" ([cloudflare], absent while it is disabled) and
// "cloudflare_scopes" (the effective scopes, by name).
type SectionChange struct {
	Section string        `json:"section"`
	Fields  []FieldChange `json:"fields"`
}

// SetEffect is what the re-pin does to one personal catalogue object:
// "add" (create it, or restore it if it was archived), "archive" or "revise"
// (a new revision). Every effect ends the requests, grants and auto-approvals
// bound to the object's old revision.
type SetEffect struct {
	Path   string `json:"path"`
	Effect string `json:"effect"`
}

// Held is what the broker does not serve until the review is signed.
type Held struct {
	Targets    []string `json:"targets"`     // SSH targets, by name
	AllTargets bool     `json:"all_targets"` // every SSH target ([ttl] changed, or the pin could not be read back)
	Cloudflare bool     `json:"cloudflare"`  // Cloudflare: requests, proxy calls, token delivery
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
	Verified bool            `json:"pinned_verified"`
	Targets  []TargetChange  `json:"targets"`
	Sections []SectionChange `json:"sections"`
	Effects  []SetEffect     `json:"effects"`
	Held     Held            `json:"held"`
}

// ErrNotReviewable is a change the review cannot approve: the CA pins or the
// approval origin (passkeys are bound to it).
var ErrNotReviewable = errors.New("not reviewable")

// Diff compares the pinned configuration with the loaded one. Both must be
// non-nil; verified says whether old's fingerprint is the pin.
func Diff(pin string, old *PublicConfig, verified bool, cur *PublicConfig) (*ConfigReview, error) {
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
	for _, n := range names {
		o, c := oldT[n], curT[n]
		var tc TargetChange
		switch {
		case o == nil:
			tc = TargetChange{n, "added", nonZero(fields(nil, c, "Name"))}
		case c == nil:
			tc = TargetChange{n, "removed", nonZero(fields(o, nil, "Name"))}
		default:
			f := fields(o, c, "Name")
			if len(f) == 0 {
				continue
			}
			tc = TargetChange{n, "changed", f}
		}
		r.Targets = append(r.Targets, tc)
		r.Held.Targets = append(r.Held.Targets, n)
		changed[n] = true
	}
	ttl := fields(old.TTL, cur.TTL)
	if len(ttl) > 0 {
		r.Sections = append(r.Sections, SectionChange{"ttl", ttl})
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
		r.Sections = append(r.Sections, SectionChange{"cloudflare", cf})
	}
	scopes := scopeChanges(old, cur)
	if len(scopes) > 0 {
		r.Sections = append(r.Sections, SectionChange{"cloudflare_scopes", scopes})
	}
	// A difference the lists above do not explain (another field in the
	// catalogue): hold and revise everything, as for an unreadable pin.
	explained := len(r.Targets) > 0 || len(r.Sections) > 0
	everything := !verified || !explained
	r.Held.AllTargets = len(ttl) > 0 || everything
	r.Held.Cloudflare = len(ttl) > 0 || len(cf) > 0 || len(scopes) > 0 || everything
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
		case o.set.Target != nil && (changed[o.set.Target.Name] || r.Held.AllTargets),
			o.set.Target == nil && r.Held.Cloudflare:
			e = "revise"
		}
		if e != "" {
			r.Effects = append(r.Effects, SetEffect{p, e})
		}
	}
	return r, nil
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

func unionKeys[V any](a, b map[string]V) []string {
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

// fields compares two values of one struct type (or nil for "absent") key by
// key, in declaration order, on their JSON form: exactly what the fingerprint
// covers, so a key added to the struct later (with omitempty while unset)
// shows up without changes here. Keys are named by their TOML tag.
func fields(old, cur any, skip ...string) []FieldChange {
	t := reflect.TypeOf(old)
	if t == nil {
		t = reflect.TypeOf(cur)
	}
	if t == nil {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	om, cm := jsonFields(old), jsonFields(cur)
	out := []FieldChange{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() || slices.Contains(skip, f.Name) {
			continue
		}
		jn, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if jn == "-" {
			continue
		}
		if jn == "" {
			jn = f.Name
		}
		tn, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
		if tn == "" {
			tn = jn
		}
		o, c := om[jn], cm[jn]
		if !bytes.Equal(o, c) {
			out = append(out, FieldChange{tn, string(o), string(c)})
		}
	}
	return out
}

// nonZero drops, from an added or removed target, the keys whose value is
// the type's zero (not set in the file): the card lists what the entry says.
func nonZero(f []FieldChange) []FieldChange {
	out := []FieldChange{}
	for _, c := range f {
		switch c.Old + c.New {
		case "null", `""`, "0", "false", "[]", "{}":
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
// the first re-pin), append-only. A binary from before it never reads it.
const repinDDL = `CREATE TABLE IF NOT EXISTS config_repins(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
 old_sha256 TEXT NOT NULL CHECK(length(old_sha256)=64), new_sha256 TEXT NOT NULL CHECK(length(new_sha256)=64),
 pinned TEXT NOT NULL, signed TEXT NOT NULL, signer INTEGER NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS config_repins_no_update BEFORE UPDATE ON config_repins BEGIN SELECT RAISE(ABORT,'configuration pins are append-only'); END;
CREATE TRIGGER IF NOT EXISTS config_repins_no_delete BEFORE DELETE ON config_repins BEGIN SELECT RAISE(ABORT,'configuration pins are append-only'); END;`

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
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
}

// LoadPinned reads the pin, the pinned configuration and the re-pin history,
// and refuses a history that does not lead from the cut-over to the pin.
func LoadPinned(ctx context.Context, db querier) (*Pinned, error) {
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
		rows, err := db.QueryContext(ctx, `SELECT old_sha256,new_sha256,pinned FROM config_repins ORDER BY seq`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var old, cur, text string
			if err := rows.Scan(&old, &cur, &text); err != nil {
				return nil, err
			}
			if old != p.Chain[len(p.Chain)-1] {
				return nil, errors.New("configuration re-pin history is broken")
			}
			p.Chain = append(p.Chain, cur)
			pinned = text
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
// its history row. The caller has checked that review is the difference
// between the store's pin and cur, now.
func Repin(ctx context.Context, tx *sql.Tx, review *ConfigReview, old *PublicConfig, cur *Plan, signed string, signer int64, now time.Time) error {
	exec := func(query string, args ...any) error { _, err := tx.ExecContext(ctx, query, args...); return err }
	var org string
	var orgRev int
	if err := tx.QueryRowContext(ctx, `SELECT o.id,o.revision FROM personal_cutover c JOIN organisations o ON o.id=c.org_id WHERE c.singleton=1 AND c.config_sha256=?`, review.Pinned).Scan(&org, &orgRev); err != nil {
		return errors.New("the configuration pin changed")
	}
	oldS, curS := setPaths(old), setPaths(cur.Public())
	for _, e := range review.Effects {
		o := curS[e.Path]
		if e.Effect == "archive" || e.Effect == "revise" {
			o = oldS[e.Path]
		}
		if o == nil {
			return fmt.Errorf("unknown catalogue object %s", e.Path)
		}
		table, id := "credential_sets", o.set.ID
		if o.isService {
			table, id = "services", o.service.ID
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE id=?`, id).Scan(&exists); err != nil {
			return err
		}
		switch e.Effect {
		case "add":
			if exists == 1 {
				// Its deterministic ID came back: restore the archived row.
				if err := exec(`UPDATE `+table+` SET archived=?,revision=revision+1 WHERE id=?`, !o.isService && o.set.Kind == "cloudflare-mint", id); err != nil {
					return err
				}
				break
			}
			provider := "fleet"
			if o.service.Slug == "dns-cdn" {
				provider = "cloudflare"
			}
			if o.isService {
				if err := exec(`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES(?,?,?,?,?,1)`, id, org, o.service.Slug, o.service.Title, provider); err != nil {
					return err
				}
				break
			}
			// As the cut-over: a mint set only keeps its alias and is archived.
			if err := exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision,archived) VALUES(?,?,?,?,?,?,1,?)`, id, o.service.ID, provider, o.set.Slug, o.set.Title, o.set.Kind, o.set.Kind == "cloudflare-mint"); err != nil {
				return err
			}
			if err := exec(`INSERT INTO personal_aliases VALUES(?,?,?)`, o.set.Kind, o.set.Slug, id); err != nil {
				return err
			}
		case "archive":
			if exists != 1 {
				continue
			}
			if err := exec(`UPDATE `+table+` SET archived=1,revision=revision+1 WHERE id=?`, id); err != nil {
				return err
			}
		case "revise":
			if exists != 1 {
				continue
			}
			if err := exec(`UPDATE `+table+` SET revision=revision+1 WHERE id=?`, id); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown effect %q", e.Effect)
		}
		if o.isService {
			continue
		}
		if e.Effect == "add" {
			// A set the organisation's policy revision has no row for gets the
			// cut-over's defaults; a restored set keeps the rows it had.
			for _, r := range setPolicies(cur.TTL, cur.Scopes, o.set) {
				if err := exec(`INSERT INTO set_policies SELECT ?,?,?,?,?,0,?,? WHERE NOT EXISTS (SELECT 1 FROM set_policies WHERE set_id=? AND scope=? AND revision<=?)`, id, orgRev, r.scope, min(r.def, r.cap), r.cap, r.auto, r.standing, id, r.scope, orgRev); err != nil {
					return err
				}
			}
		} else if e.Effect == "revise" && o.set.Target == nil {
			// New Cloudflare scopes need a row too.
			for _, r := range setPolicies(cur.TTL, cur.Scopes, o.set) {
				if err := exec(`INSERT INTO set_policies SELECT ?,?,?,?,?,0,?,? WHERE NOT EXISTS (SELECT 1 FROM set_policies WHERE set_id=? AND scope=? AND revision<=?)`, id, orgRev, r.scope, min(r.def, r.cap), r.cap, r.auto, r.standing, id, r.scope, orgRev); err != nil {
					return err
				}
			}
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
	pinned, err := json.Marshal(cur.Public())
	if err != nil {
		return err
	}
	if err := exec(repinDDL); err != nil {
		return err
	}
	if err := exec(`UPDATE personal_cutover SET config_sha256=? WHERE singleton=1 AND config_sha256=?`, review.Config, review.Pinned); err != nil {
		return err
	}
	return exec(`INSERT INTO config_repins(at,old_sha256,new_sha256,pinned,signed,signer) VALUES(?,?,?,?,?,?)`, now.UnixMilli(), review.Pinned, review.Config, string(pinned), signed, signer)
}
