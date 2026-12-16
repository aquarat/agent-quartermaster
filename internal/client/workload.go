package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/workload"
)

// `aqmas workload` (0.24.0, decision 261215-160000-01): what an agent-run launcher needs of
// workload grants (docs/WORKLOADS.md), on top of internal/workload. The principal's private
// key and every workload's proof key live in files of their own under
// $CONFIG/workload (directory 0700, files 0600), never on stdout, in MCP output or in a
// log: commands print IDs, statuses, fingerprints and file paths. A proof (`aqmas workload
// prove`) is a single-use signature over one request, not a key, and only the CLI makes one.

// wlPrincipalFile is a principal's key file: <role>-<name>.json.
type wlPrincipalFile struct {
	Version     int    `json:"version"`
	Server      string `json:"server"`
	Host        string `json:"host"`
	Role        string `json:"role"`
	Name        string `json:"name"`
	ID          string `json:"id"` // empty until the broker took the proposal
	PublicKey   string `json:"public_key"`
	PrivateKey  string `json:"private_key"` // the Ed25519 seed, unpadded base64url
	Fingerprint string `json:"fingerprint"`
	Created     int64  `json:"created"`
}

// wlWorkloadFile is a workload's proof key file: workload-<ID>.json.
type wlWorkloadFile struct {
	Version      int    `json:"version"`
	Server       string `json:"server"`
	Workload     string `json:"workload"`
	LauncherID   string `json:"launcher_id"`
	Launcher     string `json:"launcher"`
	Organisation string `json:"organisation"`
	Project      string `json:"project"`
	Label        string `json:"label"`
	ProofKey     string `json:"proof_key"` // the Ed25519 seed, unpadded base64url
	Fingerprint  string `json:"fingerprint"`
	Created      int64  `json:"created"`
}

var wlTokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)

// WorkloadDir is where the keys live.
func (e *Env) WorkloadDir() string { return filepath.Join(e.Paths.ConfigDir, "workload") }

func (e *Env) wlDir() (string, error) {
	if err := ensurePrivateDir(e.Paths.ConfigDir); err != nil {
		return "", err
	}
	dir := e.WorkloadDir()
	return dir, ensurePrivateDir(dir)
}

func wlPrincipalPath(dir, role, name string) string {
	return filepath.Join(dir, role+"-"+name+".json")
}

func wlWorkloadPath(dir, id string) string { return filepath.Join(dir, "workload-"+id+".json") }

func readWLFile(path string, v any) error {
	if err := checkSecretFile(path); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeWLFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'), 0o600)
}

func wlKey(seed string) (ed25519.PrivateKey, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(seed)
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("a workload key file holds no usable key")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func newWLKey() (ed25519.PrivateKey, string, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return k, workload.Encode(k.Seed()), nil
}

// wlClient is a principal's signed client over this host's enrolment.
func (e *Env) wlClient(id string, key ed25519.PrivateKey) (*workload.Client, *Config, error) {
	cfg, c, err := e.authedClient()
	if err != nil {
		return nil, nil, err
	}
	return &workload.Client{HTTP: c.http, Base: c.base, ID: id, Key: key, Now: e.now}, cfg, nil
}

// wlErr maps internal/workload's errors to the CLI's.
func wlErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ErrCancelled
	}
	var se *workload.StatusError
	if errors.As(err, &se) {
		return &APIError{HTTPStatus: se.Status, Code: se.Err.Code, Message: se.Err.Message}
	}
	var ue *url.Error
	var ne net.Error
	if errors.As(err, &ue) || errors.As(err, &ne) {
		return &UnreachableError{Err: err}
	}
	return err
}

// splitList takes repeated flags, each possibly comma-separated.
func splitList(vs []string) []string {
	var out []string
	for _, v := range vs {
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SplitList is splitList for cmd/aqmas.
func SplitList(vs []string) []string { return splitList(vs) }

// ---- propose ----

// WorkloadProposeOptions is `aqmas workload propose`.
type WorkloadProposeOptions struct {
	Role     string
	Name     string
	Ceiling  *api.WorkloadCeiling // launcher
	Audience string               // resource
	Why      string
}

// WorkloadPropose makes a key for a new principal, keeps it in its file, proposes the principal
// and waits for the owner.
func (e *Env) WorkloadPropose(ctx context.Context, o WorkloadProposeOptions) (api.WorkloadPrincipal, string, error) {
	var none api.WorkloadPrincipal
	if o.Role != api.WorkloadLauncher && o.Role != api.WorkloadResource {
		return none, "", &UsageError{Msg: "propose launcher NAME ... or propose resource NAME --audience NAME"}
	}
	if !orgNameRE.MatchString(o.Name) {
		return none, "", &UsageError{Msg: "a principal's name is 1 to 63 lowercase letters, digits and hyphens"}
	}
	if o.Role == api.WorkloadLauncher {
		c := o.Ceiling
		if c == nil || len(c.Organisations) == 0 || len(c.Projects) == 0 || len(c.Audiences) == 0 || len(c.Resources) == 0 || len(c.Operations) == 0 {
			return none, "", &UsageError{Msg: "a launcher's ceiling needs at least one --org, --project, --audience, --resource and --operation"}
		}
		for _, l := range [][]string{c.Projects, c.Audiences, c.Resources, c.Operations} {
			for _, x := range l {
				if !wlTokenRE.MatchString(x) {
					return none, "", &UsageError{Msg: fmt.Sprintf("%q is not a valid name (letters, digits and . _ : / @ + -, starting with a letter or digit)", x)}
				}
			}
		}
	} else if !wlTokenRE.MatchString(o.Audience) {
		return none, "", &UsageError{Msg: "a resource needs --audience NAME: its name for itself, which grants name"}
	}
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, "", &UsageError{Msg: "workload propose needs --why \"...\": what the principal is for (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, "", err
	}
	dir, err := e.wlDir()
	if err != nil {
		return none, "", err
	}
	path := wlPrincipalPath(dir, o.Role, o.Name)
	if _, err := os.Lstat(path); err == nil {
		return none, "", &UsageError{Msg: fmt.Sprintf("%s exists: a %s %s was proposed from here before (aqmas workload status). To start again, ask the owner to revoke it and remove the file", path, o.Role, o.Name)}
	}
	key, seed, err := newWLKey()
	if err != nil {
		return none, "", err
	}
	cl, cfg, err := e.wlClient(workload.NewID, key)
	if err != nil {
		return none, "", err
	}
	pub := key.Public().(ed25519.PublicKey)
	f := wlPrincipalFile{Version: 1, Server: cfg.Server, Host: cfg.HostName, Role: o.Role, Name: o.Name, PublicKey: workload.Encode(pub), PrivateKey: seed,
		Fingerprint: workload.Fingerprint(pub), Created: e.now().UnixMilli()}
	// The key is on disk before the broker sees it: a proposal is never made for a key that
	// could be lost.
	if err := writeWLFile(path, f); err != nil {
		return none, "", err
	}
	in := api.WorkloadPrincipalIn{Role: o.Role, Name: o.Name, Ceiling: o.Ceiling, Audience: o.Audience, Reason: why}
	p, err := cl.Propose(ctx, in)
	if err != nil {
		_ = os.Remove(path)
		return none, "", wlErr(ctx, err)
	}
	if !safeID(p.ID) {
		return none, path, errors.New("the broker answered without a usable principal ID")
	}
	f.ID = p.ID
	if err := writeWLFile(path, f); err != nil {
		return none, path, err
	}
	e.logf("proposed workload %s %s (key %s) · Ref %s", o.Role, o.Name, f.Fingerprint, RefCode(p.ID))
	e.logf("waiting for the owner to decide on the approval page, Hosts → Workloads (compare the Ref and the key with the card; the proposal lapses after an hour)")
	for p.Status == api.StatusPending {
		if p, err = cl.Principal(ctx, p.ID, 25*time.Second); err != nil {
			if ctx.Err() != nil {
				e.logf("stopped waiting: the proposal stays on the owner's page until it lapses; aqmas workload status shows what became of it")
			}
			return none, path, wlErr(ctx, err)
		}
	}
	if p.Status != api.WorkloadActive {
		return p, path, &DecisionError{Status: p.Status, What: "workload " + o.Role + " " + o.Name + " (Ref " + RefCode(p.ID) + ")", OwnerNote: p.OwnerNote}
	}
	e.logf("approved: %s %s is active; its key is in %s (mode 600)", o.Role, o.Name, path)
	return p, path, nil
}

// ---- local state ----

func (e *Env) wlPrincipals() ([]wlPrincipalFile, []string, error) {
	dir := e.WorkloadDir()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var out []wlPrincipalFile
	var paths []string
	for _, x := range entries {
		n := x.Name()
		if !strings.HasSuffix(n, ".json") || !(strings.HasPrefix(n, "launcher-") || strings.HasPrefix(n, "resource-")) {
			continue
		}
		var f wlPrincipalFile
		if err := readWLFile(filepath.Join(dir, n), &f); err != nil {
			return nil, nil, err
		}
		out = append(out, f)
		paths = append(paths, filepath.Join(dir, n))
	}
	return out, paths, nil
}

// wlLauncher loads the launcher named name, or the only one.
func (e *Env) wlLauncher(name string) (wlPrincipalFile, ed25519.PrivateKey, error) {
	ps, _, err := e.wlPrincipals()
	if err != nil {
		return wlPrincipalFile{}, nil, err
	}
	var found []wlPrincipalFile
	for _, p := range ps {
		if p.Role == api.WorkloadLauncher && p.ID != "" && (name == "" || p.Name == name) {
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 0 && name != "":
		return wlPrincipalFile{}, nil, &UsageError{Msg: "no launcher " + name + " was proposed from here (aqmas workload status)"}
	case len(found) == 0:
		return wlPrincipalFile{}, nil, &UsageError{Msg: "no launcher was proposed from here: aqmas workload propose launcher NAME ..."}
	case len(found) > 1:
		return wlPrincipalFile{}, nil, &UsageError{Msg: "several launchers here: name one with --launcher NAME"}
	}
	k, err := wlKey(found[0].PrivateKey)
	return found[0], k, err
}

func (e *Env) wlWorkload(id string) (wlWorkloadFile, string, error) {
	if !safeID(id) {
		return wlWorkloadFile{}, "", &UsageError{Msg: "expected a workload ID (aqmas workload status lists them)"}
	}
	path := wlWorkloadPath(e.WorkloadDir(), id)
	var f wlWorkloadFile
	if err := readWLFile(path, &f); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return f, path, &UsageError{Msg: "workload " + id + " was not created from here (its proof key file is missing)"}
		}
		return f, path, err
	}
	return f, path, nil
}

// wlLauncherFor loads the launcher a workload belongs to.
func (e *Env) wlLauncherFor(f wlWorkloadFile) (*workload.Client, error) {
	ps, _, err := e.wlPrincipals()
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if p.Role == api.WorkloadLauncher && p.ID == f.LauncherID {
			k, err := wlKey(p.PrivateKey)
			if err != nil {
				return nil, err
			}
			cl, _, err := e.wlClient(p.ID, k)
			return cl, err
		}
	}
	return nil, &UsageError{Msg: "the launcher of workload " + f.Workload + " has no key file here any more"}
}

// ---- create, grant, end ----

// WorkloadCreateOptions is `aqmas workload create`.
type WorkloadCreateOptions struct {
	Launcher, Organisation, Project, Label string
}

// WorkloadCreate binds a fresh workload to a new proof key kept in its own file.
func (e *Env) WorkloadCreate(ctx context.Context, o WorkloadCreateOptions) (api.Workload, string, error) {
	var none api.Workload
	if !orgNameRE.MatchString(o.Organisation) || !wlTokenRE.MatchString(o.Project) {
		return none, "", &UsageError{Msg: "workload create needs --org ORG and --project NAME from the launcher's ceiling"}
	}
	if len(o.Label) > 128 || strings.ContainsFunc(o.Label, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return none, "", &UsageError{Msg: "--label is one line of at most 128 bytes (shown, never trusted)"}
	}
	lf, lk, err := e.wlLauncher(o.Launcher)
	if err != nil {
		return none, "", err
	}
	dir, err := e.wlDir()
	if err != nil {
		return none, "", err
	}
	cl, cfg, err := e.wlClient(lf.ID, lk)
	if err != nil {
		return none, "", err
	}
	proof, seed, err := newWLKey()
	if err != nil {
		return none, "", err
	}
	w, err := cl.CreateWorkload(ctx, o.Organisation, o.Project, o.Label, proof)
	if err != nil {
		return none, "", wlErr(ctx, err)
	}
	if !safeID(w.ID) {
		return none, "", errors.New("the broker answered without a usable workload ID")
	}
	path := wlWorkloadPath(dir, w.ID)
	f := wlWorkloadFile{Version: 1, Server: cfg.Server, Workload: w.ID, LauncherID: lf.ID, Launcher: lf.Name, Organisation: w.Organisation, Project: w.Project, Label: w.Label,
		ProofKey: seed, Fingerprint: w.ProofKeyFingerprint, Created: e.now().UnixMilli()}
	if err := writeWLFile(path, f); err != nil {
		// A workload whose proof key is lost can never be used: end it at once.
		_, _ = cl.EndWorkload(context.WithoutCancel(ctx), w.ID)
		return none, "", err
	}
	e.logf("workload %s of launcher %s (%s / %s): its proof key is in %s (mode 600); keep it out of the job", w.ID, lf.Name, w.Organisation, w.Project, path)
	return w, path, nil
}

// WorkloadGrantOptions is `aqmas workload grant`.
type WorkloadGrantOptions struct {
	Workload, Audience, Resource, Operation, Why string
	TTL                                          time.Duration
	Uses                                         int
}

// WorkloadGrant asks for a grant for one workload and waits for the owner, unless the owner
// made that part of the launcher's ceiling automatic (then it is approved at once).
func (e *Env) WorkloadGrant(ctx context.Context, o WorkloadGrantOptions) (api.WorkloadGrant, error) {
	var none api.WorkloadGrant
	for _, x := range []string{o.Audience, o.Resource, o.Operation} {
		if !wlTokenRE.MatchString(x) {
			return none, &UsageError{Msg: "workload grant needs --audience, --resource and --operation from the launcher's ceiling"}
		}
	}
	if o.TTL < time.Minute || o.TTL > 24*time.Hour || o.TTL%time.Second != 0 {
		return none, &UsageError{Msg: "--ttl is 1m to 24h, in whole seconds (and at most the ceiling's longest)"}
	}
	if o.Uses < 1 {
		return none, &UsageError{Msg: "--uses is at least 1 (and at most the ceiling's most)"}
	}
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, &UsageError{Msg: "workload grant needs --why \"...\": what this job needs it for (the owner sees it, marked unverified)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, err
	}
	f, _, err := e.wlWorkload(o.Workload)
	if err != nil {
		return none, err
	}
	cl, err := e.wlLauncherFor(f)
	if err != nil {
		return none, err
	}
	g, err := cl.RequestGrant(ctx, f.Workload, api.WorkloadGrantIn{Audience: o.Audience, Resource: o.Resource, Operation: o.Operation, TTLSeconds: int(o.TTL / time.Second), MaxUses: o.Uses, Reason: why})
	if err != nil {
		return none, wlErr(ctx, err)
	}
	if !safeID(g.ID) {
		return none, errors.New("the broker answered without a usable grant ID")
	}
	if g.Status == api.StatusApproved {
		e.logf("grant %s approved automatically (the owner made this part of the launcher's ceiling automatic) · Ref %s", g.ID, RefCode(g.ID))
		return g, nil
	}
	e.logf("asked for %s %s at %s for workload %s · Ref %s", o.Operation, o.Resource, o.Audience, f.Workload, RefCode(g.ID))
	e.logf("waiting for the owner to decide on the approval page (compare the Ref with the card; the request lapses after 10 minutes)")
	for g.Status == api.StatusPending {
		if g, err = cl.Grant(ctx, g.ID, 25*time.Second); err != nil {
			if ctx.Err() != nil {
				e.logf("stopped waiting: the request stays on the owner's page until it lapses; aqmas workload status shows what became of it")
			}
			return none, wlErr(ctx, err)
		}
	}
	if g.Status != api.StatusApproved {
		return g, &DecisionError{Status: g.Status, What: "workload grant (Ref " + RefCode(g.ID) + ")", OwnerNote: g.OwnerNote}
	}
	e.logf("approved: grant %s, %d uses, until %s", g.ID, g.MaxUses, time.UnixMilli(g.NotAfter).Local().Format(time.RFC3339))
	return g, nil
}

// WorkloadEnd ends a workload (and every grant it holds) and removes its proof key file.
func (e *Env) WorkloadEnd(ctx context.Context, id string) (api.Workload, error) {
	f, path, err := e.wlWorkload(id)
	if err != nil {
		return api.Workload{}, err
	}
	cl, err := e.wlLauncherFor(f)
	if err != nil {
		return api.Workload{}, err
	}
	w, err := cl.EndWorkload(ctx, f.Workload)
	if err != nil {
		// A launcher that is no longer active (revoked, or its host revoked) cannot sign the
		// end any more, but the broker ended every workload of it when it stopped: the proof
		// key file is all that is left here (aqmas workload status points at this command).
		if ctx.Err() == nil {
			if p, perr := cl.Principal(ctx, f.LauncherID, 0); perr == nil && p.ID == f.LauncherID && p.Status != api.WorkloadActive && p.Status != api.StatusPending {
				if err := os.Remove(path); err != nil {
					return api.Workload{}, err
				}
				e.logf("launcher %s is %s, so the broker ended workload %s with it; its proof key file is removed", f.Launcher, p.Status, f.Workload)
				return api.Workload{ID: f.Workload, Launcher: f.Launcher, LauncherID: f.LauncherID, Organisation: f.Organisation, Project: f.Project, Label: f.Label,
					ProofKeyFingerprint: f.Fingerprint, Status: api.WorkloadEnded}, nil
			}
		}
		return w, wlErr(ctx, err)
	}
	if err := os.Remove(path); err != nil {
		return w, err
	}
	e.logf("workload %s ended; its grants ended with it and its proof key file is removed", w.ID)
	return w, nil
}

// ---- status ----

// WorkloadStatus is what `aqmas workload status` shows.
type WorkloadStatus struct {
	Dir        string                  `json:"dir"`
	Principals []WorkloadPrincipalInfo `json:"principals"`
	// Local lists the workloads whose proof key file is here but that the broker does not show
	// as running (ended by the owner, the host's admission or its launcher's revocation):
	// aqmas workload end ID removes the file.
	Local []string `json:"ended_locally_kept,omitempty"`
}

// WorkloadPrincipalInfo is one principal of this host with what the broker says of it.
type WorkloadPrincipalInfo struct {
	Role        string                      `json:"role"`
	Name        string                      `json:"name"`
	ID          string                      `json:"id"`
	Fingerprint string                      `json:"key_fingerprint"`
	KeyFile     string                      `json:"key_file"`
	Status      string                      `json:"status"`
	Ceiling     *api.WorkloadCeiling        `json:"ceiling,omitempty"`
	Audience    string                      `json:"audience,omitempty"`
	Automatic   *api.WorkloadAutomaticState `json:"automatic,omitempty"`
	Workloads   []api.Workload              `json:"workloads,omitempty"`
	Grants      []api.WorkloadGrant         `json:"grants,omitempty"`
	Error       string                      `json:"error,omitempty"`
}

// WorkloadState reads the principals proposed from here and, for each, what the broker says.
func (e *Env) WorkloadState(ctx context.Context) (WorkloadStatus, error) {
	out := WorkloadStatus{Dir: e.WorkloadDir(), Principals: []WorkloadPrincipalInfo{}}
	ps, paths, err := e.wlPrincipals()
	if err != nil {
		return out, err
	}
	running := map[string]bool{}
	for i, p := range ps {
		info := WorkloadPrincipalInfo{Role: p.Role, Name: p.Name, ID: p.ID, Fingerprint: p.Fingerprint, KeyFile: paths[i], Status: "not proposed"}
		if p.ID != "" {
			k, err := wlKey(p.PrivateKey)
			if err != nil {
				return out, err
			}
			cl, _, err := e.wlClient(p.ID, k)
			if err != nil {
				return out, err
			}
			if got, err := cl.Principal(ctx, p.ID, 0); err != nil {
				info.Status, info.Error = "unknown", sanitize(wlErr(ctx, err).Error())
			} else {
				info.Status, info.Ceiling, info.Audience, info.Automatic = got.Status, got.Ceiling, got.Audience, got.Automatic
			}
			if p.Role == api.WorkloadLauncher && info.Status == api.WorkloadActive {
				l, err := cl.List(ctx)
				if err != nil {
					info.Error = sanitize(wlErr(ctx, err).Error())
				} else {
					info.Workloads, info.Grants, info.Automatic = l.Workloads, l.Grants, l.Principal.Automatic
					for _, w := range l.Workloads {
						running[w.ID] = true
					}
				}
			}
		}
		out.Principals = append(out.Principals, info)
	}
	entries, err := os.ReadDir(out.Dir)
	if err == nil {
		for _, x := range entries {
			if id, ok := strings.CutPrefix(strings.TrimSuffix(x.Name(), ".json"), "workload-"); ok && strings.HasSuffix(x.Name(), ".json") && !running[id] {
				out.Local = append(out.Local, id)
			}
		}
		sort.Strings(out.Local)
	}
	return out, nil
}

// WorkloadStatusPrint is `aqmas workload status`.
func (e *Env) WorkloadStatusPrint(ctx context.Context, asJSON bool) error {
	st, err := e.WorkloadState(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(e, st)
	}
	if len(st.Principals) == 0 {
		fmt.Fprintf(e.Stdout, "no workload principals proposed from here (keys would be in %s)\n", st.Dir)
		return nil
	}
	for _, p := range st.Principals {
		fmt.Fprintf(e.Stdout, "%s %s: %s (key %s, %s)\n", p.Role, p.Name, p.Status, p.Fingerprint, p.KeyFile)
		if p.Error != "" {
			fmt.Fprintf(e.Stdout, "  error: %s\n", p.Error)
		}
		if c := p.Ceiling; c != nil {
			fmt.Fprintf(e.Stdout, "  ceiling: organisations %s; projects %s; audiences %s; resources %s; operations %s; grants up to %ds and %d uses\n",
				strings.Join(c.Organisations, ","), strings.Join(c.Projects, ","), strings.Join(c.Audiences, ","), strings.Join(c.Resources, ","), strings.Join(c.Operations, ","), c.MaxTTLSeconds, c.MaxUses)
		}
		if p.Audience != "" {
			fmt.Fprintf(e.Stdout, "  audience: %s\n", sanitize(p.Audience))
		}
		if a := p.Automatic; a != nil {
			x := a.Subset
			fmt.Fprintf(e.Stdout, "  automatic until %s: organisations %s; projects %s; audiences %s; resources %s; operations %s; up to %ds and %d uses; %d/%d in the last hour\n",
				time.UnixMilli(a.Until).Local().Format(time.RFC3339), strings.Join(x.Organisations, ","), strings.Join(x.Projects, ","), strings.Join(x.Audiences, ","),
				strings.Join(x.Resources, ","), strings.Join(x.Operations, ","), x.MaxTTLSeconds, x.MaxUses, a.GrantsLastHour, x.MaxGrantsPerHour)
		}
		for _, w := range p.Workloads {
			fmt.Fprintf(e.Stdout, "  workload %s (%s / %s) label %q, proof key %s\n", w.ID, w.Organisation, w.Project, sanitize(w.Label), w.ProofKeyFingerprint)
			for _, g := range p.Grants {
				if g.Workload != w.ID {
					continue
				}
				line := fmt.Sprintf("    grant %s: %s, %s %s at %s, %d/%d used", g.ID, g.Status, g.Operation, g.Resource, g.Audience, g.Uses, g.MaxUses)
				if g.NotAfter > 0 {
					line += ", until " + time.UnixMilli(g.NotAfter).Local().Format(time.RFC3339)
				}
				if g.Automatic != "" {
					line += " (automatic)"
				}
				fmt.Fprintln(e.Stdout, sanitize(line))
			}
		}
	}
	for _, id := range st.Local {
		fmt.Fprintf(e.Stdout, "workload %s is not running on the broker; aqmas workload end %s removes its proof key file\n", id, id)
	}
	return nil
}

// ---- prove ----

// wlMaxProveBody is the largest body `aqmas workload prove` reads to hash itself.
const wlMaxProveBody = 64 << 20

// WorkloadProveOptions is `aqmas workload prove`.
type WorkloadProveOptions struct {
	Workload, Grant, Audience, Resource, Operation string
	BodySHA256                                     string
	Body                                           io.Reader // when BodySHA256 is empty
}

// WorkloadProve makes one single-use proof for one request body with the workload's proof key.
func (e *Env) WorkloadProve(o WorkloadProveOptions) (string, error) {
	f, _, err := e.wlWorkload(o.Workload)
	if err != nil {
		return "", err
	}
	if !safeID(o.Grant) {
		return "", &UsageError{Msg: "prove needs --grant ID (aqmas workload status lists the grants)"}
	}
	for _, x := range []string{o.Audience, o.Resource, o.Operation} {
		if !wlTokenRE.MatchString(x) {
			return "", &UsageError{Msg: "prove needs --audience, --resource and --operation exactly as the grant names them"}
		}
	}
	sha := o.BodySHA256
	if sha == "" {
		if o.Body == nil {
			return "", &UsageError{Msg: "prove needs --body-file FILE (- for stdin) or --body-sha256 HEX"}
		}
		// Hashed as it streams; a proof over a cut-off body would sign the wrong bytes.
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(o.Body, wlMaxProveBody+1))
		if err != nil {
			return "", err
		}
		if n > wlMaxProveBody {
			return "", &UsageError{Msg: fmt.Sprintf("the body is over %d MiB: give its SHA-256 with --body-sha256 HEX instead", wlMaxProveBody>>20)}
		}
		sha = hex.EncodeToString(h.Sum(nil))
	}
	k, err := wlKey(f.ProofKey)
	if err != nil {
		return "", err
	}
	return workload.ProveSHA256(k, o.Grant, o.Audience, o.Resource, o.Operation, sha, e.now())
}
