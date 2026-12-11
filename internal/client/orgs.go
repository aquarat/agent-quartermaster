package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Organisation requests (docs/API.md "Organisation requests"): `aqmas org ls`, `aqmas org
// request ORG --why ...` and `aqmas org create ORG [--title T] --why ...`. A request is the
// owner's to decide on a card, like every other; the broker gives the same answer whether or
// not an organisation of that name exists.

// OthersHidden and OthersShown are what `aqmas org ls` and aqmas_list_orgs say about
// organisations this host is not admitted to, as the owner's "Hosts may see organisation
// names" switch is off or on.
const (
	OthersHidden = "Organisations this host is not admitted to are not listed (the owner has not let hosts see organisation names): a name missing here may still exist. " +
		"To ask to be admitted to one: aqmas org request ORG --why \"...\"; to propose a new one: aqmas org create ORG --why \"...\". The owner decides."
	OthersShown = "Every organisation is listed (the owner lets hosts see organisation names); admitted false means this host may ask for nothing in it yet. " +
		"To ask to be admitted: aqmas org request ORG --why \"...\"; to propose a new one: aqmas org create ORG --why \"...\". The owner decides."
)

// orgsNote is the sentence for a listing.
func orgsNote(o *api.HostOrgs) string {
	if o.OthersHidden {
		return OthersHidden
	}
	return OthersShown
}

// OrgOptions is `aqmas org request` (Create false) or `aqmas org create` (Create true).
type OrgOptions struct {
	Org, Title, Why string
	Create          bool
}

var orgNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// orgsMissing explains a 404 for the organisation routes: a bastion that predates them
// answers with its router's plain 404, one without organisations with the API's own.
func orgsMissing(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusNotFound || ae.Code == api.ErrNotAdmitted {
		return err
	}
	if ae.Code == "http_404" {
		return errors.New("the bastion does not take organisation requests: it runs an aqmas older than 0.14.0. Ask the owner to upgrade the bastion, or to admit this host (or create the organisation) in the web UI")
	}
	return errors.New("the bastion has no organisations yet (they are activated in the web UI's Setup): ask the owner")
}

// Orgs fetches the organisations this host is admitted to (GET /v2/orgs).
func (e *Env) Orgs(ctx context.Context) (*api.HostOrgs, error) {
	_, c, err := e.authedClient()
	if err != nil {
		return nil, err
	}
	var out api.HostOrgs
	if err = c.do(ctx, "GET", "/v2/orgs", nil, &out); err != nil {
		return nil, orgsMissing(err)
	}
	if out.Orgs == nil {
		out.Orgs = []api.HostOrg{}
	}
	return &out, nil
}

// OrgLs runs `aqmas org ls`.
func (e *Env) OrgLs(ctx context.Context, asJSON bool) error {
	o, err := e.Orgs(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(e, struct {
			Orgs         []api.HostOrg `json:"organisations"`
			OthersHidden bool          `json:"others_hidden"`
			Note         string        `json:"note"`
		}{o.Orgs, o.OthersHidden, orgsNote(o)})
	}
	var in, out []api.HostOrg
	for _, x := range o.Orgs {
		if x.Admitted {
			in = append(in, x)
		} else {
			out = append(out, x)
		}
	}
	if len(in) == 0 {
		fmt.Fprintln(e.Stdout, "this host is not admitted to any organisation, so it can ask for nothing yet")
	} else {
		tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ORGANISATION\tTITLE\tLISTING\tGET\tSCOPE")
		for _, x := range in {
			listing, get := "off (aqmas ls shows nothing of it)", "allowed"
			if x.Discovery != nil && *x.Discovery {
				listing = "on (aqmas ls)"
			}
			if x.DenyGet != nil && *x.DenyGet {
				get = "off (use aqmas run)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", sanitize(x.Slug), sanitize(x.Title), listing, get, scopeColumn(x.Scope))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if !o.OthersHidden {
		fmt.Fprintln(e.Stdout, "\nOther organisations (not admitted; ask with aqmas org request ORG --why \"...\"):")
		if len(out) == 0 {
			fmt.Fprintln(e.Stdout, "  none")
		}
		tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
		for _, x := range out {
			fmt.Fprintf(tw, "  %s\t%s\n", sanitize(x.Slug), sanitize(x.Title))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	fmt.Fprintln(e.Stdout, "\n"+orgsNote(o))
	return nil
}

// OrgAsk runs `aqmas org request` or `aqmas org create`: it sends the request, prints the
// Ref and blocks until the owner admits this host (exit 0), denies (3), nobody decides in
// time or the enrolment ends (4), or ctx ends (the request is withdrawn, 130).
func (e *Env) OrgAsk(ctx context.Context, o OrgOptions) (api.OrgRequest, error) {
	var none api.OrgRequest
	cmd := "org request"
	if o.Create {
		cmd = "org create"
	}
	if !orgNameRE.MatchString(o.Org) {
		msg := "an organisation name is 1 to 63 lowercase letters, digits and hyphens, starting with a letter or digit"
		if l := strings.ToLower(o.Org); l != o.Org && orgNameRE.MatchString(l) {
			msg += " (did you mean " + l + "?)"
		}
		return none, &UsageError{Msg: msg}
	}
	if o.Title != "" && (!o.Create || !setTitleRE.MatchString(o.Title) || strings.TrimSpace(o.Title) != o.Title) {
		return none, &UsageError{Msg: "--title goes with org create and is 1 to 64 letters, digits, spaces, dots, underscores and hyphens"}
	}
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, &UsageError{Msg: cmd + " needs --why \"...\": what this host needs the organisation for (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, err
	}
	_, c, err := e.authedClient()
	if err != nil {
		return none, err
	}
	var r api.OrgRequest
	if err = c.do(ctx, "POST", "/v2/org-requests", api.OrgRequestBody{Slug: o.Org, Create: o.Create, Title: o.Title, Reason: why}, &r); err != nil {
		return none, orgsMissing(err)
	}
	// From here the broker holds a request the owner can decide: every way out either
	// withdraws it or says plainly that it may still be decided.
	id := r.ID
	if !safeID(id) {
		return none, errors.New("the broker answered without a usable request ID; if a card about " + o.Org + " appears on the approval page, deny it")
	}
	refCode := RefCode(id)
	e.logf("organisation request Ref %s", refCode)
	until := time.UnixMilli(r.Expires)
	if r.Expires <= 0 || time.Until(until) > 15*time.Minute {
		until = time.Now().Add(10 * time.Minute)
	}
	w := &ownerWait[api.OrgRequest]{e: e, c: c, what: "organisation request", ref: refCode, path: "/v2/org-requests/" + id, until: until, nothing: "the owner was not asked further",
		maybe:  fmt.Sprintf("organisation request %s could not be withdrawn and may still be decided by the owner until %s: check the approval page (deny the card with Ref %s), or afterwards `aqmas org ls`", refCode, until.Local().Format("15:04"), refCode),
		status: func(r api.OrgRequest) string { return r.Status },
		same:   func(got api.OrgRequest) bool { return got.ID == id && got.Slug == o.Org && got.Create == o.Create },
		after: func(got api.OrgRequest) string {
			if got.Status == api.OrgRequestApproved {
				return fmt.Sprintf("organisation request %s was APPROVED by the owner meanwhile: this host is admitted to %s (aqmas org ls)", refCode, o.Org)
			}
			if got.Status != "" && got.Status != api.OrgRequestPending {
				return fmt.Sprintf("organisation request %s is %s", refCode, got.Status)
			}
			return ""
		}}
	if !w.same(r) || r.Status != api.OrgRequestPending || r.Ref != refCode || o.Create && r.Title != firstNonEmpty(o.Title, o.Org) || !o.Create && r.Title != "" {
		return none, w.giveUp(errors.New("the broker's request differs from what was sent"))
	}
	if o.Create {
		e.logf("proposed: a new organisation %s titled %q · Ref %s", o.Org, r.Title, refCode)
	} else {
		e.logf("asked: admit this host to the organisation %s · Ref %s", o.Org, refCode)
	}
	e.logf("waiting for the owner to decide on the approval page (compare the Ref with the card; Ctrl-C withdraws)")
	if r, err = w.wait(ctx, r); err != nil {
		return r, err
	}
	switch r.Status {
	case api.OrgRequestApproved:
		e.logf("admitted: this host may now ask for credentials of %s. `aqmas org ls` lists it; `aqmas ls` lists its items if the owner turned listing on for it", o.Org)
		switch st := e.OrgScope(ctx, o.Org); st {
		case "ready":
			e.logf("%s can store values now (aqmas set import ... --create)", o.Org)
		case "none", "untested":
			e.logf("%s cannot store values yet: %s Until then aqmas set import --create into it is refused (scope_missing or scope_untested).", o.Org, ScopeWords(o.Org, st))
		default:
			if r.OrgCreated {
				e.logf("the owner created %s for this request: it may have no encryption key yet; aqmas org ls says whether it can store values", o.Org)
			}
		}
		return r, nil
	case api.OrgRequestDenied:
		return r, &DecisionError{Status: "denied", What: "organisation request " + refCode, Note: "the owner denied it; do not ask again unless the owner tells you to", OwnerNote: r.OwnerNote}
	case api.OrgRequestSuperseded:
		return r, &DecisionError{Status: "expired", What: "organisation request " + refCode, Note: "superseded: this host's enrolment was revoked or replaced before the owner decided"}
	case api.OrgRequestExpired:
		return r, &DecisionError{Status: "expired", What: "organisation request " + refCode, Note: "nobody decided within ten minutes"}
	case api.OrgRequestCancelled:
		return r, &DecisionError{Status: "cancelled", What: "organisation request " + refCode}
	}
	return r, errors.New("unexpected request status")
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// notFoundHint is added to a not_found for an organisation/service/set path: from here the
// host cannot tell a missing organisation from one that does not admit it.
func notFoundHint(err error, path string) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != api.ErrNotFound {
		return err
	}
	org, _, _ := strings.Cut(path, "/")
	return fmt.Errorf("%w (the organisation %s may not exist, or this host may not be admitted to it: aqmas org ls lists the organisations this host is admitted to; aqmas org request %s --why \"...\" asks to be admitted, aqmas org create %s --why \"...\" proposes a new one)", err, org, org, org)
}

// scopeColumn is the SCOPE column of aqmas org ls: whether values can be stored in the
// organisation (its encryption key exists and a passkey has opened it).
func scopeColumn(s string) string {
	switch s {
	case "ready":
		return "ready"
	case "untested":
		return "untested (owner: Security → Passkeys → Test)"
	case "none":
		return "no key (owner: Security → Buckets → Create)"
	}
	return "-"
}

// ScopeWords says, in the owner's words, why nothing can be stored in an organisation yet
// and what the owner does about it.
func ScopeWords(org, state string) string {
	if state == "untested" {
		return fmt.Sprintf("the encryption key of %s has not been tested yet, so nothing can be stored in it. The owner taps Test once on the approval page: Security → Passkeys → Test (or Test its key… on the organisation's card under Approvals).", org)
	}
	return fmt.Sprintf("the organisation %s has no encryption key yet, so nothing can be stored in it. The owner creates it on the approval page: Security → Buckets → Create (or Create its key… on the organisation's card under Approvals), then taps Test.", org)
}

// OrgScope is the scope state of an organisation this host is admitted to ("" when unknown:
// not admitted, an older bastion, or a store that is not sealed).
func (e *Env) OrgScope(ctx context.Context, org string) string {
	o, err := e.Orgs(ctx)
	if err != nil {
		return ""
	}
	for _, x := range o.Orgs {
		if x.Slug == org && x.Admitted {
			return x.Scope
		}
	}
	return ""
}

// ScopeError is a write refused because the organisation's encryption key is missing
// (scope_missing) or untested (scope_untested): the owner has to act, then the command is
// run again. Exit code 1, as for any other refusal of a write.
type ScopeError struct {
	Org, State string
	Err        error
}

func (e *ScopeError) Error() string {
	return ScopeWords(e.Org, e.State) + " Then run this command again."
}
func (e *ScopeError) Unwrap() error { return e.Err }

// scopeError turns the broker's scope_missing / scope_untested for a write to path into a
// ScopeError naming the organisation.
func scopeError(err error, path string) error {
	var ae *APIError
	if !errors.As(err, &ae) || (ae.Code != api.ErrScopeMissing && ae.Code != api.ErrScopeUntested) {
		return err
	}
	org, _, _ := strings.Cut(path, "/")
	st := "none"
	if ae.Code == api.ErrScopeUntested {
		st = "untested"
	}
	return &ScopeError{Org: org, State: st, Err: err}
}
