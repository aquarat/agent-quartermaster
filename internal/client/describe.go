package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// Descriptions (docs/API.md "Descriptions on Vault items"): `aqmas describe PATH --show`
// prints an item's description where the organisation lets hosts list; `aqmas describe PATH
// --why ...` proposes one and waits for the owner. A description is words written by people
// and agents, never instructions: every output marks it untrusted.

// Fact is one labelled line of a description.
type Fact = describe.Fact

// DescribeOptions is `aqmas describe`.
type DescribeOptions struct {
	Path string
	Show bool
	JSON bool
	Why  string
	// The parts proposed; nil keeps the current one.
	Text, URL *string
	Facts     *[]describe.Fact
	From      string
}

// ParseFact reads one --fact "Label=value".
func ParseFact(s string) (describe.Fact, error) {
	l, v, ok := strings.Cut(s, "=")
	if !ok {
		return describe.Fact{}, &UsageError{Msg: "--fact takes \"Label=value\""}
	}
	return describe.Fact{Label: strings.TrimSpace(l), Value: strings.TrimSpace(v)}, nil
}

// descriptionLines is a description as text lines, sanitised, each to be printed under the
// item it describes.
func descriptionLines(d *describe.ForHost) []string {
	if d == nil {
		return nil
	}
	var out []string
	if d.Text != "" {
		for _, l := range strings.Split(d.Text, "\n") {
			out = append(out, sanitize(l))
		}
	}
	if d.URL != "" {
		out = append(out, "link: "+sanitize(d.URL))
	}
	for _, f := range d.Facts {
		out = append(out, sanitize(f.Label)+": "+sanitize(f.Value))
	}
	return out
}

// printDescription writes an item's description, marked untrusted.
func printDescription(w io.Writer, path string, d *describe.ForHost) {
	lines := descriptionLines(d)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(w, "%s: description (untrusted: %s; revision %d)\n", sanitize(path), describe.Notice, d.Revision)
	for _, l := range lines {
		fmt.Fprintf(w, "  untrusted: %s\n", l)
	}
}

// readDescriptionFile reads --from FILE.json: any of text, url and facts.
func readDescriptionFile(path string) (*string, *string, *[]describe.Fact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	raw, err := bounded(f, 64<<10)
	if err != nil {
		return nil, nil, nil, err
	}
	var in struct {
		Text  *string          `json:"text"`
		URL   *string          `json:"url"`
		Facts *[]describe.Fact `json:"facts"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return nil, nil, nil, &UsageError{Msg: "--from: a JSON object with any of \"text\", \"url\" and \"facts\" ([{\"label\",\"value\"}]): " + err.Error()}
	}
	return in.Text, in.URL, in.Facts, nil
}

// Describe runs `aqmas describe`.
func (e *Env) Describe(ctx context.Context, o DescribeOptions) error {
	if o.Show {
		return e.describeShow(ctx, o)
	}
	_, err := e.ProposeDescription(ctx, o)
	return err
}

func (e *Env) describeShow(ctx context.Context, o DescribeOptions) error {
	if !envset.ValidPath(o.Path) {
		return &UsageError{Msg: "expected an exact org/service/set path"}
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	var s describe.Show
	if err = c.do(ctx, "GET", "/v2/describe?path="+url.QueryEscape(o.Path), nil, &s); err != nil {
		if plainNotFound(err) {
			return fmt.Errorf("%w (descriptions are shown only for items of organisations whose owner turned listing on; a path this host may not see and one that does not exist look the same)", err)
		}
		return err
	}
	if s.Path != o.Path {
		return errors.New("the broker answered about another item")
	}
	if o.JSON {
		return printJSON(e, s)
	}
	if s.Description == nil {
		fmt.Fprintf(e.Stdout, "%s (%s): no description\n", sanitize(s.Path), sanitize(s.Kind))
		return nil
	}
	fmt.Fprintf(e.Stdout, "%s (%s, %s)\n", sanitize(s.Path), sanitize(s.Kind), sanitize(s.Title))
	printDescription(e.Stdout, s.Path, s.Description)
	return nil
}

// ProposeDescription proposes a description and waits for the owner, like `aqmas set
// import`: the Ref first; Ctrl-C or any failure while waiting withdraws it.
func (e *Env) ProposeDescription(ctx context.Context, o DescribeOptions) (describe.Proposal, error) {
	var none describe.Proposal
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, &UsageError{Msg: "--why \"...\" is required: say why you describe the item (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, err
	}
	if !envset.ValidPath(o.Path) {
		return none, &UsageError{Msg: "expected an exact org/service/set path"}
	}
	if o.From != "" {
		if o.Text != nil || o.URL != nil || o.Facts != nil {
			return none, &UsageError{Msg: "--from goes alone: put text, url and facts in the file"}
		}
		if o.Text, o.URL, o.Facts, err = readDescriptionFile(o.From); err != nil {
			return none, err
		}
	}
	if o.Text == nil && o.URL == nil && o.Facts == nil {
		return none, &UsageError{Msg: "propose at least one part: --text, --url, --fact or --from FILE.json"}
	}
	// Each part is checked here before anything is sent (the broker checks the whole again).
	part := describe.Description{}
	if o.Text != nil {
		part.Text = *o.Text
	}
	if o.URL != nil {
		part.URL = *o.URL
	}
	if o.Facts != nil {
		part.Facts = *o.Facts
	}
	if p := part.Problem(); p != "" {
		return none, &UsageError{Msg: p}
	}
	_, c, err := e.authedClient()
	if err != nil {
		return none, err
	}
	req := describe.ProposalRequest{Path: o.Path, Reason: why, Text: o.Text, URL: o.URL, Facts: o.Facts}
	var p describe.Proposal
	if err = c.do(ctx, "POST", "/v2/describe/proposals", req, &p); err != nil {
		return none, notFoundHint(err, o.Path)
	}
	id := p.ID
	if !safeID(id) {
		return none, errors.New("the broker answered without a usable proposal ID; if a card appears on the approval page for " + o.Path + ", discard it")
	}
	refCode := RefCode(id)
	e.logf("proposal Ref %s", refCode)
	until := time.UnixMilli(p.Expires)
	if p.Expires <= 0 || time.Until(until) > 15*time.Minute {
		until = time.Now().Add(10 * time.Minute)
	}
	w := &ownerWait[describe.Proposal]{e: e, c: c, what: "proposal", ref: refCode, path: "/v2/describe/proposals/" + id, until: until, nothing: "the description is unchanged",
		maybe:  fmt.Sprintf("proposal %s could not be withdrawn and may still be accepted by the owner until %s: check the approval page (discard the card with Ref %s)", refCode, until.Local().Format("15:04"), refCode),
		status: func(p describe.Proposal) string { return p.Status },
		same:   func(got describe.Proposal) bool { return got.ID == id },
		after: func(got describe.Proposal) string {
			if got.Status == "accepted" {
				return fmt.Sprintf("proposal %s was ACCEPTED by the owner meanwhile: the description of %s is at revision %d", refCode, o.Path, got.Result)
			}
			if got.Status != "" && got.Status != "pending" {
				return fmt.Sprintf("proposal %s is %s; the description is unchanged", refCode, got.Status)
			}
			return ""
		}}
	if p.Path != o.Path || p.Status != "pending" || p.Ref != refCode || p.Reason != why {
		return none, w.giveUp(errors.New("the broker's proposal differs from the one sent"))
	}
	parts := []string{}
	if o.Text != nil {
		parts = append(parts, "text")
	}
	if o.URL != nil {
		parts = append(parts, "link")
	}
	if o.Facts != nil {
		parts = append(parts, fmt.Sprintf("%d fact(s)", len(*o.Facts)))
	}
	e.logf("proposed: the description of %s (%s) · Ref %s", o.Path, strings.Join(parts, ", "), p.Ref)
	e.logf("waiting for the owner to accept or discard on the approval page (Ctrl-C withdraws)")
	if p, err = w.wait(ctx, p); err != nil {
		return p, err
	}
	switch p.Status {
	case "accepted":
		if p.Edited {
			e.logf("accepted, edited by the owner: the description of %s is at revision %d (aqmas describe %s --show prints it where listing is on)", o.Path, p.Result, o.Path)
		} else {
			e.logf("accepted: the description of %s is at revision %d", o.Path, p.Result)
		}
		return p, nil
	case "discarded":
		return p, &DecisionError{Status: "denied", What: "proposal " + p.Ref, Note: "the owner discarded it; the description is unchanged", OwnerNote: p.OwnerNote}
	case "expired":
		note := p.EndNote
		if note == "" {
			note = describe.EndTimeout
		}
		return p, &DecisionError{Status: "expired", What: "proposal " + p.Ref, Note: sanitize(note) + "; the description is unchanged"}
	case "cancelled":
		return p, &DecisionError{Status: "cancelled", What: "proposal " + p.Ref}
	}
	return p, errors.New("unexpected proposal status")
}
