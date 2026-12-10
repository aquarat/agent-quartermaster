package server

// Letting a host join and admitting it to an organisation, in one passkey tap (decision
// 261210-160000-01). The enrolment approval carries the admission as its plan (canonical v2): the
// org_host "admit" change without its host, which exists only once the enrolment is approved.
// The broker checks the plan against the catalogue when it issues the challenge and again in
// the transaction that approves the enrolment; there, once the host is created, it fills the
// host in from the catalogue and applies the admission as the catalogue's own org_host change.
// Either both happen or neither does.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// joinAdmitChallenge builds an enrolment approval that also admits the host: the enrolment's
// own action (its keys, checked as for any approval), and the plan checked against the
// catalogue as it is now.
func (s *Server) joinAdmitChallenge(ctx context.Context, sess, id string, in api.ChallengeRequest) (canon.Action, error) {
	plan := in.Plan
	in.Plan = ""
	if in.Action != canon.ActionApprove {
		return canon.Action{Object: canon.ObjectEnrollment, ID: id}, errBad("only an approval admits the host")
	}
	var c api.CatalogueChange
	if json.Unmarshal([]byte(plan), &c) != nil {
		return canon.Action{Object: canon.ObjectEnrollment, ID: id}, errBad("invalid admission")
	}
	var a canon.Action
	err := s.store.Tx(ctx, func(q *store.Q) error {
		var err error
		if a, err = s.buildActionQ(ctx, q, canon.ObjectEnrollment, id, in); err != nil {
			return err
		}
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		cat, err := s.ownerCatalogue(ctx, q, sess, pk)
		if err != nil {
			return err
		}
		_, err = joinAdmitOrg(cat, plan)
		return err
	})
	a.Plan = plan
	return a, err
}

// joinAdmitOrg is the organisation the plan admits to, when the plan is exactly what admitting
// a new host there is now: this owner, the organisation as it is (revision included), its
// automatic access and its services, result revision 1.
func joinAdmitOrg(cat api.Catalogue, plan string) (*api.CatalogueOrg, error) {
	bad := errConflict("the organisation changed since this was prepared; review it again")
	var c api.CatalogueChange
	if json.Unmarshal([]byte(plan), &c) != nil || !canon.JoinAdmitShape(c) {
		return nil, errBad("invalid admission")
	}
	for i := range cat.Orgs {
		o := &cat.Orgs[i]
		if o.ID != c.Org.ID {
			continue
		}
		auto, services := o.Auto, o.Services
		if auto == nil {
			auto = []api.AutoAccess{}
		}
		if services == nil {
			services = []api.CatalogueService{}
		}
		want, err := json.Marshal(api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, Auto: &auto, Resources: &services, ResultRevision: 1})
		if err != nil || string(want) != plan {
			return nil, bad
		}
		return o, nil
	}
	return nil, bad
}

// joinAdmitApply admits the host the enrolment just created, inside the approval's transaction:
// the plan checked again, the host as the catalogue lists it now, then the catalogue's own
// org_host admit (validateChange, WriteCatalogue, the host's organisation requests resolved).
func (s *Server) joinAdmitApply(ctx context.Context, q *store.Q, sg canon.Signed, pk int64, enrollment string) error {
	if sg.V != 2 || sg.Plan == "" {
		return errBad("invalid admission")
	}
	sess, _ := ctx.Value(sessionBindingKey{}).(string)
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return err
	}
	org, err := joinAdmitOrg(cat, sg.Plan)
	if err != nil {
		return err
	}
	var c api.CatalogueChange
	if err := json.Unmarshal([]byte(sg.Plan), &c); err != nil {
		return errBad("invalid admission")
	}
	for i := range org.Hosts {
		h := org.Hosts[i]
		if h.Enrollment != enrollment {
			continue
		}
		if h.Active {
			return errConflict("the host is already admitted there")
		}
		c.Host = &h
		c.ResultRevision = h.Generation + 1
		break
	}
	if c.Host == nil {
		return errConflict("the catalogue does not list the new host")
	}
	if err := s.validateChange(cat, "org_host", "admit", enrollment, c); err != nil {
		return err
	}
	now := s.now()
	if err := q.WriteCatalogue(ctx, "org_host", "admit", c, now); err != nil {
		return err
	}
	if err := s.resolveOrgRequests(ctx, q, c, pk, sg.Nonce, now); err != nil {
		return err
	}
	if err := q.MarkPolicySchema(ctx); err != nil {
		return err
	}
	change, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return q.Audit(ctx, now, "owner", "org_host_admit", "org_host:"+enrollment, fmt.Sprintf("signer=%d nonce=%s with_enrollment=1 change=%s", pk, sg.Nonce, change))
}
