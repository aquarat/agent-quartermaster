package server

import (
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// handleHostCatalogue is GET /v2/catalogue (docs/API.md "Discovery"): what
// the calling host may ask for. It lists only organisations that admit this
// host AND have "Hosts may list what they can ask for" on; every other
// organisation contributes nothing, so an organisation with the switch off
// cannot be told from one that does not exist. Names, key names and public
// settings only: no value, no key, and nothing about other hosts.
func (s *Server) handleHostCatalogue(w http.ResponseWriter, r *http.Request, h *store.Host) {
	rt := s.cfr()
	ctx := r.Context()
	out := api.HostCatalogue{Credentials: []api.HostCredential{}, Targets: []api.HostTarget{}}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if !q.Scoped() {
			return errNotFound()
		}
		if ok, err := q.Admitted(ctx, h.ID); err != nil {
			return err
		} else if !ok {
			return errNotAdmitted()
		}
		sets, err := q.HostSets(ctx, h.ID, s.now())
		if err != nil {
			return err
		}
		// From the switch itself, not from what there is to list: an organisation
		// with listing on and nothing in it yet is "on, and empty".
		if out.Discovery, err = q.HostListing(ctx, h.ID, s.now()); err != nil {
			return err
		}
		vault := s.seal != nil && s.bucketsReady() == nil
		// Descriptions exist only where the Vault does; they decide nothing here.
		descs := map[string]describe.Item{}
		if vault {
			if descs, err = q.CurrentDescriptions(ctx); err != nil {
				return err
			}
		}
		described := func(set string) *describe.ForHost {
			if d, ok := descs[set]; ok {
				return forHost(&d)
			}
			return nil
		}
		for _, x := range sets {
			path := x.OrgSlug + "/" + x.ServiceSlug + "/" + x.SetSlug
			switch x.Kind {
			case "ssh-ca":
				// A target held for a configuration review is not offered.
				t, ok := s.cfg.Target(x.SetSlug)
				if !ok || s.heldTarget(t.Name) {
					continue
				}
				approval := "owner-or-standing"
				if t.HighRisk || t.Unbound() {
					approval = "owner"
				}
				user := "USER"
				if len(t.Users) == 1 {
					user = t.Users[0]
				}
				ht := api.HostTarget{Name: t.Name, Path: path, Aliases: t.Aliases, Address: t.Address, Port: t.Port, Users: t.Users, HighRisk: t.HighRisk, Unbound: t.Unbound(), MaxSeconds: t.MaxTTLSeconds, Approval: approval, Use: "aqmas ssh " + user + "@" + t.Name + " --why \"...\"", Description: described(x.SetID)}
				if _, ok := t.Exec(); ok {
					ht.Exec = true
					ht.Use += "; aqmas exec " + user + "@" + t.Name + " --why \"...\" -- COMMAND..."
					if ht.ExecTemplates, err = s.hostExecTemplates(ctx, q, x.OrgID, x.SetID); err != nil {
						return err
					}
				}
				out.Targets = append(out.Targets, ht)
			case "cloudflare-proxy", "cloudflare-mint":
				if !rt.conf.Enabled || s.cfHeldErr() != nil {
					continue
				}
				c := api.HostCredential{Path: path, Kind: x.Kind, Title: x.SetTitle, Approval: "per-scope", Use: "aqmas cf scopes " + path + "; aqmas cf request " + path + " SCOPE [key=value...] --why \"...\"", Description: described(x.SetID)}
				if x.Kind == "cloudflare-mint" {
					c.Use = "aqmas cf token SCOPE [key=value...] --why \"...\""
				} else {
					c.Cloudflare = cfItemInfo(path, x.SetTitle, cfWebFrom(rt.conf), "", "")
				}
				out.Credentials = append(out.Credentials, c)
			case "env-set":
				if it := s.cfItems().bySet[x.SetID]; it != nil {
					// A Cloudflare item (decision 261205-093808-01): used through the proxy,
					// named by its path; a held one is listed with why.
					out.Credentials = append(out.Credentials, api.HostCredential{Path: path, Kind: store.KindCFItem, Title: x.SetTitle, Approval: "per-scope",
						Use:        "aqmas cf scopes " + path + "; aqmas cf request " + path + " SCOPE [key=value...] --why \"...\"",
						Cloudflare: cfItemInfo(path, x.SetTitle, it.Web, it.AccountName, heldWords(it.Held)), Description: described(x.SetID)})
					continue
				}
				if ok, err := q.IsCFItem(ctx, x.SetID); err != nil || ok {
					continue // an item the broker does not serve (archived meanwhile)
				}
				if !vault {
					continue
				}
				d, err := q.HostSetDetail(ctx, x.SetID)
				if err != nil {
					return err
				}
				if !d.OK { // nothing stored yet: nothing to ask for
					continue
				}
				c := api.HostCredential{Path: path, Kind: d.Kind, Title: x.SetTitle, Approval: "owner", Description: described(x.SetID)}
				switch d.Kind {
				case "signer":
					c.Scheme, c.Use = d.Scheme, "aqmas sign "+path+" --why \"...\" FILE"
				case "ssh-key":
					// The public line is public: it is what the owner put on the forge or server.
					c.Scheme, c.Handout = d.Scheme, d.Handout
					if c.PublicKey, err = signer.AuthorizedKey(d.Scheme, d.PublicKey, d.Comment); err != nil {
						continue
					}
					c.Use = "aqmas ssh-agent " + path + " --why \"...\" -- COMMAND (git, ssh, scp, rsync)"
				case "secret":
					c.Env, c.Note, c.URL, c.Use = d.Names[0], d.Note, d.URL, "aqmas run "+path+" --why \"...\" -- COMMAND"
					c.FileDelivery, c.Files = catalogueDelivery(d.Records), catalogueFiles(d.Records)
					if c.Files != nil {
						c.Use = "aqmas run " + path + " --files --why \"...\" -- COMMAND (the variable holds the file's path), or aqmas get " + path + " --why \"...\" > FILE"
					}
				case api.KindGitHub:
					g, err := q.GitHubItem(ctx, x.SetID)
					if err != nil {
						continue
					}
					c.Approval, c.Login, c.GitHubBounds = "owner-or-standing", g.Login, &g.Bounds
					c.Use = "aqmas gh --item " + path + " [--repo OWNER/NAME] [--access read|write] [--cap NAME] --why \"...\" -- COMMAND (git, gh, curl)"
				case api.KindForgejo:
					g, err := q.ForgejoItem(ctx, x.SetID)
					if err != nil {
						continue
					}
					c.Approval, c.Login, c.ForgejoBounds = "owner-or-standing", g.Login, &g.Bounds
					c.Use = "aqmas fj issue create|list|view|comment, aqmas fj pr ..., aqmas fj run ..., aqmas fj api PATH --item " + path + " [--repo OWNER/NAME] [--access read|write] [--cap NAME] --why \"...\" (acts as the Forgejo user " + g.Login + ")"
				case api.KindLinear:
					g, err := q.LinearItem(ctx, x.SetID)
					if err != nil {
						continue
					}
					c.Approval, c.Login, c.LinearBounds, c.LinearWorkspace = "owner-or-standing", g.ViewerName, &g.Bounds, g.Workspace
					c.LinearTeams = []string{}
					for _, t := range g.Teams {
						c.LinearTeams = append(c.LinearTeams, t.Key)
					}
					c.Use = "aqmas linear --item " + path + " [--access read|comment|write] [--cap NAME] --why \"...\" -- linear ... (acts as the owner's Linear account " + g.ViewerName + ")"
				default:
					c.Names, c.Use = d.Names, "aqmas run "+path+" --why \"...\" -- COMMAND"
					c.FileDelivery, c.Files = catalogueDelivery(d.Records), catalogueFiles(d.Records)
					if c.Files != nil {
						c.Use = "aqmas run " + path + " --files [--only KEY,KEY] --why \"...\" -- COMMAND (file keys hold paths)"
					}
				}
				out.Credentials = append(out.Credentials, c)
			}
		}
		return nil
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// catalogueDelivery is revisionDelivery from a revision's records as the listing read them
// (nil when they cannot be read: the listing then says nothing about checkout files).
func catalogueDelivery(records []byte) *envset.FileDelivery {
	recs, err := parseRecords(records, true)
	if err != nil {
		return nil
	}
	d := deliveredFiles(recs)
	return &d
}

// catalogueFiles are the keys of records that are files (nil: none).
func catalogueFiles(records []byte) []string {
	recs, err := parseRecords(records, true)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range recs {
		if r.FN != "" {
			out = append(out, r.N)
		}
	}
	return out
}

// heldWords is what a host learns about a held item (the owner sees why).
func heldWords(held string) string {
	if held == "" {
		return ""
	}
	return cfHeldWords
}
