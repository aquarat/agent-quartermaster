package api

// Organisation requests (docs/API.md "Organisation requests"): a host asks to be admitted to
// an organisation, or proposes a new one; the owner decides on a card with one passkey tap.

// HostOrg is one organisation in GET /v2/orgs: one the calling host is admitted to, or
// (only while the owner lets hosts see organisation names) one it is not admitted to, with
// its slug and title and nothing else.
type HostOrg struct {
	Slug     string `json:"slug"`
	Title    string `json:"title"`
	Admitted bool   `json:"admitted"`
	// Discovery: "Hosts may list what they can ask for" is on (aqmas ls lists it). DenyGet:
	// `aqmas get` is turned off for its secrets. Both only for an organisation the host is
	// admitted to.
	Discovery *bool `json:"discovery,omitempty"`
	DenyGet   *bool `json:"deny_get,omitempty"`
	// Scope (0.15.0, admitted organisations of a sealed store only): whether values can be
	// stored in it: "ready" (its key exists and a passkey has opened it), "untested" (the
	// key exists but no passkey has opened it yet: Security → Passkeys → Test) or "none" (no
	// key: Security → Buckets → Create).
	Scope string `json:"scope,omitempty"`
}

// HostOrgs is GET /v2/orgs: the host's active admissions, then, while the owner lets hosts
// see organisation names, every other organisation that is not archived. OthersHidden says
// that the others are not listed (the switch is off), so a name missing here may still exist.
type HostOrgs struct {
	Orgs         []HostOrg `json:"organisations"`
	OthersHidden bool      `json:"others_hidden"`
}

// OrgRequestSettings are the broker-wide settings of organisation requests: whether hosts
// may see the names of organisations they are not admitted to, and the policy the card of a
// host's proposal starts from (absent: the defaults of "Create organisation"). One signed
// record, object org_request_settings, replaced as a whole.
type OrgRequestSettings struct {
	HostsSeeNames bool            `json:"hosts_see_org_names"`
	DefaultPolicy *DurationPolicy `json:"default_policy,omitempty"`
}

// OrgRequestSettingsPlan is the plan of org_request_settings:replace (id "org-requests").
type OrgRequestSettingsPlan struct {
	Owner          string             `json:"owner_id"`
	Old            OrgRequestSettings `json:"old"`
	New            OrgRequestSettings `json:"new"`
	ResultRevision int                `json:"result_revision"`
}

// OrgRequestSettingsView is the settings as the owner's page reads them (revision 0: never set).
type OrgRequestSettingsView struct {
	Revision int `json:"revision"`
	OrgRequestSettings
}

// OrgRequestBody is POST /v2/org-requests.
type OrgRequestBody struct {
	Slug string `json:"slug"`
	// Create: propose a new organisation (true) or ask to join one (false).
	Create bool `json:"create"`
	// Title of the proposed organisation (create only; default: the slug).
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

// Organisation request statuses.
const (
	OrgRequestPending    = "pending"
	OrgRequestApproved   = "approved" // the host is admitted (to an organisation created for it, or one that existed)
	OrgRequestDenied     = "denied"
	OrgRequestCancelled  = "cancelled"
	OrgRequestExpired    = "expired"
	OrgRequestSuperseded = "superseded" // the host's enrolment was revoked or replaced
)

// OrgRequest is one organisation request as the host and the owner's page see it. The
// answer at submission is the same whether or not an organisation with that slug exists.
type OrgRequest struct {
	ID        string `json:"id"`
	Ref       string `json:"ref"`
	Host      string `json:"host"`
	Address   string `json:"address"`
	Slug      string `json:"slug"`
	Title     string `json:"title"` // "" for a request to join
	Reason    string `json:"reason"`
	Create    bool   `json:"create"`
	Status    string `json:"status"`
	OwnerNote string `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	Created   int64  `json:"created_at"`           // ms
	Expires   int64  `json:"expires_at"`           // ms
	// Org is the organisation's ID once the host was admitted ("" otherwise); OrgCreated
	// says the owner created that organisation for this request ("Create and admit"), so it
	// has no encryption key yet. False when the host was admitted to one that existed.
	Org        string `json:"org"`
	OrgCreated bool   `json:"org_created"`
}

// Record is the part of a request the owner's passkey signs: never the reason.
func (r OrgRequest) Record() OrgRequestRecord {
	return OrgRequestRecord{ID: r.ID, Ref: r.Ref, Host: r.Host, Address: r.Address, Slug: r.Slug, Title: r.Title, Create: r.Create}
}

// OwnerOrgRequest is a pending request as GET /api/ui/org-requests lists it: the request,
// the requesting host's row as an admission would sign it for a new organisation (nil when
// the host can no longer be admitted), and whether an archived organisation holds the slug
// (it can then be neither joined nor created).
type OwnerOrgRequest struct {
	OrgRequest
	HostNode *CatalogueHost `json:"host_node"`
	Archived bool           `json:"slug_archived"`
}

// OwnerOrgRequests is GET /api/ui/org-requests.
type OwnerOrgRequests struct {
	Requests []OwnerOrgRequest      `json:"requests"`
	Settings OrgRequestSettingsView `json:"settings"`
}

// OrgRequestRecord is the request inside a signed plan, in this field order.
type OrgRequestRecord struct {
	ID      string `json:"id"`
	Ref     string `json:"ref"`
	Host    string `json:"host"`
	Address string `json:"address"`
	Slug    string `json:"slug"`
	Title   string `json:"title"`
	Create  bool   `json:"create"`
}

// OrgRequestCreatePlan is the plan of org_request:create ("Create and admit"): the
// request, the new organisation exactly as organisation:create signs it (node at revision
// 0, policy, result revision 1) and the requesting host exactly as org_host:admit signs it
// (row, prior generation, the generation it gets, and the accesses granted without a tap,
// always none for a new organisation).
type OrgRequestCreatePlan struct {
	Owner          string           `json:"owner_id"`
	Request        OrgRequestRecord `json:"request"`
	Org            CatalogueNode    `json:"organisation"`
	Policy         DurationPolicy   `json:"new_policy"`
	ResultRevision int              `json:"result_revision"`
	Host           CatalogueHost    `json:"host"`
	Generation     int              `json:"admission_generation"`
	Auto           []AutoAccess     `json:"auto_access"`
	// ScopeKey (0.15.0, sealed stores): the same tap creates the organisation's scope key
	// and its first passkey wrap (docs/BUCKETS.md §7 "New organisation"). Absent: the
	// organisation is created without a key (a store that is not sealed, or a passkey that
	// opens buckets only from a remembered browser, which then creates it as before).
	ScopeKey *OrgScopeKey `json:"scope_key,omitempty"`
}

// OrgScopeKey binds the scope key created with an organisation: the passkey whose PRF wraps
// it, the PRF input (salt) of that wrap and the scope's public key, all chosen by the broker
// (POST /api/ui/org-requests/{id}/scope-key) before the plan is signed. Raw base64url.
type OrgScopeKey struct {
	Credential string `json:"credential_id"`
	Salt       string `json:"salt"`
	Public     string `json:"public"`
}

// OrgScopeKeyRequest is POST /api/ui/org-requests/{id}/scope-key: the signed-in passkey
// that will tap and the ID the page chose for the new organisation.
type OrgScopeKeyRequest struct {
	Credential string `json:"credential_id"`
	Org        string `json:"organisation_id"`
}

// OrgRequestDenyPlan is the plan of org_request:deny.
type OrgRequestDenyPlan struct {
	Owner   string           `json:"owner_id"`
	Request OrgRequestRecord `json:"request"`
}
