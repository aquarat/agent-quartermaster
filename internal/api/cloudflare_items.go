package api

// Cloudflare items outside the personal organisation, on the approval page (decision
// 261205-093808-01, docs/API.md 5.9). Sealed brokers only; the global owner's session.

// CFItemsView is GET /api/ui/cloudflare/items.
type CFItemsView struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Items: every item outside the personal organisation, by path.
	Items []CFItemView `json:"items"`
	// Organisations: where an item may be made (every organisation but archived ones; the
	// personal organisation too, in any service but dns-cdn), with their application
	// services and whether their key is ready (scope: ready | untested | missing).
	Organisations []CFItemOrg `json:"organisations"`
	// Personal: the personal item's account and path while it is set up ("" otherwise): an
	// item on that account takes the personal item's guard rails, read-only.
	PersonalAccount string `json:"personal_account"`
	PersonalPath    string `json:"personal_path"`
	// Scopes are the built-in scopes (the editor's defaults, as in CFWebView).
	Scopes []CFScopeInfo `json:"scopes"`
	// Lists: the built-in lists the deny-list settings refer to (as in CFWebView).
	Lists *CFDenyLists `json:"lists,omitempty"`
}

// CFItemOrg is an organisation an item may be made in.
type CFItemOrg struct {
	ID       string          `json:"id"`
	Slug     string          `json:"slug"`
	Title    string          `json:"title"`
	Scope    string          `json:"scope"` // ready | untested | missing
	Services []CFItemService `json:"services"`
}

// CFItemService is an application service of an organisation.
type CFItemService struct {
	ID    string `json:"id"`
	Slug  string `json:"slug"`
	Title string `json:"title"`
}

// CFItemView is one item on the page.
type CFItemView struct {
	SetID        string `json:"set_id"`
	Path         string `json:"path"`
	OrgID        string `json:"org_id"`
	Organisation string `json:"organisation"`
	ServiceID    string `json:"service_id"`
	Service      string `json:"service"`
	Name         string `json:"name"`
	Title        string `json:"title"`
	AccountID    string `json:"account_id"`
	AccountName  string `json:"account_name"`
	// ChainN and ChainSHA: the head of the item's configuration chain (the compare-and-swap
	// value of every change).
	ChainN   int            `json:"chain_n"`
	ChainSHA string         `json:"chain_sha256"`
	Config   *CFWebConfig   `json:"config"`
	Token    *CFStoredToken `json:"token"`
	// TokenRevision is the compare-and-swap value of token-replace and lookup.
	TokenRevision int  `json:"token_revision"`
	BucketOpen    bool `json:"bucket_open"`
	// Held: why the item answers 409 held ("" while it serves); HeldKind: anchor | chain |
	// token | rails.
	Held     string `json:"held"`
	HeldKind string `json:"held_kind"`
	// SharedWith: the other items on the same Cloudflare account (the personal one
	// included), by path: they share its guard rails.
	SharedWith []string `json:"shared_with"`
	// RailsFrom: the personal item's path when it is on the account (the guard rails are
	// its, read-only here).
	RailsFrom string `json:"rails_from"`
	// Auto: the scopes approved without a tap at the organisation's current policy.
	Auto     []string    `json:"auto"`
	Counts   CFEndCounts `json:"counts"`
	Warnings []string    `json:"warnings"`
}

// CFItemChange is the body of POST /api/ui/cloudflare/items/{preview,challenge}.
type CFItemChange struct {
	// Action: setup | configure | token-replace | remove | lookup | confirm.
	Action string `json:"action"`
	// SetID: the item (setup: the new item's ID, 32 lowercase hex, chosen by the page as for
	// the other Vault items; it must not exist).
	SetID string `json:"set_id"`
	// ChainSHA: the item's chain head the page saw (configure, remove); "" for setup.
	ChainSHA string `json:"chain_sha256"`
	// TokenRevision: the item's token revision the page saw (token-replace, lookup).
	TokenRevision int          `json:"token_revision"`
	AttemptID     string       `json:"attempt_id,omitempty"`
	AccountID     string       `json:"account_id,omitempty"`
	Config        *CFWebConfig `json:"config,omitempty"`
	Acknowledged  []string     `json:"acknowledged,omitempty"`
	// Setup only: the organisation (ID), the service (an existing application service's
	// slug, or a new one with ServiceTitle set), the item's name (slug) and title, and the
	// scopes approved without a tap (cf.read and cf.cache.purge are ticked by default).
	OrgID        string   `json:"org_id,omitempty"`
	Service      string   `json:"service,omitempty"`
	ServiceTitle string   `json:"service_title,omitempty"`
	Name         string   `json:"name,omitempty"`
	Title        string   `json:"title,omitempty"`
	Auto         []string `json:"auto,omitempty"`
	// Confirm only: the held items confirmed in one tap (SetID empty; "confirm all").
	SetIDs []string `json:"set_ids,omitempty"`
}

// CFItemRef is an item a change also writes (a shared guard rails change) or confirms.
type CFItemRef struct {
	SetID     string `json:"set_id"`
	Path      string `json:"path"`
	ChainN    int    `json:"chain_n"`
	ChainSHA  string `json:"chain_sha256"`
	ConfigSHA string `json:"config_sha256"` // the row the change appends ("" when none)
	Reason    string `json:"reason,omitempty"`
}

// CFItemPreview is POST /api/ui/cloudflare/items/preview: the change as the challenge signs it.
type CFItemPreview struct {
	Action        string       `json:"action"`
	SetID         string       `json:"set_id"`
	Path          string       `json:"path"`
	OrgID         string       `json:"org_id"`
	ServiceID     string       `json:"service_id"`
	NewService    bool         `json:"new_service"`
	ServiceTitle  string       `json:"service_title"`
	Title         string       `json:"title"`
	ChainN        int          `json:"chain_n"`
	ChainSHA      string       `json:"chain_sha256"`
	ConfigSHA     string       `json:"config_sha256"`
	TokenRevision int          `json:"token_revision"`
	Old           *CFWebConfig `json:"old"`
	New           *CFWebConfig `json:"new"`
	// Shared: the other items whose chains a guard rails change rewrites (configure).
	Shared []CFItemRef `json:"shared"`
	// SharedWith: every other item on the account, by path.
	SharedWith []string `json:"shared_with"`
	// Auto and Hosts (setup): the scopes without a tap, and the hosts already admitted to
	// the organisation that get them at once.
	Auto  []string `json:"auto"`
	Hosts []string `json:"hosts"`
	// Items (confirm): what the tap confirms.
	Items    []CFItemRef `json:"items"`
	Ends     string      `json:"ends"`
	Counts   CFEndCounts `json:"counts"`
	Warnings []string    `json:"warnings"`
}

// CFItemApplied is POST /api/ui/cloudflare/items/finish.
type CFItemApplied struct {
	OK       bool          `json:"ok"`
	Action   string        `json:"action"`
	SetID    string        `json:"set_id"`
	Path     string        `json:"path"`
	ChainSHA string        `json:"chain_sha256"`
	Lookup   *CFDiscovery  `json:"lookup,omitempty"`
	Token    *CFTokenFacts `json:"token,omitempty"`
}
