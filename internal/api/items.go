package api

// Item deletion requests (docs/API.md "Item deletion requests"): a host asks the owner to
// delete a whole Vault item; nothing changes until the owner approves it with a passkey, and
// then the item goes to the Vault's bin exactly as the owner's own Delete does. Times are Unix
// milliseconds.

// Deletion request statuses.
const (
	ItemDeletePending   = "pending"
	ItemDeleteDeleted   = "deleted"
	ItemDeleteDenied    = "denied"
	ItemDeleteExpired   = "expired"
	ItemDeleteCancelled = "cancelled"
)

// ItemDeleteEnvOnly is ItemDeleteIn.Only for `aqmas set delete`: only an env set or a secret.
const ItemDeleteEnvOnly = "env-set"

// ItemDeleteIn is the body of POST /v2/items/deletions.
type ItemDeleteIn struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// Only, when set, refuses an item of another kind: "env-set" (an env set or a secret).
	Only string `json:"only,omitempty"`
	// SetID, when set, refuses unless the path names exactly this item.
	SetID string `json:"set_id,omitempty"`
}

// ItemBinding is the item a deletion request is about, pinned when it was asked for: approval
// is refused unless the live item at Path is still this set at this revision and the host's
// admission is unchanged. A recreated item with the same path has another Set.
type ItemBinding struct {
	Path                string `json:"path"`
	Title               string `json:"title"`
	Org                 string `json:"org"`
	Service             string `json:"service"`
	Set                 string `json:"set"`
	Kind                string `json:"kind"`
	Revision            int    `json:"revision"`
	AdmissionGeneration int    `json:"admission_generation"`
	Enrollment          string `json:"enrollment"`
	Host                string `json:"host"`
	Class               string `json:"class"`
}

// ItemEnded counts what an approved deletion ended (the Vault's delete counts).
type ItemEnded struct {
	Grants   int `json:"grants"`
	Standing int `json:"standing"`
	Releases int `json:"releases"`
	Pending  int `json:"pending"`
}

// ItemDeletion is a deletion request as its host sees it. Status: pending, deleted, denied,
// expired, cancelled. Deleted: Ended says what ended and PurgeAt when the bin destroys it.
type ItemDeletion struct {
	ID         string     `json:"id"`
	Ref        string     `json:"ref"`
	Status     string     `json:"status"`
	OwnerNote  string     `json:"owner_note,omitempty"`
	ApproveURL string     `json:"approve_url"`
	CreatedAt  int64      `json:"created_at"`
	ExpiresAt  int64      `json:"expires_at"`
	Path       string     `json:"path"`
	SetID      string     `json:"set_id"`
	Kind       string     `json:"kind"`
	Title      string     `json:"title"`
	Revision   int        `json:"revision"`
	Ended      *ItemEnded `json:"ended,omitempty"`
	PurgeAt    int64      `json:"purge_at,omitempty"`
}

// ItemUse is one live thing that uses an item: a grant, a "don't ask again" rule or an
// uncollected release, by host.
type ItemUse struct {
	What  string `json:"what"` // signing, ssh-login, ssh-handout, github, forgejo, linear, env
	Kind  string `json:"kind"` // grant, rule, release
	Host  string `json:"host"`
	Until int64  `json:"until"`
}

// ItemRecentHost is a host that asked for or used an item recently (from the audit log).
type ItemRecentHost struct {
	Host string `json:"host"`
	At   int64  `json:"at"`
}

// ItemDeletionOwner is one pending deletion request on the owner's page: what the card shows
// and the passkey signs.
type ItemDeletionOwner struct {
	ID                  string `json:"id"`
	Ref                 string `json:"ref"`
	Kind                string `json:"kind"` // "item-delete"
	Status              string `json:"status"`
	Path                string `json:"path"`
	SetID               string `json:"set_id"`
	ItemKind            string `json:"item_kind"`
	Title               string `json:"title"`
	Revision            int    `json:"revision"`
	Host                string `json:"host"`
	Address             string `json:"address"`
	Enrollment          string `json:"enrollment"`
	Class               string `json:"class"`
	AdmissionGeneration int    `json:"admission_generation"`
	Reason              string `json:"reason"`
	CreatedAt           int64  `json:"created_at"`
	ExpiresAt           int64  `json:"expires_at"`
	// ActsAs: a GitHub item's account, a Forgejo item's bot (login at address); "" otherwise.
	ActsAs string `json:"acts_as,omitempty"`
	// Fingerprint: a signer's or an SSH key's.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Stale: the item is no longer what was asked about (approval and denial are both refused;
	// the request ends when it expires).
	Stale string `json:"stale,omitempty"`
	// Uses are the live grants, rules and releases the approval ends; Pending counts the
	// requests about the item that are waiting (they expire).
	Uses    []ItemUse `json:"uses"`
	Pending int       `json:"pending"`
	// Recent: hosts that asked for or used the item in the last 30 days, newest first.
	Recent []ItemRecentHost `json:"recent"`
	// OthersOfKind counts the other live items of the same kind in the item's organisation
	// (GitHub, Forgejo): 0 means the organisation's hosts have no such item there afterwards
	// (`aqmas gh` or `aqmas fj` stops working for a host no other organisation gives one).
	OthersOfKind int `json:"others_of_kind"`
}
