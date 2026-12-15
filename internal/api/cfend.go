package api

// CFGrantEnded answers POST /v1/cf/grants/{id}/end: a host ended one of its own Cloudflare
// grants early (docs/API.md 5.2). No owner tap: it only takes access away.
type CFGrantEnded struct {
	ID          string `json:"id"`
	Item        string `json:"item"`
	Scope       string `json:"scope"`
	ScopeParams string `json:"scope_params"`
	Mode        string `json:"mode"`
	// Token (token mode only): what happened to the minted child token: "deleted" (at
	// Cloudflare, now), "pending" (not deleted yet: the delete failed, or the token was being
	// minted at that moment; the broker deletes it and retries every minute until Cloudflare
	// confirms it), or "none" (no token was ever minted for the grant).
	Token string `json:"token,omitempty"`
}

// Values of CFGrantEnded.Token.
const (
	CFEndTokenDeleted = "deleted"
	CFEndTokenPending = "pending"
	CFEndTokenNone    = "none"
)
