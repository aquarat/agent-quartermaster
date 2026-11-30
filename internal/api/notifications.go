package api

import "time"

// Notifications is GET /api/ui/notifications: the two alert channels (docs/NOTIFICATIONS.md).
type Notifications struct {
	Ntfy NtfyView `json:"ntfy"`
	Push PushView `json:"push"`
}

// NtfyView says whether approval notices go to an ntfy topic. The topic URL is a capability:
// only its host is shown.
type NtfyView struct {
	Configured bool   `json:"configured"`
	Host       string `json:"host"`
	Source     string `json:"source"` // "config", "database" (sealed broker) or ""
}

// PushView is the Web Push side.
type PushView struct {
	Available        bool               `json:"available"`
	VAPIDPublicKey   string             `json:"vapid_public_key"`
	MaxSubscriptions int                `json:"max_subscriptions"`
	Subscriptions    []PushSubscription `json:"subscriptions"`
}

// PushSubscription is one browser that receives notices. The endpoint itself is not shown
// (it is a capability); the page recognises its own by the endpoint's SHA-256.
type PushSubscription struct {
	ID             string     `json:"id"`
	Label          string     `json:"label"`
	Service        string     `json:"service"`
	EndpointSHA256 string     `json:"endpoint_sha256"`
	CreatedAt      time.Time  `json:"created_at"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt  *time.Time `json:"last_failure_at,omitempty"`
	LastError      string     `json:"last_error"`
}

// PushSubscribe is POST /api/ui/notifications/push/subscribe: a PushSubscription's toJSON()
// plus a label.
type PushSubscribe struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256DH string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
	Label string `json:"label"`
	// Replaces is this browser's previous endpoint, when the browser rotated its
	// subscription: the entry keeps its id and label and nothing is announced.
	Replaces string `json:"replaces,omitempty"`
}

// PushSubscribed answers a subscribe.
type PushSubscribed struct {
	ID      string `json:"id"`
	Created bool   `json:"created"`
}

// PushTested answers a test push.
type PushTested struct {
	OK     bool `json:"ok"`
	Status int  `json:"status"`
}
