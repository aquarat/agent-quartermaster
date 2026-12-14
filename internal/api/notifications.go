package api

import "time"

// Notifications is GET /api/ui/notifications: the two alert channels (docs/NOTIFICATIONS.md).
type Notifications struct {
	Ntfy  NtfyView  `json:"ntfy"`
	Push  PushView  `json:"push"`
	Apple AppleView `json:"apple"`
}

// AppleView is the Apple alerts side (MOBILE.md): the devices registered for alerts, of
// every channel the broker has stored. Available is false without an [apns] provider.
type AppleView struct {
	Available bool `json:"available"`
	// Channel is the provider's environment:topic: only devices on it get alerts.
	Channel    string        `json:"channel"`
	MaxDevices int           `json:"max_devices"`
	Devices    []AppleDevice `json:"devices"`
}

// AppleDevice is one registration. Neither the token nor the installation id is shown (the
// installation id is what lets the app itself replace, test or remove it): Ref is its last six
// hex digits, as notices and the audit name it, and InstallationSHA256 lets the app recognise
// its own row, as endpoint_sha256 does a browser.
type AppleDevice struct {
	ID                 string     `json:"id"`
	Ref                string     `json:"ref"`
	InstallationSHA256 string     `json:"installation_sha256"`
	Environment        string     `json:"environment"`
	Topic              string     `json:"topic"`
	Active             bool       `json:"active"` // on the provider's channel: it gets alerts
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
	From               string     `json:"from,omitempty"` // where it was registered from
}

// NtfyView says whether approval notices go to an ntfy topic. The topic URL is a capability:
// only its host is shown.
type NtfyView struct {
	Configured bool   `json:"configured"`
	Host       string `json:"host"`
	Source     string `json:"source"` // "config", "database" (sealed broker) or ""
	// SubscribeAt is the owner's address phones subscribe at: an ntfy server base URL,
	// normalised, without credentials ("" = the server the broker publishes to). It is not
	// secret (a server address, not the topic). SubscribeRevision counts its changes (0 =
	// never set); a change signs the next one.
	SubscribeAt       string `json:"subscribe_at"`
	SubscribeRevision int    `json:"subscribe_revision"`
}

// NtfySubscribeChange is POST /api/ui/notifications/ntfy/subscribe-at/challenge: the address
// the page shows (Old, at Revision) and the one it asks for (New; "" clears it).
type NtfySubscribeChange struct {
	Old      string `json:"old"`
	New      string `json:"new"`
	Revision int    `json:"revision"`
}

// NtfySubscribeChanged answers .../subscribe-at/finish: the address now stored and its
// revision.
type NtfySubscribeChanged struct {
	SubscribeAt string `json:"subscribe_at"`
	Revision    int    `json:"revision"`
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
