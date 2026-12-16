package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"testing"
)

// uiCheck applies the web UI's pre-signing checks (web/src/canonical.ts parseCanonical and
// challengeCommitsTo on ws/web) to a challenge response, so every challenge the tests obtain is
// one the real UI would agree to sign.
func uiCheck(t *testing.T, cr challengeResp) map[string]any {
	t.Helper()
	var v map[string]any
	dec := json.NewDecoder(bytes.NewReader([]byte(cr.Canonical)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("ui: canonical not JSON: %v", err)
	}
	// Re-serialise sorted, no whitespace (JS JSON.stringify of each value).
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := json.Marshal(k)
		b.Write(kj)
		b.WriteByte(':')
		switch x := v[k].(type) {
		case json.Number:
			b.WriteString(x.String())
		default:
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.Encode(x)
			b.Truncate(b.Len() - 1)
		}
	}
	b.WriteByte('}')
	if b.String() != cr.Canonical {
		t.Fatalf("ui: not canonical form:\n%s\n%s", cr.Canonical, b.String())
	}
	// v2 here only for an enrolment approval that also admits the host (its plan; decision
	// 261210-160000-01, web/src/canonical.ts).
	joinAdmit := v["v"] == json.Number("2") && v["object"] == "enrollment" && v["plan"] != nil
	if v["v"] != json.Number("1") && !joinAdmit {
		t.Fatalf("ui: version %v", v["v"])
	}
	common := []string{"v", "action", "object", "id", "nonce", "issued_at"}
	allowed := map[string][]string{
		"update":     append(slices.Clone(common), "from_version", "from_commit", "to_version", "to_commit", "daemon_sha256", "linux_arm64_sha256", "linux_amd64_sha256", "darwin_arm64_sha256"),
		"request":    append(slices.Clone(common), "principal", "address", "target_address", "target_port", "requesting_host", "kind", "target", "login_user", "key_fingerprint", "ttl_seconds", "standing_hours"),
		"enrollment": append(slices.Clone(common), "replaces_id", "address", "class", "requesting_host", "kind", "key_fingerprint", "replaces", "ttl_seconds", "standing_hours"),
		"host":       append(slices.Clone(common), "address", "class", "requesting_host"),
		"standing":   append(slices.Clone(common), "requesting_host", "kind", "target", "login_user", "ttl_seconds", "standing_hours"),
		"grant":      append(slices.Clone(common), "requesting_host", "kind", "target", "login_user", "ttl_seconds", "standing_hours"),
		"passkey":    append(slices.Clone(common), "nickname", "new_nickname"),
		"vetting":    append(slices.Clone(common), "params"),
	}
	actions := map[string][]string{"request": {"approve", "deny"}, "enrollment": {"approve", "deny"}, "standing": {"revoke"}, "grant": {"revoke"}, "passkey": {"add", "rename", "remove"}, "vetting": {"set", "cap", "purge", "sign-in", "sign-out"}}
	cfAllowed := map[string][]string{
		"request":  append(slices.Clone(common), "requesting_host", "kind", "scope", "scope_params", "mode", "ip_condition", "ttl_seconds", "standing_hours"),
		"standing": append(slices.Clone(common), "requesting_host", "kind", "scope", "scope_params", "mode", "ttl_seconds", "standing_hours"),
		"grant":    append(slices.Clone(common), "requesting_host", "kind", "scope", "scope_params", "mode", "ttl_seconds", "standing_hours"),
	}
	obj, _ := v["object"].(string)
	if kind, _ := v["kind"].(string); kind == "bastion" && obj == "request" {
		// web/src/canonical.ts: the bastion request's own key set (docs/BASTION-ACCESS.md §5).
		allowed["request"] = append(slices.Clone(common), "kind", "level", "requesting_host", "host_id", "address", "target", "target_address", "target_port", "login_user", "principal",
			"key_fingerprint", "ssh_ca", "host_key", "cert_profile", "ttl_seconds", "sealed", "open_buckets", "close_buckets", "alert_channel")
		if len(keys) != len(allowed["request"]) {
			t.Fatalf("ui: bastion request has keys %v", keys)
		}
	}
	if joinAdmit {
		allowed["enrollment"] = append(allowed["enrollment"], "plan")
	}
	actions["host"] = []string{"revoke"}
	actions["update"] = []string{"approve"}
	// Fleet CLI upgrades (web/src/canonical.ts object "fleet").
	allowed["fleet"] = append(slices.Clone(common), "params")
	actions["fleet"] = []string{"set"}
	// Workload grants (web/src/canonical.ts object "workload", docs/WORKLOADS.md).
	allowed["workload"] = append(slices.Clone(common), "params")
	actions["workload"] = []string{"principal-approve", "principal-deny", "grant-approve", "grant-deny", "automatic-on"}
	// aqmas's own data tree (web/src/canonical.ts object "tree", docs/TREE.md).
	allowed["tree"] = append(slices.Clone(common), "params")
	actions["tree"] = []string{"read-approve", "read-deny", "write-approve", "write-deny"}
	al, ok := allowed[obj]
	if kind, _ := v["kind"].(string); kind == "cloudflare" {
		if al, ok = cfAllowed[obj]; !ok {
			t.Fatalf("ui: object %q has no cloudflare key set", obj)
		}
		if len(keys) != len(al) {
			t.Fatalf("ui: cloudflare %s has keys %v, want %v", obj, keys, al)
		}
	}
	if !ok {
		t.Fatalf("ui: unknown object %q", obj)
	}
	// A root session on the bastion is confirmed by a second signature (decision
	// 261210-190000-01; web/src/canonical.ts).
	if kind, _ := v["kind"].(string); kind == "bastion" && obj == "request" && v["level"] == "root" {
		actions["request"] = append(actions["request"], "confirm")
	}
	if act, _ := v["action"].(string); !slices.Contains(actions[obj], act) {
		t.Fatalf("ui: action %q for %s", act, obj)
	}
	for _, k := range keys {
		if !slices.Contains(al, k) {
			t.Fatalf("ui: field %s not allowed for %s", k, obj)
		}
	}
	if r, ok := v["replaces"]; ok {
		if _, isBool := r.(bool); !isBool {
			t.Fatal("ui: replaces not a boolean")
		}
	}
	// public_key: go-webauthn wrapper or bare options; challenge == SHA-256(canonical).
	var pk map[string]json.RawMessage
	json.Unmarshal(cr.PublicKey, &pk)
	if inner, ok := pk["publicKey"]; ok {
		pk = nil
		json.Unmarshal(inner, &pk)
	}
	var ch string
	json.Unmarshal(pk["challenge"], &ch)
	got, err := b64url(ch)
	sum := sha256.Sum256([]byte(cr.Canonical))
	if err != nil || !bytes.Equal(got, sum[:]) {
		t.Fatal("ui: challenge is not SHA-256(canonical)")
	}
	var uv string
	json.Unmarshal(pk["userVerification"], &uv)
	if uv != "required" {
		t.Fatalf("ui: userVerification %q", uv)
	}
	var timeout int
	json.Unmarshal(pk["timeout"], &timeout)
	if timeout <= 0 || timeout > 120000 {
		t.Fatalf("ui: timeout %d", timeout)
	}
	return v
}

var _ = fmt.Sprint
