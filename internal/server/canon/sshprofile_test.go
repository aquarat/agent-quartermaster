package canon

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors are shared with the web UI's verifier (web/test/sshprofile.test.ts): the signed
// text of an SSH approval names the certificate profile, and both sides refuse a profile they
// do not know and an unbound certificate that is long-lived or auto-approved.
func TestSSHProfileVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../web/test/fixtures/ssh-profile-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid []struct {
			Name, Text string
			Unbound    bool
		}
		Invalid []struct{ Name, Text string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 7 {
		t.Fatalf("vectors missing: %d valid, %d invalid", len(v.Valid), len(v.Invalid))
	}
	for _, c := range v.Valid {
		sg, err := Parse(c.Text)
		if err != nil {
			t.Errorf("valid vector %q refused: %v", c.Name, err)
			continue
		}
		want := ProfileSSH
		if c.Unbound {
			want = ProfileSSHUnbound
		}
		if sg.Kind != "ssh" || sg.V != 2 || sg.CertProfile != want {
			t.Errorf("%s: parsed %+v", c.Name, sg.Action)
		}
		if again, err := Build(sg.Action, sg.Nonce, sg.IssuedAt); err != nil || again != c.Text {
			t.Errorf("%s: round trip: %v\n%s\n%s", c.Name, err, c.Text, again)
		}
	}
	for _, c := range v.Invalid {
		if _, err := Parse(c.Text); err == nil {
			t.Errorf("invalid vector accepted (%s): %s", c.Name, c.Text)
		}
	}
}
