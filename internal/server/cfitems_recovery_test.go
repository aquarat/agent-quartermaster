//go:build linux

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
)

// Disaster recovery and the offline drill with Cloudflare items: every item's record is bound
// to its own account, read from its chain (the broker has not loaded its items then).

// cfItemsBackup writes a standalone backup of the broker into a new data directory with the
// CA public files, as an operator restores one.
func cfItemsBackup(t *testing.T, c *cfItemsEnv) string {
	t.Helper()
	dir := t.TempDir()
	requireNoError(t, os.Mkdir(filepath.Join(dir, "ca"), 0700))
	for _, name := range []string{pki.SSHCAPubFile, pki.ClientCACrtFile} {
		b, err := os.ReadFile(filepath.Join(CADir(c.cfg.DataDir), name))
		requireNoError(t, err)
		requireNoError(t, os.WriteFile(filepath.Join(dir, "ca", name), b, 0600))
	}
	_, err := c.s.store.DB().Exec(`VACUUM INTO ?`, DBPath(dir))
	requireNoError(t, err)
	return dir
}

// recoverItems runs seal-recover on a backup to the end (a replacement passkey replaces the
// lost ones; every scope and bucket is rekeyed).
func recoverItems(t *testing.T, c *cfItemsEnv, dir string, logs *syncBuffer) error {
	t.Helper()
	cfg := *c.cfg
	cfg.DataDir = dir
	serial := int64(1000)
	cfg.Seal.RecoverySerial = &serial
	cfg.Seal.RecoveryBackupSHA256 = fmt.Sprintf("%x", sha256.Sum256(readAll(t, DBPath(dir))))
	s, err := New(Options{Config: &cfg, Recovery: true, Now: c.clock.Now, CloudflareBase: c.srv.URL + "/client/v4", Logger: slog.New(slog.NewTextHandler(logs, nil))})
	requireNoError(t, err)
	defer s.Close()
	sock := filepath.Join(t.TempDir(), "rec")
	done := make(chan error, 1)
	go func() { done <- s.Recover(t.Context(), sock, strings.NewReader(c.fix.identity.String()+"\n")) }()
	var ticket []byte
	for i := 0; i < 200 && len(ticket) == 0; i++ {
		select {
		case err := <-done:
			return err
		default:
		}
		ticket, _ = os.ReadFile(filepath.Join(sock, "ticket"))
		time.Sleep(20 * time.Millisecond)
	}
	if len(ticket) == 0 {
		t.Fatal("no ticket")
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(sock, "broker.sock"))
	}}}
	call := func(step, token string, body, out any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", "http://aqmas/recovery/"+step, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aqmas", "1")
		req.Header.Set("Origin", testBase)
		req.Header.Set("X-Aqmas-Recovery", token)
		resp, err := client.Do(req)
		requireNoError(t, err)
		defer resp.Body.Close()
		rb, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", step, resp.StatusCode, rb)
		}
		if out != nil {
			requireNoError(t, json.Unmarshal(rb, out))
		}
	}
	var begin struct {
		PublicKey json.RawMessage `json:"public_key"`
		Session   string          `json:"session"`
	}
	call("begin", string(ticket), map[string]string{"name": "replacement"}, &begin)
	repl := vauth.New(testBase)
	cred, err := repl.Register(begin.PublicKey)
	requireNoError(t, err)
	call("create", begin.Session, map[string]any{"credential": cred}, nil)
	fix := &bucketFix{inst: c.fix.inst, prf: map[string][]byte{string(repl.CredID): []byte("replacement-prf-secret")}}
	var final struct {
		Next      string `json:"next"`
		Canonical string `json:"canonical"`
	}
	for taps := 0; final.Next != "replace"; taps++ {
		if taps > 6 {
			t.Fatal("too many taps")
		}
		var r tapResp
		call("evaluate", begin.Session, map[string]any{}, &r)
		as, pkt := fix.tapWith(t, s, repl, r)
		call("finish", begin.Session, map[string]any{"assertion": as, "open": pkt}, &final)
	}
	call("replace", begin.Session, map[string]any{"assertion": repl.Assert(sha256Bytes(final.Canonical))}, nil)
	return <-done
}

func TestCFItemsRecovery(t *testing.T) {
	c := threeItems(t)
	logs := &syncBuffer{}
	requireNoError(t, recoverItems(t, c, cfItemsBackup(t, c), logs))
	if strings.Contains(logs.String(), "does not verify") {
		t.Fatal("an untampered item was reported")
	}
}

func TestCFItemsRecoveryTamperedChain(t *testing.T) {
	c := threeItems(t)
	// C's chain is forged (no SSH CA): recovery stays possible for everything, C is reported
	// (and held at the next start, TestCFItemsChainTamperHoldsOneItem).
	_, err := c.s.store.DB().Exec(`DROP TRIGGER cf_item_configs_no_update`)
	requireNoError(t, err)
	forged := `{"account_id":"` + cfAcct1 + `","d1_databases":[],"email_forward_allow":[],"protected_access_hostnames":[],"protected_dns_names":[],"scopes":{},"traefik_origin":"","traefik_plain_origins":[],"tunnels":[],"worker_bindings":[],"zones":[{"id":"` + cfZone2 + `","name":"example.org"}]}`
	_, err = c.s.store.DB().Exec(`UPDATE cf_item_configs SET config=?,sha256=? WHERE set_id=?`, forged, cfSHA(forged), cfItemC)
	requireNoError(t, err)
	logs := &syncBuffer{}
	requireNoError(t, recoverItems(t, c, cfItemsBackup(t, c), logs))
	if !strings.Contains(logs.String(), pathC) || !strings.Contains(logs.String(), "does not verify") {
		t.Fatalf("the forged item is not reported: %s", logs.String())
	}
	// Online, a forged chain stops the drill and the scope's rekey with the item named.
	c.restart(c.logs)
	if err := c.drill(); err == nil || !strings.Contains(err.Error(), pathC) || !strings.Contains(err.Error(), "remove it and make it again") {
		t.Fatalf("online drill with a forged chain: %v", err)
	}
}

func TestCFItemsOfflineDrill(t *testing.T) {
	c := threeItems(t)
	backup := filepath.Join(t.TempDir(), "backup.db")
	_, err := c.s.store.DB().Exec(`VACUUM INTO ?`, backup)
	requireNoError(t, err)
	// The drill runs as aqmasd seal-drill does: no broker, the production API base unless the
	// build names another (as the interop build does).
	old := cfTestBase
	cfTestBase = func() string { return c.srv.URL + "/client/v4" }
	t.Cleanup(func() { cfTestBase = old })
	// Personal Cloudflare off: every item's record is checked against its own account.
	out, err := DrillBackup(backup, c.fix.recipient, []byte(c.fix.identity.String()), nil)
	if err != nil || strings.Contains(out, "unchecked") {
		t.Fatalf("drill without the personal configuration: %q %v", out, err)
	}
	// Personal Cloudflare configured on another account: the items still open with theirs.
	personal := &config.Cloudflare{Enabled: true, AccountID: cfAcct2}
	if out, err = DrillBackup(backup, c.fix.recipient, []byte(c.fix.identity.String()), personal); err != nil || strings.Contains(out, "unchecked") {
		t.Fatalf("drill with the personal configuration: %q %v", out, err)
	}
	// A record moved to another item's bucket fails the drill.
	ra, err := c.s.store.Q().BucketByRef(t.Context(), "cf-proxy", cfItemA)
	requireNoError(t, err)
	rb, err := c.s.store.Q().BucketByRef(t.Context(), "cf-proxy", cfItemB)
	requireNoError(t, err)
	requireNoError(t, c.s.store.Q().UpdateBucketPayload(t.Context(), rb.ID, ra.Payload))
	backup2 := filepath.Join(t.TempDir(), "backup2.db")
	_, err = c.s.store.DB().Exec(`VACUUM INTO ?`, backup2)
	requireNoError(t, err)
	if _, err = DrillBackup(backup2, c.fix.recipient, []byte(c.fix.identity.String()), nil); err == nil {
		t.Fatal("a moved record passed the drill")
	}
}
