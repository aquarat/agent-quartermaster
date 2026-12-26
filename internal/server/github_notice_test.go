//go:build linux

package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// A forwarded write the owner is told of produces its notice: a pull request merged over REST
// (the route of its audit row reads "pulls/…"), a branch merge and a push. A read of the same
// path produces none.
func TestGitHubWriteNotices(t *testing.T) {
	v := newVault(t)
	wire := &ghWire{}
	grant := ghWireGrant(t, v, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/github.com/acme/web.git/git-receive-pack" {
			io.Copy(io.Discard, r.Body)
			w.Write([]byte("000eunpack ok\n0000"))
			return
		}
		wire.ServeHTTP(w, r)
	}))
	var mu sync.Mutex
	var notices []string
	v.s.notify.Dispatch = func(title, text, url string) {
		mu.Lock()
		notices = append(notices, title+"|"+text)
		mu.Unlock()
	}
	// sent returns the notices sent since the last call (a notice is sent before the answer).
	sent := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := notices
		notices = nil
		return out
	}
	one := func(what string, got []string, start, end string) {
		t.Helper()
		if len(got) != 1 || !strings.HasPrefix(got[0], start) || !strings.HasSuffix(got[0], end) {
			t.Fatalf("%s: notices %q, want one from %q to %q", what, got, start, end)
		}
	}

	resp, body := v.ghCall(v.agent, grant, "PUT", "api.github.com", "/repos/acme/web/pulls/7/merge", `{"merge_method":"squash"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("merge: %d %s", resp.StatusCode, body)
	}
	one("a pull request merged", sent(), "aqmas: workload|aqmas: workload merged [ref ", "]: acme/web pulls/7/merge")
	if !v.audited("github_write", "PUT api.github.com/repos/{o}/{r}/pulls/… repositories=acme/web status=200 pulls/7/merge") {
		t.Fatal("the audit row of the merge does not say which pull request was merged")
	}

	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web/pulls/7/merge", ""); resp.StatusCode != 200 {
		t.Fatalf("is it merged: %d", resp.StatusCode)
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("a read produced a notice: %q", got)
	}

	if resp, body := v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/merges", `{"base":"main","head":"x"}`); resp.StatusCode != 200 {
		t.Fatalf("branch merge: %d %s", resp.StatusCode, body)
	}
	one("a branch merged", sent(), "aqmas: workload|aqmas: workload merged [ref ", "]: acme/web")

	if resp, body := v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/issues/1/comments", `{"body":"x"}`); resp.StatusCode != 200 {
		t.Fatalf("comment: %d %s", resp.StatusCode, body)
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("a comment produced a notice: %q", got)
	}

	line := "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/fix-42\x00 report-status side-band-64k\n"
	push := fmt.Sprintf("%04x%s0000PACK", len(line)+4, line)
	if resp, body := v.ghCall(v.agent, grant, "POST", "github.com", "/acme/web.git/git-receive-pack", push); resp.StatusCode != 200 {
		t.Fatalf("push: %d %s", resp.StatusCode, body)
	}
	one("a push", sent(), "aqmas: workload|aqmas: workload pushed [ref ", "]: acme/web refs/heads/fix-42 new 1111111")
}

// The words of a notice follow what the call was classified as, several at once included, and
// the repositories and the detail come after the host, the words and the Ref.
func TestGitHubWriteNoticeText(t *testing.T) {
	id := "01HZZZZZZZZZZZZZZZZZABC123"
	for _, c := range []struct {
		need ghaccess.Need
		want string
	}{
		{ghaccess.Need{Notices: []string{ghaccess.NoticePush}, Repositories: []string{"acme-dev/web"}, Detail: "refs/heads/fix-42 1a2b3c4..5d6e7f8"},
			"aqmas: build-1 pushed [ref ABC123]: acme-dev/web refs/heads/fix-42 1a2b3c4..5d6e7f8"},
		{ghaccess.Need{Notices: []string{ghaccess.NoticeMerge}, Repositories: []string{"acme/web"}}, "aqmas: build-1 merged [ref ABC123]: acme/web"},
		{ghaccess.Need{Notices: []string{ghaccess.NoticeApprove, ghaccess.NoticeMerge}, Repositories: []string{"acme/web"}},
			"aqmas: build-1 approved a pull request and merged [ref ABC123]: acme/web"},
		{ghaccess.Need{Notices: []string{ghaccess.NoticeAutoMerge}, Repositories: []string{"acme/web"}}, "aqmas: build-1 set a pull request to merge automatically [ref ABC123]: acme/web"},
		{ghaccess.Need{Notices: []string{ghaccess.NoticeQueue}, Repositories: []string{"acme/web"}}, "aqmas: build-1 queued a pull request to merge [ref ABC123]: acme/web"},
	} {
		if got := ghWriteNotice("build-1", c.need, id); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	// A long list of ref updates cannot remove the words or the Ref.
	long := ghWriteNotice("build-1", ghaccess.Need{Notices: []string{ghaccess.NoticePush}, Repositories: []string{"acme/web"}, Detail: strings.Repeat("refs/heads/x new 1111111 ", 200)}, id)
	if !strings.HasPrefix(long, "aqmas: build-1 pushed [ref ABC123]: acme/web refs/heads/x new 1111111 ") || !strings.HasSuffix(long, "…") {
		t.Errorf("a long push: %q", long)
	}
}
