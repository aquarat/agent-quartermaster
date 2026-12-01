package release

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Without a token a public GitHub repository's checksums come from the public download address
// (redirected to storage, as GitHub does), never from the rate-limited REST API.
func TestPublicDownloadWithoutToken(t *testing.T) {
	sums := Sums{}
	for _, a := range Assets {
		sums[a] = strings.Repeat("1", 64)
	}
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, sums.Text())
	}))
	defer storage.Close()
	var calls atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("a credential was sent to the download address")
		}
		switch r.URL.Path {
		case "/example/fork/releases/download/v1.0.0/SHA256SUMS":
			http.Redirect(w, r, storage.URL+"/blob", 302)
		case "/example/fork/releases/download/v2.0.0/SHA256SUMS":
			http.Redirect(w, r, storage.URL+"/gone", 302)
		default:
			http.NotFound(w, r)
		}
	}))
	defer web.Close()
	old := githubWeb
	githubWeb = web.URL
	defer func() { githubWeb = old }()

	source := Source{API: "https://api.github.com/repos/example/fork"}
	got, e := source.Hashes(t.Context(), "1.0.0", true)
	if e != nil || !sums.Agrees(got) {
		t.Fatalf("hashes: %v", e)
	}
	// A release without the optional manifest: 404 is "no such attachment".
	if extra, e := source.ExtraHashes(t.Context(), "1.0.0", true); e != nil || extra != nil {
		t.Fatalf("extra: %v %v", extra, e)
	}
	// A release that is not published (missing or a draft) has no checksums.
	if _, e := source.Hashes(t.Context(), "9.9.9", true); !errors.Is(e, ErrNoAsset) {
		t.Fatalf("missing release: %v", e)
	}
	// Storage that no longer has the blob after the redirect: also no checksums.
	if _, e := source.Hashes(t.Context(), "2.0.0", true); !errors.Is(e, ErrNoAsset) || !strings.Contains(e.Error(), "not published yet") {
		t.Fatalf("missing blob: %v", e)
	}
	if calls.Load() != 4 {
		t.Fatalf("download address asked %d times, want 4", calls.Load())
	}

	// With a token (a private repository) the download address is never used: the API is.
	// The context is cancelled so that path fails before reaching the real API.
	calls.Store(0)
	withToken := source
	withToken.TokenFile = filepath.Join(t.TempDir(), "token")
	os.WriteFile(withToken.TokenFile, []byte("fixture"), 0600)
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := withToken.Hashes(done, "1.0.0", true); e == nil {
		t.Fatal("cancelled API call succeeded")
	}
	// The second source never uses GitHub's download address either.
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	defer forge.Close()
	if _, e := (Source{API: forge.URL + "/api/v1/repos/example/fork"}).Hashes(t.Context(), "1.0.0", false); e == nil {
		t.Fatal("second source without the release succeeded")
	}
	if calls.Load() != 0 {
		t.Fatalf("download address asked %d times with a token or for the second source", calls.Load())
	}
}

// A used-up rate limit is named as such, with the time it resets.
func TestRateLimitNamed(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1796141486")
		http.Error(w, "rate limited", 403)
	}))
	defer api.Close()
	source := Source{API: api.URL + "/repos/example/fork"}
	_, e := source.Hashes(t.Context(), "1.0.0", true)
	if e == nil || !strings.Contains(e.Error(), "rate limit used up") || !strings.Contains(e.Error(), "until 16:11 UTC") {
		t.Fatalf("got %v", e)
	}
}
