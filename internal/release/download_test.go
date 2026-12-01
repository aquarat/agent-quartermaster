package release

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	if calls.Load() != 3 {
		t.Fatalf("download address asked %d times, want 3", calls.Load())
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
