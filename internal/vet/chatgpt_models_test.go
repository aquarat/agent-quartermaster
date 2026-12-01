package vet

import (
	"net/http"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// A plan vetter is never put through the local vetter's /v1/models check: the plan's token goes
// to the Responses API only, and OpenAI's /v1/models need not list the model for it. (The fakes
// list their own model by default, which hid a regression where every plan call ended in
// model-mismatch without being sent.)
func TestChatGPTCallSkipsModelCheck(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))})
	o := h.fakes[vetapi.VetterOpenAI]
	o.set(func(o *fake) {
		o.models = nil
		o.listing = func(*http.Request) (int, string) { return 404, `{"error":{"type":"not_found"}}` }
	})
	h.push(true, nil, shadowScope("org-a"))
	h.postInput(mkInput(inputSpec{object: "o1"}))
	h.waitCalls(1)
	r := h.rows("")
	if r[0].outcome != "ok" || len(o.requests()) != 1 || len(o.listingRequests()) != 0 {
		t.Fatalf("plan call: %+v, %d responses calls, %d model listings", r[0], len(o.requests()), len(o.listingRequests()))
	}
}
