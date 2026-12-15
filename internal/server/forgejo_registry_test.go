//go:build linux

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// fakeRegistry is a small OCI distribution registry with Forgejo's token exchange: /v2/
// answers 401 with a Bearer challenge naming realm; realm hands out a token for the bot's
// Basic credential; everything else needs that token. Bodies are hashed as they stream.
type fakeRegistry struct {
	srv   *httptest.Server
	mu    sync.Mutex
	realm string // "" = this server's /v2/token
	// bearer is the token realm hands out; rotate() makes the current one invalid.
	bearer     string
	tokenCalls int
	calls      []string // "METHOD uri authorization"
	uploads    map[string]*fakeUpload
	blobs      map[string]int64
	manifests  map[string]string
	// gate, when set, is waited on by a PATCH before it reads its body.
	gate chan struct{}
}

type fakeUpload struct {
	h hash.Hash
	n int64
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	f := &fakeRegistry{bearer: "reg-token-1", uploads: map[string]*fakeUpload{}, blobs: map[string]int64{}, manifests: map[string]string{}}
	f.srv = httptest.NewTLSServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) rotate() {
	f.mu.Lock()
	f.bearer += "x"
	f.mu.Unlock()
}

func (f *fakeRegistry) saw(fragment string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, fragment) {
			return true
		}
	}
	return false
}

func regErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":%q,"message":"fake"}]}`, code)
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
	bearer, realm := f.bearer, f.realm
	f.mu.Unlock()
	if realm == "" {
		realm = f.srv.URL + "/v2/token"
	}
	if r.URL.Path == "/v2/token" {
		if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("aqmas-agent:"+fjBotToken)) {
			regErr(w, 401, "UNAUTHORIZED")
			return
		}
		f.mu.Lock()
		f.tokenCalls++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q}`, bearer)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+bearer {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="container_registry",scope="*"`)
		regErr(w, 401, "UNAUTHORIZED")
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/v2")
	switch {
	case p == "/":
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.WriteHeader(200)
	case strings.HasSuffix(p, "/blobs/uploads/") && r.Method == http.MethodPost:
		name := strings.TrimSuffix(p, "/blobs/uploads/")
		f.mu.Lock()
		id := fmt.Sprintf("up%d", len(f.uploads)+1)
		f.uploads[id] = &fakeUpload{h: sha256.New()}
		f.mu.Unlock()
		// Absolute, on the registry's own origin: the broker makes it relative.
		w.Header().Set("Location", f.srv.URL+"/v2"+name+"/blobs/uploads/"+id)
		w.Header().Set("Docker-Upload-Uuid", id)
		w.WriteHeader(http.StatusAccepted)
	case strings.Contains(p, "/blobs/uploads/") && r.Method == http.MethodPatch:
		id := p[strings.LastIndex(p, "/")+1:]
		f.mu.Lock()
		up, gate := f.uploads[id], f.gate
		f.mu.Unlock()
		if up == nil {
			regErr(w, 404, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		if gate != nil {
			<-gate
		}
		n, err := io.Copy(up.h, r.Body)
		if err != nil {
			return
		}
		f.mu.Lock()
		up.n += n
		total := up.n
		f.mu.Unlock()
		w.Header().Set("Location", r.URL.Path)
		w.Header().Set("Range", fmt.Sprintf("0-%d", total-1))
		w.WriteHeader(http.StatusAccepted)
	case strings.Contains(p, "/blobs/uploads/") && r.Method == http.MethodPut:
		id := p[strings.LastIndex(p, "/")+1:]
		f.mu.Lock()
		up := f.uploads[id]
		f.mu.Unlock()
		if up == nil {
			regErr(w, 404, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		n, _ := io.Copy(up.h, r.Body)
		d := "sha256:" + hex.EncodeToString(up.h.Sum(nil))
		if d != r.URL.Query().Get("digest") {
			regErr(w, 400, "DIGEST_INVALID")
			return
		}
		f.mu.Lock()
		f.blobs[d] = up.n + n
		f.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Location", "/v2"+p[:strings.Index(p, "/blobs/")]+"/blobs/"+d)
		w.WriteHeader(http.StatusCreated)
	case strings.Contains(p, "/blobs/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		d := p[strings.LastIndex(p, "/")+1:]
		f.mu.Lock()
		n, ok := f.blobs[d]
		f.mu.Unlock()
		if !ok {
			regErr(w, 404, "BLOB_UNKNOWN")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(n))
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			io.Copy(w, io.LimitReader(patternReader{}, n))
		}
	case strings.Contains(p, "/manifests/") && r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.manifests[p] = string(b)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	case strings.Contains(p, "/manifests/") && r.Method == http.MethodGet:
		f.mu.Lock()
		m, ok := f.manifests[p]
		f.mu.Unlock()
		if !ok {
			regErr(w, 404, "MANIFEST_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		io.WriteString(w, m)
	case strings.Contains(p, "/manifests/") && r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusAccepted)
	case strings.HasSuffix(p, "/tags/list"):
		w.Header().Set("Link", `<`+f.srv.URL+`/v2`+strings.TrimSuffix(p, "/tags/list")+`/tags/list?last=a&n=1>; rel="next"`)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"tags":["a"]}`)
	default:
		regErr(w, 404, "NAME_UNKNOWN")
	}
}

// patternReader is an endless stream of bytes that costs no memory.
type patternReader struct{}

var patternBlock = func() []byte {
	b := make([]byte, 32<<10)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}()

func (patternReader) Read(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		n += copy(b[n:], patternBlock)
	}
	return n, nil
}

func (f *fakeRegistry) tokens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenCalls
}

// peakHeap samples the heap in use until stop is closed and returns the largest value.
func peakHeap(stop <-chan struct{}) <-chan uint64 {
	out := make(chan uint64, 1)
	go func() {
		var peak uint64
		var m runtime.MemStats
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				out <- peak
				return
			case <-t.C:
			}
		}
	}()
	return out
}

// regEnv is a Forgejo item whose registry is a fakeRegistry, and a write grant on widgets.
type regEnv struct {
	*vaultEnv
	reg   *fakeRegistry
	b     api.FJBinding
	grant string
	req   string
}

func newRegEnv(t *testing.T) *regEnv {
	v := newVault(t)
	_, base := newForgejo(t, v)
	reg := newFakeRegistry(t)
	c := *reg.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	v.s.fj.reg.client = &c
	const id = "dddddddddddddddddddddddddddddddd"
	bounds := fjaccess.DefaultBounds()
	bounds.RegistryURL = reg.srv.URL
	v.fjCreate(id, "fj", base, bounds)
	e := &regEnv{vaultEnv: v, reg: reg, b: v.fjBinding(v.agent, "client-a/paas/fj")}
	if e.b.Bounds.RegistryURL != reg.srv.URL {
		t.Fatalf("binding %+v", e.b.Bounds)
	}
	e.req, e.grant = e.ask(t, "write", []string{"registry"}, []string{"widgets"})
	return e
}

// ask asks for a registry grant and approves it as asked.
func (e *regEnv) ask(t *testing.T, level string, caps, owners []string) (string, string) {
	t.Helper()
	var out api.FJRequest
	mustStatus(t, "registry request", e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: e.b, Reason: "push the dev image", Repositories: []string{}, Level: level, Caps: caps, Registry: owners, TTLSeconds: 1800}, &out), 200)
	if strings.Join(out.Registry, ",") != strings.Join(owners, ",") {
		t.Fatalf("request %+v", out)
	}
	var r vaultReviewResp
	mustStatus(t, "approve challenge", e.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "forgejo-approve", "id": out.ID, "repositories": []string{}, "level": level, "caps": caps, "registry": owners, "ttl_seconds": 1800}, &r), 200)
	if !strings.Contains(r.Canonical, `\"registry\":[\"`+strings.Join(owners, `\",\"`)+`\"]`) || !strings.Contains(r.Canonical, `\"requested_registry\":`) {
		t.Fatalf("the signed record does not name the registry owners: %s", r.Canonical)
	}
	mustStatus(t, "approve", e.tap(r, nil), 200)
	var got api.FJRequest
	mustStatus(t, "status", e.host(e.agent, "GET", "/v2/forgejo/requests/"+out.ID, nil, &got), 200)
	if got.Grant == nil || strings.Join(got.Grant.Registry, ",") != strings.Join(owners, ",") {
		t.Fatalf("grant %+v", got)
	}
	return out.ID, got.Grant.ID
}

func (e *regEnv) do(t *testing.T, grant, method, path string, body io.Reader, length int64) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.env.agent.URL+"/fj/v2"+path, body)
	req.ContentLength = length
	req.Header.Set(api.HeaderFJGrant, grant)
	req.Header.Set("Authorization", "Basic must-be-dropped")
	resp, err := e.agent.Do(req)
	requireNoError(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	e.seen.Write(b)
	for _, vs := range resp.Header {
		for _, x := range vs {
			e.seen.WriteString(x + "\n")
		}
	}
	return resp, string(b)
}

func TestForgejoRegistryPushPull(t *testing.T) {
	e := newRegEnv(t)
	// The token exchange: /v2/ answers with a challenge; the broker fetches a token from the
	// realm with the bot's credential, then calls with the token.
	resp, body := e.do(t, e.grant, "GET", "/", nil, 0)
	if resp.StatusCode != 200 || resp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("/v2/: %d %s", resp.StatusCode, body)
	}
	if e.reg.tokens() != 1 || !e.reg.saw("GET /v2/ Bearer reg-token-1") || e.reg.saw("must-be-dropped") {
		t.Fatalf("token calls %d", e.reg.tokens())
	}

	// A push: start, stream a layer, finish, manifest.
	resp, _ = e.do(t, e.grant, "POST", "/widgets/dev/blobs/uploads/", nil, 0)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusAccepted || loc != "/v2/widgets/dev/blobs/uploads/up1" {
		t.Fatalf("upload start: %d %q", resp.StatusCode, loc)
	}
	const size = 192 << 20
	h := sha256.New()
	stop := make(chan struct{})
	var baseline runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&baseline)
	peak := peakHeap(stop)
	resp, body = e.do(t, e.grant, "PATCH", strings.TrimPrefix(loc, "/v2"), io.TeeReader(io.LimitReader(patternReader{}, size), h), -1)
	close(stop)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Range") != fmt.Sprintf("0-%d", size-1) {
		t.Fatalf("patch: %d %s %q", resp.StatusCode, body, resp.Header.Get("Range"))
	}
	if p := <-peak; p > baseline.HeapInuse+64<<20 {
		t.Fatalf("the broker held the layer in memory: heap peaked at %d MiB above %d MiB for a %d MiB body", (p-baseline.HeapInuse)>>20, baseline.HeapInuse>>20, size>>20)
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	resp, body = e.do(t, e.grant, "PUT", "/widgets/dev/blobs/uploads/up1?digest="+digest, nil, 0)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Docker-Content-Digest") != digest {
		t.Fatalf("finish: %d %s", resp.StatusCode, body)
	}
	manifest := `{"schemaVersion":2,"layers":[{"digest":"` + digest + `"}]}`
	resp, body = e.do(t, e.grant, "PUT", "/widgets/dev/manifests/ruby4.0", strings.NewReader(manifest), int64(len(manifest)))
	if resp.StatusCode != http.StatusCreated || !e.audited("forgejo_registry_write", "name=widgets/dev") {
		t.Fatalf("manifest: %d %s", resp.StatusCode, body)
	}
	if e.reg.tokens() != 1 {
		t.Fatalf("the registry token was not reused: %d exchanges", e.reg.tokens())
	}

	// A pull streams too.
	stop = make(chan struct{})
	runtime.GC()
	runtime.ReadMemStats(&baseline)
	peak = peakHeap(stop)
	req, _ := http.NewRequest("GET", e.env.agent.URL+"/fj/v2/widgets/dev/blobs/"+digest, nil)
	req.Header.Set(api.HeaderFJGrant, e.grant)
	resp, err := e.agent.Do(req)
	requireNoError(t, err)
	ph := sha256.New()
	n, err := io.Copy(ph, resp.Body)
	resp.Body.Close()
	close(stop)
	if err != nil || n != size || resp.StatusCode != 200 {
		t.Fatalf("pull: %d %d %v", resp.StatusCode, n, err)
	}
	if p := <-peak; p > baseline.HeapInuse+64<<20 {
		t.Fatalf("the broker held the blob in memory: heap peaked %d MiB above", (p-baseline.HeapInuse)>>20)
	}
	resp, body = e.do(t, e.grant, "GET", "/widgets/dev/manifests/ruby4.0", nil, 0)
	if resp.StatusCode != 200 || body != manifest {
		t.Fatalf("manifest pull: %d %s", resp.StatusCode, body)
	}
	resp, _ = e.do(t, e.grant, "GET", "/widgets/dev/tags/list?n=1", nil, 0)
	if resp.Header.Get("Link") != `</v2/widgets/dev/tags/list?last=a&n=1>; rel="next"` {
		t.Fatalf("link %q", resp.Header.Get("Link"))
	}

	// The registry token ends: a call without a body exchanges again and is made again.
	e.reg.rotate()
	resp, _ = e.do(t, e.grant, "HEAD", "/widgets/dev/blobs/"+digest, nil, 0)
	if resp.StatusCode != 200 || e.reg.tokens() != 2 {
		t.Fatalf("after the token ended: %d, %d exchanges", resp.StatusCode, e.reg.tokens())
	}

	// Neither the bot's token nor the registry token reached the host.
	for _, secret := range []string{fjBotToken, "reg-token-1"} {
		if strings.Contains(e.seen.String(), secret) {
			t.Fatalf("%s reached the host", secret)
		}
	}
	// The bot's credential went only to the token service.
	e.reg.mu.Lock()
	for _, c := range e.reg.calls {
		if strings.Contains(c, "Basic ") && !strings.HasPrefix(c, "GET /v2/token?") {
			t.Errorf("the bot's credential went to %s", strings.Fields(c)[1])
		}
	}
	e.reg.mu.Unlock()
}

func TestForgejoRegistryRefusals(t *testing.T) {
	e := newRegEnv(t)
	refused := func(grant, method, path, code, needs string) {
		t.Helper()
		resp, body := e.do(t, grant, method, path, nil, 0)
		if resp.StatusCode/100 != 4 || resp.Header.Get(api.HeaderFJError) != code || resp.Header.Get(api.HeaderFJNeeds) != needs || !strings.Contains(body, `"errors"`) {
			t.Fatalf("%s %s: %d %q %q %s", method, path, resp.StatusCode, resp.Header.Get(api.HeaderFJError), resp.Header.Get(api.HeaderFJNeeds), body)
		}
	}
	refused("nope", "GET", "/widgets/dev/manifests/latest", "no_grant", "")
	refused(e.grant, "PUT", "/other/dev/manifests/latest", "no_grant", "--owner other")
	refused(e.grant, "DELETE", "/widgets/dev/manifests/latest", "no_grant", "--cap packages")
	refused(e.grant, "GET", "/_catalog", "refused", "")
	refused(e.grant, "GET", "/widgets/../x/manifests/latest", "bad_path", "")
	refused(e.grant, "GET", "/widgets/dev/manifests/latest?sudo=x", "bad_path", "")
	if !e.audited("forgejo_call_refused", "--owner other") {
		t.Fatal("a refused push was not audited")
	}
	// Another host cannot use the grant.
	req, _ := http.NewRequest("GET", e.env.agent.URL+"/fj/v2/widgets/dev/manifests/latest", nil)
	req.Header.Set(api.HeaderFJGrant, e.grant)
	resp, err := e.other.Do(req)
	requireNoError(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another host: %d", resp.StatusCode)
	}

	// A read grant pulls but does not push.
	_, readGrant := e.ask(t, "read", []string{"registry"}, []string{"widgets"})
	refused(readGrant, "POST", "/widgets/dev/blobs/uploads/", "no_grant", "--access write")
	if resp, _ := e.do(t, readGrant, "GET", "/widgets/dev/tags/list", nil, 0); resp.StatusCode != 200 {
		t.Fatalf("read: %d", resp.StatusCode)
	}
	// A REST grant does not reach the registry.
	var out api.FJRequest
	mustStatus(t, "rest request", e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: e.b, Reason: "issues", Repositories: []string{"widgets/dev"}, Level: "write", TTLSeconds: 1800}, &out), 200)
	mustStatus(t, "rest approve", e.fjDecide("forgejo-approve", out.ID, map[string]any{"repositories": []string{"widgets/dev"}, "level": "write", "ttl_seconds": 1800}, ""), 200)
	var got api.FJRequest
	mustStatus(t, "rest status", e.host(e.agent, "GET", "/v2/forgejo/requests/"+out.ID, nil, &got), 200)
	refused(got.Grant.ID, "GET", "/widgets/dev/manifests/latest", "no_grant", "--owner widgets --cap registry")

	// A mount from an owner the grant does not reach becomes an ordinary upload.
	d := "sha256:" + strings.Repeat("ab", 32)
	resp, _ = e.do(t, e.grant, "POST", "/widgets/dev/blobs/uploads/?mount="+d+"&from=other/base", nil, 0)
	if resp.StatusCode != http.StatusAccepted || e.reg.saw("from=other") || !e.reg.saw("POST /v2/widgets/dev/blobs/uploads/ ") {
		t.Fatalf("mount: %d", resp.StatusCode)
	}

	// The owner can narrow the registry owners, never widen them; the capability and the
	// owners go together.
	var r2 api.FJRequest
	mustStatus(t, "two owners", e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: e.b, Reason: "two", Repositories: []string{}, Level: "write", Caps: []string{"registry"}, Registry: []string{"acme", "widgets"}, TTLSeconds: 1800}, &r2), 200)
	if st := e.fjDecide("forgejo-approve", r2.ID, map[string]any{"level": "write", "caps": []string{"registry"}, "registry": []string{"acme", "evil"}, "ttl_seconds": 600}, ""); st == 200 {
		t.Fatal("approved an owner the host did not ask for")
	}
	if st := e.fjDecide("forgejo-approve", r2.ID, map[string]any{"level": "write", "caps": []string{"registry"}, "ttl_seconds": 600}, ""); st == 200 {
		t.Fatal("approved the capability without owners")
	}
	mustStatus(t, "narrowed", e.fjDecide("forgejo-approve", r2.ID, map[string]any{"level": "write", "caps": []string{"registry"}, "registry": []string{"acme"}, "ttl_seconds": 600}, ""), 200)
	// Outside the bounds: refused before a card.
	bounds := e.b.Bounds
	bounds.Repositories = []string{"acme/*"}
	mustStatus(t, "bounds", e.fjDecide("forgejo-bounds", "dddddddddddddddddddddddddddddddd", map[string]any{"forgejo_bounds": bounds}, ""), 200)
	e.b = e.fjBinding(e.agent, "client-a/paas/fj")
	if st := e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: e.b, Reason: "x", Repositories: []string{}, Level: "write", Caps: []string{"registry"}, Registry: []string{"widgets"}}, nil); st != 403 {
		t.Fatalf("an owner outside the bounds: %d", st)
	}
	// A realm on another site gets no credential.
	e.reg.mu.Lock()
	e.reg.realm = "https://elsewhere.example/v2/token"
	e.reg.mu.Unlock()
	e.reg.rotate()
	_, g3 := e.ask(t, "read", []string{"registry"}, []string{"acme"})
	resp, body := e.do(t, g3, "GET", "/acme/x/manifests/latest", nil, 0)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "another site") {
		t.Fatalf("a foreign realm: %d %s", resp.StatusCode, body)
	}
}

// A call checked when it started runs to its end after the grant expires; the next one is
// refused. The owner's Revoke cuts a call in flight.
func TestForgejoRegistryLongPush(t *testing.T) {
	e := newRegEnv(t)
	e.s.fj.reg.recheck = 20 * time.Millisecond // calls in flight look at their grant often
	start := func(grant string) (*io.PipeWriter, <-chan int) {
		resp, _ := e.do(t, grant, "POST", "/widgets/dev/blobs/uploads/", nil, 0)
		loc := resp.Header.Get("Location")
		pr, pw := io.Pipe()
		done := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest("PATCH", e.env.agent.URL+"/fj"+loc, pr)
			req.Header.Set(api.HeaderFJGrant, grant)
			resp, err := e.agent.Do(req)
			if err != nil {
				done <- 0
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			done <- resp.StatusCode
		}()
		return pw, done
	}
	waitInflight := func(n int) {
		for i := 0; i < 1000; i++ {
			e.s.fj.reg.mu.Lock()
			c := len(e.s.fj.reg.inflight[e.grant])
			e.s.fj.reg.mu.Unlock()
			if c == n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("calls in flight: want %d", n)
	}
	pw, done := start(e.grant)
	pw.Write(make([]byte, 1<<20))
	waitInflight(1)
	e.clock.Advance(31 * time.Minute) // past the grant's end
	pw.Write(make([]byte, 1<<20))
	pw.Close()
	if st := <-done; st != http.StatusAccepted {
		t.Fatalf("the upload under way: %d", st)
	}
	if resp, _ := e.do(t, e.grant, "HEAD", "/widgets/dev/manifests/latest", nil, 0); resp.StatusCode != http.StatusForbidden || resp.Header.Get(api.HeaderFJError) != "no_grant" {
		t.Fatalf("a new call after the end: %d", resp.StatusCode)
	}

	// Revoke cuts.
	req, grant := e.ask(t, "write", []string{"registry"}, []string{"widgets"})
	e.grant = grant
	pw, done = start(grant)
	pw.Write(make([]byte, 1<<20))
	waitInflight(1)
	mustStatus(t, "revoke", e.fjDecide("forgejo-revoke", req, nil, ""), 200)
	waitInflight(0) // the broker ended the call itself, the body still open
	pw.CloseWithError(io.ErrClosedPipe)
	if st := <-done; st == http.StatusAccepted {
		t.Fatal("a revoked grant's upload finished")
	}

	// The host ending its own grant does not cut a call under way.
	_, grant = e.ask(t, "write", []string{"registry"}, []string{"widgets"})
	e.grant = grant
	pw, done = start(grant)
	pw.Write(make([]byte, 1<<20))
	waitInflight(1)
	mustStatus(t, "host end", e.host(e.agent, "POST", "/v2/forgejo/grants/"+grant+"/end", nil, nil), 200)
	time.Sleep(100 * time.Millisecond) // several rechecks
	pw.Write(make([]byte, 1<<20))
	pw.Close()
	if st := <-done; st != http.StatusAccepted {
		t.Fatalf("the upload under way after the host's own end: %d", st)
	}

	// Any other way the owner takes the grant back cuts it too: here a bounds change, which
	// ends the item's grants (the same check covers the host's enrolment or admission revoked
	// and the item deleted).
	_, grant = e.ask(t, "write", []string{"registry"}, []string{"widgets"})
	e.grant = grant
	pw, done = start(grant)
	pw.Write(make([]byte, 1<<20))
	waitInflight(1)
	bounds := e.b.Bounds
	bounds.StandingCap = 3600
	mustStatus(t, "bounds", e.fjDecide("forgejo-bounds", "dddddddddddddddddddddddddddddddd", map[string]any{"forgejo_bounds": bounds}, ""), 200)
	waitInflight(0)
	pw.CloseWithError(io.ErrClosedPipe)
	if st := <-done; st == http.StatusAccepted {
		t.Fatal("an upload went on after the owner changed the item's bounds")
	}
}

func TestParseChallenge(t *testing.T) {
	s, p := parseChallenge(`Bearer realm="https://forge.example.com/v2/token",service="container_registry",scope="*"`)
	if s != "Bearer" || p["realm"] != "https://forge.example.com/v2/token" || p["service"] != "container_registry" || p["scope"] != "*" {
		t.Fatalf("%s %v", s, p)
	}
	s, p = parseChallenge(`Basic realm=registry`)
	if s != "Basic" || p["realm"] != "registry" {
		t.Fatalf("%s %v", s, p)
	}
	_, p = parseChallenge(`Bearer realm="a\"b", scope=x, realm="second"`)
	if p["realm"] != `a"b` || p["scope"] != "x" {
		t.Fatalf("%v", p)
	}
	if fjRegLocal("https://elsewhere.example/blob?sig=1", []string{"https://forge.example.com"}) != "https://elsewhere.example/blob?sig=1" {
		t.Fatal("a storage link was rewritten")
	}
	if fjRegLocal("https://forge.example.com:443/v2/a/b/blobs/uploads/x?y=1", []string{"https://forge.example.com"}) != "/v2/a/b/blobs/uploads/x?y=1" {
		t.Fatal("the registry's own link was not made relative")
	}
}

// The realm gets the bot's credential only on the registry's or the site's exact origin:
// scheme, host and port.
func TestFJOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Forge.Example.com/v2/token":            "https://forge.example.com",
		"https://forge.example.com:443/v2/token":        "https://forge.example.com",
		"https://forge.example.com:8443/v2/token":       "https://forge.example.com:8443",
		"http://forge.example.com/v2/token":             "",
		"https://forge.example.com@evil.example/v2/":    "",
		"https://forge.example.com:443@evil.example/v2": "",
		"//forge.example.com/v2/token":                  "",
		"/v2/token":                                     "",
	} {
		if got := fjOrigin(in); got != want {
			t.Errorf("fjOrigin(%q) = %q, want %q", in, got, want)
		}
	}
	if fjOrigin("https://forge.example.com:0443/v2/token") == "https://forge.example.com" {
		t.Error("another port spelled with a leading zero")
	}
}

// A client older than the registry drops registry_url from the binding it sends back; the
// broker still takes its requests, but not a stale binding.
func TestForgejoRegistryOldClientBinding(t *testing.T) {
	e := newRegEnv(t)
	old := e.b
	old.Bounds.RegistryURL = ""
	mustStatus(t, "an older client's request", e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: old, Reason: "read issues", Repositories: []string{"widgets/dev"}, Level: "read", TTLSeconds: 600}, nil), 200)
	stale := old
	stale.Revision--
	if st := e.host(e.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: stale, Reason: "read issues", Repositories: []string{"widgets/dev"}, Level: "read", TTLSeconds: 600}, nil); st != http.StatusConflict {
		t.Fatalf("a stale binding: %d", st)
	}
	other := e.b
	other.Bounds.RegistryURL = "https://elsewhere.example"
	if fjBindingCurrent(e.b, other) || !fjBindingCurrent(e.b, e.b) || !fjBindingCurrent(e.b, old) || fjBindingCurrent(old, e.b) {
		t.Fatal("fjBindingCurrent")
	}
}
