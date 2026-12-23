package fakegh

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func split(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// api serves api.github.com; it returns the GraphQL operation for the record.
func (f *Fake) api(w http.ResponseWriter, r *http.Request, path string, tok *Token) string {
	if tok == nil {
		writeJSON(w, 401, map[string]any{"message": "Bad credentials"})
		return ""
	}
	s := split(path)
	switch {
	case len(s) == 1 && s[0] == "user" && r.Method == http.MethodGet:
		w.Header().Set("X-OAuth-Scopes", strings.Join(tok.Scopes, ", "))
		if tok.Expires != "" {
			w.Header().Set("github-authentication-token-expiration", tok.Expires)
		}
		writeJSON(w, 200, map[string]any{"login": tok.Login, "id": tok.UserID, "type": "User"})
	case len(s) == 2 && (s[0] == "organizations" || s[0] == "user") && r.Method == http.MethodGet && strings.Trim(s[1], "0123456789") == "":
		// An account by numeric ID, as GitHub answers GET /organizations/{id} and /user/{id}.
		id, _ := strconv.ParseInt(s[1], 10, 64)
		f.mu.Lock()
		a, ok := f.accounts[id]
		f.mu.Unlock()
		if !ok || a.org != (s[0] == "organizations") {
			notFound(w)
			return ""
		}
		typ := "User"
		if a.org {
			typ = "Organization"
		}
		writeJSON(w, 200, map[string]any{"login": a.login, "id": id, "type": typ})
	case len(s) == 1 && s[0] == "rate_limit":
		writeJSON(w, 200, map[string]any{"resources": map[string]any{"core": map[string]any{"limit": 5000, "remaining": 4999}}})
	case len(s) == 1 && s[0] == "graphql" && r.Method == http.MethodPost:
		return f.graphqlAnswer(w, r, tok)
	case len(s) >= 2 && s[0] == "repositories":
		id, _ := strconv.ParseInt(s[1], 10, 64)
		f.mu.Lock()
		var rp *repo
		for _, x := range f.repos {
			if x.ID == id {
				rp = x
			}
		}
		f.mu.Unlock()
		if rp == nil {
			notFound(w)
			return ""
		}
		f.repoAPI(w, r, rp, s[2:], tok)
	case len(s) >= 3 && s[0] == "repos":
		key := strings.ToLower(s[1] + "/" + s[2])
		f.mu.Lock()
		rp, moved := f.repos[key], f.renamed[key]
		f.mu.Unlock()
		if rp == nil && moved != 0 {
			loc := "https://api.github.com/repositories/" + strconv.FormatInt(moved, 10)
			if len(s) > 3 {
				loc += "/" + strings.Join(s[3:], "/")
			}
			w.Header().Set("Location", loc)
			writeJSON(w, 301, map[string]any{"message": "Moved Permanently", "url": loc})
			return ""
		}
		if rp == nil {
			notFound(w)
			return ""
		}
		f.repoAPI(w, r, rp, s[3:], tok)
	default:
		notFound(w)
	}
	return ""
}

// readMap reads a JSON object the way GitHub does: keys exactly as written (the last of two
// equal keys wins).
func readMap(r *http.Request) (map[string]any, bool) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func badJSON(w http.ResponseWriter) {
	writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
}

func (f *Fake) repoAPI(w http.ResponseWriter, r *http.Request, rp *repo, rest []string, tok *Token) {
	full := rp.Owner + "/" + rp.Name
	key := strings.ToLower(full)
	m := r.Method
	switch {
	case len(rest) == 0 && m == http.MethodGet:
		writeJSON(w, 200, f.repoJSON(rp))
	case len(rest) == 1 && (rest[0] == "issues" || rest[0] == "pulls"):
		typ, list := "Issue", &f.issues
		if rest[0] == "pulls" {
			typ, list = "PullRequest", &f.pulls
		}
		if m == http.MethodGet {
			f.mu.Lock()
			out := append([]map[string]any{}, (*list)[key]...)
			f.mu.Unlock()
			writeJSON(w, 200, out)
			return
		}
		in, ok := readMap(r)
		if !ok {
			badJSON(w)
			return
		}
		f.mu.Lock()
		it := f.newItem(key, typ, str(in["title"]), str(in["body"]))
		if typ == "PullRequest" {
			it["headRefName"], it["baseRefName"] = str(in["head"]), str(in["base"])
		}
		out := map[string]any{"number": it["number"], "node_id": it["id"], "title": it["title"], "html_url": it["url"]}
		f.mu.Unlock()
		writeJSON(w, 201, out)
	case len(rest) == 3 && rest[0] == "pulls" && rest[2] == "reviews" && m == http.MethodPost:
		in, _ := readMap(r)
		state := "PENDING"
		if ev := str(in["event"]); ev != "" {
			state = map[string]string{"APPROVE": "APPROVED", "COMMENT": "COMMENTED", "REQUEST_CHANGES": "CHANGES_REQUESTED"}[strings.ToUpper(ev)]
		}
		writeJSON(w, 200, map[string]any{"id": 1, "state": state, "user": map[string]any{"login": tok.Login}})
	case len(rest) >= 2 && rest[0] == "contents":
		p := strings.Join(rest[1:], "/")
		f.mu.Lock()
		defer f.mu.Unlock()
		switch m {
		case http.MethodGet:
			c, ok := rp.files[p]
			if !ok {
				notFound(w)
				return
			}
			writeJSON(w, 200, map[string]any{"path": p, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(c))})
		case http.MethodPut, http.MethodDelete:
			if strings.HasPrefix(p, ".github/workflows/") && !hasScope(tok, "workflow") {
				writeJSON(w, 404, map[string]any{"message": "refusing to allow a Personal Access Token to create or update workflow `" + p + "` without `workflow` scope"})
				return
			}
			if m == http.MethodDelete {
				delete(rp.files, p)
				writeJSON(w, 200, map[string]any{"content": nil})
				return
			}
			in, ok := readMap(r)
			if !ok {
				badJSON(w)
				return
			}
			b, _ := base64.StdEncoding.DecodeString(str(in["content"]))
			rp.files[p] = string(b)
			writeJSON(w, 201, map[string]any{"content": map[string]any{"path": p}})
		default:
			notFound(w)
		}
	case len(rest) == 1 && rest[0] == "releases" && m == http.MethodPost:
		f.mu.Lock()
		rp.releases++
		id := rp.releases
		f.mu.Unlock()
		writeJSON(w, 201, map[string]any{"id": id, "upload_url": "https://uploads.github.com/repos/" + full + "/releases/" + strconv.Itoa(id) + "/assets{?name,label}"})
	default:
		notFound(w)
	}
}

func (f *Fake) uploads(w http.ResponseWriter, r *http.Request, path string, tok *Token) {
	if tok == nil {
		writeJSON(w, 401, map[string]any{"message": "Bad credentials"})
		return
	}
	s := split(path)
	if len(s) == 6 && s[0] == "repos" && s[3] == "releases" && s[5] == "assets" && r.Method == http.MethodPost {
		n, _ := io.Copy(io.Discard, r.Body)
		writeJSON(w, 201, map[string]any{"id": 1, "name": r.URL.Query().Get("name"), "size": n, "state": "uploaded"})
		return
	}
	if len(s) == 2 && s[0] == "user-attachments" && s[1] == "assets" && r.Method == http.MethodPost {
		f.attachment(w, r)
		return
	}
	notFound(w)
}

// Attachment is a file uploaded to attach to an issue, a pull request or a comment.
type Attachment struct {
	Repository  string `json:"repository"` // lower owner/name, from repository_id
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	URL         string `json:"url"`
}

// attachment serves POST /user-attachments/assets?name=&content_type=&repository_id= as gh
// uses it (cli/cli internal/attachments): the body is the file, the answer names its URL. An
// unknown repository answers 404, as GitHub does for one the token cannot write to.
func (f *Fake) attachment(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, err := strconv.ParseInt(q.Get("repository_id"), 10, 64)
	sum := sha256.New()
	n, _ := io.Copy(sum, r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	var key string
	for k, x := range f.repos {
		if x.ID == id {
			key = k
		}
	}
	switch {
	case err != nil || key == "":
		notFound(w)
		return
	case q.Get("name") == "" || q.Get("content_type") == "" || n == 0 || r.ContentLength >= 0 && r.ContentLength != n:
		writeJSON(w, 422, map[string]any{"message": "Validation Failed"})
		return
	}
	a := Attachment{Repository: key, Name: q.Get("name"), ContentType: q.Get("content_type"), Size: n, SHA256: hex.EncodeToString(sum.Sum(nil)),
		URL: fmt.Sprintf("https://github.com/user-attachments/assets/00000000-0000-4000-8000-%012d", len(f.attachments)+1)}
	f.attachments = append(f.attachments, a)
	writeJSON(w, 201, map[string]any{"id": len(f.attachments), "name": a.Name, "size": a.Size, "content_type": a.ContentType, "url": a.URL})
}

// Attachments lists the uploaded attachments.
func (f *Fake) Attachments() []Attachment {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.attachments)
}

// git serves git smart HTTP through `git http-backend`, and the LFS API.
func (f *Fake) git(w http.ResponseWriter, r *http.Request, path string, tok *Token) {
	s := split(path)
	if len(s) < 3 || f.backend == "" {
		notFound(w)
		return
	}
	if tok == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
		http.Error(w, "Authentication failed", 401)
		return
	}
	key := strings.ToLower(s[0] + "/" + strings.TrimSuffix(s[1], ".git"))
	f.mu.Lock()
	_, ok := f.repos[key]
	f.mu.Unlock()
	if !ok {
		http.Error(w, "Repository not found.", 404)
		return
	}
	tail := strings.Join(s[2:], "/")
	switch {
	case tail == "info/lfs/objects/batch":
		f.lfsBatch(w, r)
		return
	case strings.HasPrefix(tail, "info/lfs/locks"):
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"locks":[]}`))
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"lock":{"id":"1","path":"x"}}`))
		return
	}
	workflow := "0"
	if hasScope(tok, "workflow") {
		workflow = "1"
	}
	h := &cgi.Handler{
		Path: f.backend,
		Root: "/git",
		Env: []string{"GIT_PROJECT_ROOT=" + f.o.GitRoot, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=" + tok.Login,
			"FAKEGH_WORKFLOW=" + workflow, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=" + f.o.GitRoot},
		InheritEnv: []string{"PATH"},
	}
	r2 := r.Clone(r.Context())
	r2.URL = &url.URL{Path: "/git/" + key + ".git/" + tail, RawQuery: r.URL.RawQuery}
	r2.Body = r.Body
	h.ServeHTTP(w, r2)
}

func (f *Fake) lfsBatch(w http.ResponseWriter, r *http.Request) {
	in, ok := readMap(r)
	op := str(in["operation"])
	if r.Method != http.MethodPost || !ok || op != "download" && op != "upload" {
		http.Error(w, "bad batch", 422)
		return
	}
	objs, _ := in["objects"].([]any)
	out := []any{}
	for _, x := range objs {
		o, _ := x.(map[string]any)
		oid := str(o["oid"])
		href := "http://" + r.Host + "/storage/" + oid
		out = append(out, map[string]any{"oid": oid, "size": o["size"], "authenticated": true,
			"actions": map[string]any{op: map[string]any{"href": href, "expires_in": 3600}}})
	}
	w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
	_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": out})
}

// storage is the LFS object store the batch answer points at (no credentials, as with
// GitHub's pre-signed storage URLs).
func (f *Fake) storage(w http.ResponseWriter, r *http.Request, path string) {
	oid := strings.Trim(path, "/")
	switch r.Method {
	case http.MethodPut:
		b, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
		if err != nil {
			http.Error(w, "read", 400)
			return
		}
		f.mu.Lock()
		f.lfs[oid] = b
		f.mu.Unlock()
		w.WriteHeader(200)
	case http.MethodGet:
		f.mu.Lock()
		b, ok := f.lfs[oid]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(w, bytes.NewReader(b))
	default:
		http.Error(w, "method", 405)
	}
}
