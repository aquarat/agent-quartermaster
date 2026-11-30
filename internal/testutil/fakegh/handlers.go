package fakegh

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cgi"
	"net/url"
	"regexp"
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

func readJSON(r *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	return err == nil && json.Unmarshal(b, v) == nil
}

func (f *Fake) repoAPI(w http.ResponseWriter, r *http.Request, rp *repo, rest []string, tok *Token) {
	full := rp.Owner + "/" + rp.Name
	m := r.Method
	switch {
	case len(rest) == 0 && m == http.MethodGet:
		writeJSON(w, 200, f.repoJSON(rp))
	case len(rest) == 1 && rest[0] == "issues":
		f.mu.Lock()
		defer f.mu.Unlock()
		if m == http.MethodGet {
			writeJSON(w, 200, append([]map[string]any{}, rp.issues...))
			return
		}
		var in map[string]any
		if !readJSON(r, &in) {
			writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
			return
		}
		n := len(rp.issues) + len(rp.pulls) + 1
		is := map[string]any{"number": n, "title": in["title"], "html_url": "https://github.com/" + full + "/issues/" + strconv.Itoa(n)}
		rp.issues = append(rp.issues, is)
		writeJSON(w, 201, is)
	case len(rest) == 1 && rest[0] == "pulls":
		f.mu.Lock()
		defer f.mu.Unlock()
		if m == http.MethodGet {
			writeJSON(w, 200, append([]map[string]any{}, rp.pulls...))
			return
		}
		var in map[string]any
		if !readJSON(r, &in) {
			writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
			return
		}
		n := len(rp.issues) + len(rp.pulls) + 1
		pr := map[string]any{"number": n, "title": in["title"], "head": map[string]any{"ref": in["head"]}, "base": map[string]any{"ref": in["base"]}, "html_url": "https://github.com/" + full + "/pull/" + strconv.Itoa(n)}
		rp.pulls = append(rp.pulls, pr)
		writeJSON(w, 201, pr)
	case len(rest) == 3 && rest[0] == "pulls" && rest[2] == "reviews" && m == http.MethodPost:
		var in map[string]any
		_ = readJSON(r, &in)
		state := "PENDING"
		if ev, _ := in["event"].(string); ev != "" {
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
			var in struct {
				Content string `json:"content"`
			}
			if !readJSON(r, &in) {
				writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
				return
			}
			b, _ := base64.StdEncoding.DecodeString(in.Content)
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

var opRE = regexp.MustCompile(`\b(?:query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)`)

// graphqlAnswer resolves nodes (variables.ids) or answers with the canned data of the
// operation.
func (f *Fake) graphqlAnswer(w http.ResponseWriter, r *http.Request, tok *Token) string {
	var in struct {
		Query         string         `json:"query"`
		Variables     map[string]any `json:"variables"`
		OperationName string         `json:"operationName"`
	}
	if !readJSON(r, &in) {
		writeJSON(w, 400, map[string]any{"message": "Problems parsing JSON"})
		return ""
	}
	if ids, ok := in.Variables["ids"].([]any); ok && strings.Contains(in.Query, "nodes(") {
		f.mu.Lock()
		out := []any{}
		for _, x := range ids {
			id, _ := x.(string)
			n, ok := f.nodes[id]
			if !ok {
				out = append(out, nil)
				continue
			}
			v := map[string]any{"__typename": n.Type, "id": id}
			switch {
			case n.Type == "Repository":
				v["nameWithOwner"] = n.Repository
			case n.Repository != "":
				v["repository"] = map[string]any{"nameWithOwner": n.Repository}
			case n.Type == "Team":
				v["organization"] = map[string]any{"login": n.Login}
			case n.Login != "":
				v["login"] = n.Login
			}
			out = append(out, v)
		}
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"data": map[string]any{"nodes": out}})
		return "nodes"
	}
	op := in.OperationName
	if op == "" {
		if m := opRE.FindStringSubmatch(in.Query); m != nil {
			op = m[1]
		}
	}
	f.mu.Lock()
	data, ok := f.graphql[op]
	f.mu.Unlock()
	switch {
	case ok:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":` + string(data) + `}`))
	case strings.Contains(in.Query, "viewer"):
		writeJSON(w, 200, map[string]any{"data": map[string]any{"viewer": map[string]any{"login": tok.Login}}})
	default:
		writeJSON(w, 200, map[string]any{"data": nil, "errors": []any{map[string]any{"message": "fakegh: no canned answer for " + op}}})
	}
	if op == "" {
		op = "anonymous"
	}
	return op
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
	notFound(w)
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
	var in struct {
		Operation string `json:"operation"`
		Objects   []struct {
			OID  string `json:"oid"`
			Size int64  `json:"size"`
		} `json:"objects"`
	}
	if r.Method != http.MethodPost || !readJSON(r, &in) || in.Operation != "download" && in.Operation != "upload" {
		http.Error(w, "bad batch", 422)
		return
	}
	out := []any{}
	for _, o := range in.Objects {
		href := "http://" + r.Host + "/storage/" + o.OID
		out = append(out, map[string]any{"oid": o.OID, "size": o.Size, "authenticated": true,
			"actions": map[string]any{in.Operation: map[string]any{"href": href, "expires_in": 3600}}})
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
