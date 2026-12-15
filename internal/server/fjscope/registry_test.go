package fjscope

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

const regDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestClassifyRegistry(t *testing.T) {
	ok := []struct {
		method, path, query string
		level               string
		caps                string
		owner               string
		route               string
	}{
		{"GET", "/", "", "read", "registry", "", "GET /v2/"},
		{"HEAD", "/widgets/dev/manifests/ruby4.0", "", "read", "registry", "widgets", "HEAD /v2/{name}/manifests/{reference}"},
		{"GET", "/widgets/dev/manifests/" + regDigest, "", "read", "registry", "widgets", "GET /v2/{name}/manifests/{reference}"},
		{"GET", "/widgets/team/tools/dev/blobs/" + regDigest, "", "read", "registry", "widgets", "GET /v2/{name}/blobs/{digest}"},
		{"GET", "/widgets/dev/tags/list", "n=50&last=v1", "read", "registry", "widgets", "GET /v2/{name}/tags/list"},
		{"GET", "/widgets/dev/referrers/" + regDigest, "", "read", "registry", "widgets", "GET /v2/{name}/referrers/{digest}"},
		{"POST", "/widgets/dev/blobs/uploads/", "", "write", "registry", "widgets", "POST /v2/{name}/blobs/uploads/"},
		{"POST", "/widgets/dev/blobs/uploads/", "digest=" + regDigest, "write", "registry", "widgets", "POST /v2/{name}/blobs/uploads/"},
		{"PATCH", "/widgets/dev/blobs/uploads/0f3c-uuid_x", "", "write", "registry", "widgets", "PATCH /v2/{name}/blobs/uploads/{uuid}"},
		{"PUT", "/widgets/dev/blobs/uploads/0f3c", "digest=" + regDigest, "write", "registry", "widgets", "PUT /v2/{name}/blobs/uploads/{uuid}"},
		{"DELETE", "/widgets/dev/blobs/uploads/0f3c", "", "write", "registry", "widgets", "DELETE /v2/{name}/blobs/uploads/{uuid}"},
		{"PUT", "/widgets/dev/manifests/latest", "", "write", "registry", "widgets", "PUT /v2/{name}/manifests/{reference}"},
		{"DELETE", "/widgets/dev/manifests/" + regDigest, "", "write", "packages,registry", "widgets", "DELETE /v2/{name}/manifests/{reference}"},
		{"DELETE", "/widgets/dev/blobs/" + regDigest, "", "write", "packages,registry", "widgets", "DELETE /v2/{name}/blobs/{digest}"},
		// A name component that looks like a route word is still part of the name.
		{"GET", "/widgets/blobs/manifests/latest", "", "read", "registry", "widgets", "GET /v2/{name}/manifests/{reference}"},
	}
	for _, c := range ok {
		call, err := ClassifyRegistry(c.method, c.path, c.query)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		n := call.Need
		owners := strings.Join(n.Registry, ",")
		if n.Level != c.level || strings.Join(n.Caps, ",") != c.caps || owners != c.owner || n.Route != c.route || n.Write != (c.level == "write") {
			t.Fatalf("%s %s: %+v", c.method, c.path, n)
		}
	}
	bad := []struct {
		method, path, query string
		status              int
	}{
		{"GET", "/_catalog", "", 403},
		{"GET", "/_catalog", "n=10", 403},
		{"GET", "/dev/manifests/latest", "", 403},                          // no owner: no route
		{"GET", "/Widgets/dev/manifests/latest", "", 400},                  // upper case
		{"GET", "/widgets/../x/manifests/latest", "", 400},                 // dot-dot
		{"GET", "/widgets/./x/manifests/latest", "", 400},                  // dot
		{"GET", "/widgets%2fx/dev/manifests/latest", "", 400},              // encoded slash
		{"GET", "/widgets//dev/manifests/latest", "", 400},                 // empty segment
		{"GET", "/widgets/dev/manifests/latest/", "", 400},                 // trailing slash
		{"GET", "/widgets/dev/manifests/-bad", "", 400},                    // not a tag
		{"GET", "/widgets/dev/blobs/latest", "", 400},                      // not a digest
		{"GET", "/widgets/dev/blobs/sha256:abc", "", 400},                  // short digest
		{"GET", "/widgets/dev/tags/list", "n=0", 400},                      // bad count
		{"GET", "/widgets/dev/tags/list", "n=5&n=6", 400},                  // repeated key
		{"GET", "/widgets/dev/manifests/latest", "x=1", 400},               // unknown key
		{"PUT", "/widgets/dev/blobs/uploads/u", "digest=x", 400},           // bad digest
		{"PUT", "/widgets/dev/blobs/uploads/u", "_state=abc", 400},         // unknown key
		{"POST", "/widgets/dev/blobs/uploads/", "mount=" + regDigest, 400}, // mount without from
		{"POST", "/widgets/dev/manifests/latest", "", 405},
		{"PATCH", "/widgets/dev/blobs/" + regDigest, "", 405},
		{"OPTIONS", "/widgets/dev/manifests/latest", "", 405},
		{"PUT", "/", "", 405},
		{"GET", "/widgets/dev/something", "", 403},
		{"GET", "/widgets/dev", "", 403},
		{"GET", "/widgets/dev/manifests/a b", "", 400},
	}
	for _, c := range bad {
		_, err := ClassifyRegistry(c.method, c.path, c.query)
		var rf *Refusal
		if !errors.As(err, &rf) || rf.Status != c.status {
			t.Fatalf("%s %s?%s: want %d, got %v", c.method, c.path, c.query, c.status, err)
		}
	}
}

func TestClassifyRegistryMount(t *testing.T) {
	call, err := ClassifyRegistry(http.MethodPost, "/widgets/dev/blobs/uploads/", "mount="+regDigest+"&from=other/base/img")
	if err != nil {
		t.Fatal(err)
	}
	if call.MountFrom != "other" || call.QueryNoMount != "" || !strings.Contains(call.Query, "from=other%2Fbase%2Fimg") || strings.Join(call.Need.Registry, ",") != "widgets" {
		t.Fatalf("%+v", call)
	}
	call, err = ClassifyRegistry(http.MethodPost, "/widgets/dev/blobs/uploads/", "digest="+regDigest+"&mount="+regDigest+"&from=widgets/base")
	if err != nil || call.MountFrom != "widgets" || call.QueryNoMount != "digest="+strings.ReplaceAll(regDigest, ":", "%3A") {
		t.Fatalf("%+v %v", call, err)
	}
	// The grant check: a grant on widgets covers the call; one on another owner does not.
	g := fjaccess.Access{Level: "write", Caps: []string{"registry"}, Registry: []string{"widgets"}, Repositories: []string{}}
	if !g.Allows(call.Need) {
		t.Fatal("a grant on widgets does not cover a push to widgets")
	}
	g.Registry = []string{"other"}
	if g.Allows(call.Need) || fjaccess.Missing(g, call.Need) != "--owner widgets" {
		t.Fatalf("missing %q", fjaccess.Missing(g, call.Need))
	}
	g.Registry, g.Level = []string{"widgets"}, "read"
	if g.Allows(call.Need) || fjaccess.Missing(g, call.Need) != "--access write" {
		t.Fatalf("missing %q", fjaccess.Missing(g, call.Need))
	}
	// A REST grant on a repository of the owner does not reach its registry.
	rest := fjaccess.Access{Level: "write", Caps: []string{}, Repositories: []string{"widgets/dev"}}
	if rest.Allows(call.Need) || fjaccess.Missing(rest, call.Need) != "--owner widgets --cap registry" {
		t.Fatalf("missing %q", fjaccess.Missing(rest, call.Need))
	}
}

func TestRegistryName(t *testing.T) {
	for _, n := range []string{"widgets/dev", "my.org/a/b/c", "a_b/x__y", "o/x--y", "o/x-y.z_1"} {
		if _, ok := RegistryName(n); !ok {
			t.Fatalf("%s refused", n)
		}
	}
	for _, n := range []string{"dev", "Widgets/dev", "o/-x", "o/x-", "o/x..y", "o/", "/x", "a--b/x", "o/x___y", strings.Repeat("a", 250) + "/abcdef"} {
		if _, ok := RegistryName(n); ok {
			t.Fatalf("%s accepted", n)
		}
	}
}
