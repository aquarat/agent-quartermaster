package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/release"
)

// A 32-bit ARM Linux CLI takes its digest from the record's "more" member and checks it
// against its own line of GitHub's SHA256SUMS.more as well as SHA256SUMS. Lines for builds
// it does not know (a later release's) are not compared.
func TestUpgradeLinuxARMUsesMoreSums(t *testing.T) {
	const binary = "new linux arm executable"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))
	sums := release.Sums{}
	for _, a := range release.Assets {
		sums[a] = strings.Repeat("1", 64)
	}
	extra := release.Sums{release.DarwinAMD: strings.Repeat("3", 64)}
	more := release.Sums{release.LinuxARM: digest}
	line := digest + "  " + release.LinuxARM + "\n"
	later := strings.Repeat("4", 64) + "  aqmas-linux-riscv64\n"
	for _, tc := range []struct {
		name   string
		record release.Sums // the bastion's "more"
		ghMore string       // GitHub's SHA256SUMS.more ("": none published)
		errHas string
	}{
		{"agree", more, line, ""},
		{"GitHub lists a build this CLI does not know", more, later + line, ""},
		{"bastion records a build this CLI does not know", release.Sums{release.LinuxARM: digest, "aqmas-linux-riscv64": strings.Repeat("4", 64)}, line, ""},
		{"GitHub differs", more, strings.Repeat("2", 64) + "  " + release.LinuxARM + "\n", "SHA256SUMS.more disagree"},
		{"GitHub lists it twice", more, line + line, "invalid or duplicate SHA256SUMS.more"},
		{"GitHub does not list it", more, later, "SHA256SUMS.more disagree"},
		{"GitHub has none", more, "", "SHA256SUMS.more disagree"},
		{"bastion has no record yet (before 0.18.0)", nil, line, "SHA256SUMS.more disagree"},
		{"neither", nil, "", "no verified record of aqmas-linux-arm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := release.Metadata{Version: "0.18.0", Commit: strings.Repeat("b", 40), GitHub: sums, Extra: extra, More: tc.record}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/releases/latest", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(m) })
			var asked string
			mux.HandleFunc("GET /v1/releases/0.18.0/{asset}", func(w http.ResponseWriter, r *http.Request) { asked = r.PathValue("asset"); fmt.Fprint(w, binary) })
			bastion := httptest.NewServer(mux)
			defer bastion.Close()
			gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/releases/tags/v0.18.0":
					assets := `{"name":"SHA256SUMS","id":1},{"name":"SHA256SUMS.extra","id":2}`
					if tc.ghMore != "" {
						assets += `,{"name":"SHA256SUMS.more","id":3}`
					}
					fmt.Fprintf(w, `{"tag_name":"v0.18.0","assets":[%s]}`, assets)
				case "/releases/assets/1":
					fmt.Fprint(w, sums.Text())
				case "/releases/assets/2":
					fmt.Fprint(w, extra.ExtraText())
				case "/releases/assets/3":
					fmt.Fprint(w, tc.ghMore)
				default:
					http.NotFound(w, r)
				}
			}))
			defer gh.Close()
			p := filepath.Join(t.TempDir(), "aqmas")
			if e := os.WriteFile(p, []byte("old"), 0755); e != nil {
				t.Fatal(e)
			}
			var log bytes.Buffer
			env := Env{StdinIsTTY: true, Stdin: strings.NewReader(""), Stderr: &log, Environ: func() []string { return nil }, goos: "linux", goarch: "arm"}
			api := &APIClient{base: bastion.URL, http: bastion.Client(), maxRsp: 4096}
			err := env.upgrade(t.Context(), api, release.Source{API: gh.URL}, p, "0.17.9", false, true, false, digest, true)
			after, _ := os.ReadFile(p)
			if tc.errHas == "" {
				if err != nil || string(after) != binary || asked != release.LinuxARM || !strings.Contains(log.String(), digest) {
					t.Fatalf("err=%v asked=%q after=%q log=%s", err, asked, after, &log)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.errHas) || string(after) != "old" {
				t.Fatalf("want %q, got %v (executable %q)", tc.errHas, err, after)
			}
		})
	}
}
