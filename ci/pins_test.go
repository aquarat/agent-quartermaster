package ci

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The pinned Go and Bun versions are named in several places that must move together: the
// installer's download addresses, the constants the maintenance runner compares the
// installed toolchains with, `make pins`, go.mod and the rebuild instructions.
func TestPinsAgree(t *testing.T) {
	goV, ok := strings.CutPrefix(GoVersion, "go")
	if !ok {
		t.Fatalf("GoVersion %q", GoVersion)
	}
	if !strings.Contains(Toolchains, `"https://go.dev/dl/`+GoVersion+`.linux-$goarch.tar.gz"`) {
		t.Errorf("toolchains.sh does not download %s", GoVersion)
	}
	if !strings.Contains(Toolchains, `/download/bun-v`+BunVersion+`/bun-linux-$bunarch.zip"`) {
		t.Errorf("toolchains.sh does not download Bun %s", BunVersion)
	}
	// One archive digest per architecture and tool, pinned in the script itself.
	for _, name := range []string{"gohash", "bunhash"} {
		got := regexp.MustCompile(`(?m)^\s+`+name+`=([0-9a-f]{64})(;;)?$`).FindAllStringSubmatch(Toolchains, -1)
		if len(got) != 2 || got[0][1] == got[1][1] {
			t.Errorf("toolchains.sh: want two different %s digests, got %v", name, got)
		}
	}
	mk := readFile(t, "../Makefile")
	if !strings.Contains(mk, `= `+GoVersion+` && test "$$($(BUN) --version)" = `+BunVersion+` || { echo 'need Go `+goV+` and Bun `+BunVersion+`'; exit 1; }`) {
		t.Errorf("make pins does not require %s and Bun %s", GoVersion, BunVersion)
	}
	if m := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readFile(t, "../go.mod")); m == nil || m[1] != goV {
		t.Errorf("go.mod names Go %v, the pin is %s", m, goV)
	}
	if !strings.Contains(readFile(t, "../docs/UPDATES.md"), "Go "+goV+" and Bun "+BunVersion) {
		t.Errorf("docs/UPDATES.md (Rebuild a release) does not name Go %s and Bun %s", goV, BunVersion)
	}
}

// What the two release workflows must keep doing. They cannot be run by a test, so this
// reads them: the private-name check wired to its secret.
func TestReleaseWorkflows(t *testing.T) {
	for _, path := range []string{"../.github/workflows/release.yml", "../.forgejo/workflows/release.yml"} {
		text := readFile(t, path)
		for _, want := range []string{
			"bash ci/toolchains.sh ",
			"AQMAS_PRIVATE_PATTERNS: ${{ secrets.AQMAS_PRIVATE_PATTERNS }}",
			"AQMAS_PRIVATE_QUIET: '1'",
			`if [ -z "$AQMAS_PRIVATE_PATTERNS" ]; then`,
			"make check-private",
			"make release",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q", path, want)
			}
		}
	}
}
