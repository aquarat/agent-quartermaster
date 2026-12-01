package envset

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// nameCases are the classes of names the issues and the decision records talk about
// (Forgejo #2, #3). They are also written to test/vectors/envnames.json, which the web
// page's port of the rules is tested against.
var nameCases = []struct {
	Name  string
	Class NameClass
}{
	// Forgejo #2: GO means Go's own settings, not every vendor that starts with GO.
	{"GOOGLE_API_KEY", NameDefault}, {"GOOGLE_MAPS_API_KEY", NameDefault}, {"GOOGLE_TAG_MANAGER_ID", NameDefault},
	{"GOPATH", NameNever}, {"GOROOT", NameNever}, {"GOFLAGS", NameNever}, {"GOPROXY", NameNever}, {"GOTOOLCHAIN", NameNever},
	{"GO111MODULE", NameNever}, {"GODEBUG", NameNever}, {"GOMAXPROCS", NameNever}, {"GOPACKAGESDRIVER", NameNever}, {"CGO_LDFLAGS", NameNever},
	// The other short prefixes, audited the same way.
	{"SHELF_API_KEY", NameDefault}, {"SHELL", NameNever}, {"SHELLOPTS", NameNever},
	{"HISTORY_API_KEY", NameDefault}, {"HISTFILE", NameNever}, {"HISTCONTROL", NameNever},
	{"TERMINAL_API_KEY", NameDefault}, {"TERM", NameNever}, {"TERMINFO", NameNever}, {"TERMINFO_DIRS", NameNever}, {"TERM_PROGRAM", NameNever},
	{"VIMEO_API_KEY", NameDefault}, {"VIMINIT", NameNever}, {"VIMRUNTIME", NameNever}, {"MYVIMRC", NameNever}, {"EXINIT", NameNever},
	{"RUSTY_BUCKET_KEY", NameDefault}, {"RUSTFLAGS", NameNever}, {"RUSTC_WRAPPER", NameNever}, {"RUSTUP_TOOLCHAIN", NameNever}, {"RUST_LOG", NameNever},
	{"PROMPTLAYER_API_KEY", NameDefault}, {"PROMPT_COMMAND", NameNever}, {"PS1", NameNever}, {"PS4", NameNever},
	{"EDITORIAL_TOKEN", NameDefault}, {"EDITOR", NameNever}, {"GIT_EDITOR", NameNever},
	{"NPM_TOKEN", NameDefault}, {"NPM_CONFIG_REGISTRY", NameNever}, {"NPM_CONFIG_SCRIPT_SHELL", NameNever},
	// Forgejo #3: credentials the old suffix list missed.
	{"ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT", NameDefault}, {"SMTP_PASS", NameDefault}, {"SIGNING_PASSPHRASE", NameDefault},
	{"GCP_CREDENTIALS", NameDefault}, {"DEPLOY_PRIVATE_KEY", NameDefault},
	{"ACME_PORTAL_SECRET_12345", NameDefault}, {"ACME_ACCESS_TOKEN_12345", NameDefault}, {"CLOUDINARY_API_KEY_TEST", NameDefault},
	{"BUNDLE_GEMS__EXAMPLE__COM", NameDefault}, {"BUNDLE_PKGS__EXAMPLE__CO__UK", NameDefault}, {"BUNDLE_MY___GEMS__EXAMPLE__IO", NameDefault},
	{"BUNDLE_GEMFILE", NameNever}, {"BUNDLE_PATH", NameNever}, {"BUNDLE_MIRROR__RUBYGEMS__ORG", NameNever}, {"BUNDLE_LOCAL__RACK__COM", NameNever},
	{"BUNDLE_BUILD__NOKOGIRI__IO", NameNever}, {"BUNDLE_GEMS__EXAMPLE__123", NameNever}, {"BUNDLE_FOO_BAR__COM", NameNever},
	{"CARGO_REGISTRY_TOKEN", NameDefault}, {"CARGO_REGISTRIES_INTERNAL_TOKEN", NameDefault}, {"CARGO_HOME", NameNever}, {"CARGO_BUILD_RUSTC_WRAPPER", NameNever},
	// Plain configuration: stored once the owner allows it for the set.
	{"SEKRETS", NameApprovable}, {"RAILS_ENV", NameApprovable}, {"PORT", NameApprovable}, {"TEST_DATABASE", NameApprovable},
	{"SIDEKIQ_CONCURRENCY", NameApprovable}, {"DB_POOL", NameApprovable}, {"LOG_LEVEL", NameApprovable}, {"RAILS_MAX_THREADS", NameApprovable},
	{"NODE_ENV", NameApprovable}, {"DATABASE_HOST", NameApprovable}, {"TZ", NameApprovable}, {"USER", NameApprovable},
	// Never, however the owner answers: these change what a command runs.
	{"PATH", NameNever}, {"LD_PRELOAD", NameNever}, {"LD_LIBRARY_PATH", NameNever}, {"DYLD_INSERT_LIBRARIES", NameNever},
	{"BASH_ENV", NameNever}, {"ENV", NameNever}, {"IFS", NameNever}, {"HOME", NameNever}, {"ZDOTDIR", NameNever}, {"CDPATH", NameNever},
	{"GIT_SSH_COMMAND", NameNever}, {"SSH_AUTH_SOCK", NameNever}, {"NODE_OPTIONS", NameNever}, {"NODE_PATH", NameNever},
	{"PYTHONPATH", NameNever}, {"PYTHONSTARTUP", NameNever}, {"RUBYOPT", NameNever}, {"RUBYLIB", NameNever}, {"PERL5OPT", NameNever}, {"PERL5LIB", NameNever},
	{"JAVA_TOOL_OPTIONS", NameNever}, {"JDK_JAVA_OPTIONS", NameNever}, {"CLASSPATH", NameNever}, {"MAVEN_OPTS", NameNever}, {"DOTNET_STARTUP_HOOKS", NameNever},
	{"LESSOPEN", NameNever}, {"PAGER", NameNever}, {"BROWSER", NameNever}, {"SUDO_ASKPASS", NameNever}, {"CC", NameNever}, {"CFLAGS", NameNever},
	{"MAKEFLAGS", NameNever}, {"GLIBC_TUNABLES", NameNever}, {"OPENSSL_CONF", NameNever}, {"HTTPS_PROXY", NameNever}, {"SSL_CERT_FILE", NameNever},
	{"KUBECONFIG", NameNever}, {"DOCKER_HOST", NameNever}, {"GEM_HOME", NameNever}, {"PIP_CONFIG_FILE", NameNever}, {"YARN_YARN_PATH", NameNever},
	{"SIDEKIQ_OPTIONS", NameNever}, {"RELEASE_COMMAND", NameNever}, {"AQMAS_CONFIG_DIR", NameNever}, {"LANG", NameNever}, {"LC_ALL", NameNever},
	{"lower_case", NameNever}, {"1ABC", NameNever}, {"A-B", NameNever}, {"", NameNever},
	// Everything aqmas 0.12 accepted stays allowed by default.
	{"APP_SECRET", NameDefault}, {"APP_OPTIONS", NameDefault}, {"DATABASE_URL", NameDefault}, {"SENTRY_DSN", NameDefault}, {"SMTP_USER", NameDefault},
	{"GH_TOKEN", NameDefault}, {"PIP_INDEX_URL", NameDefault}, {"UV_INDEX_PRIVATE_PASSWORD", NameDefault}, {"STRIPE_KEY", NameDefault},
}

func TestNameClasses(t *testing.T) {
	for _, c := range nameCases {
		if got := ClassifyName(c.Name); got != c.Class {
			t.Errorf("%q: %v, want %v", c.Name, got, c.Class)
		}
		if Deliverable(c.Name) != (c.Class != NameNever) || DefaultName(c.Name) != (c.Class == NameDefault) {
			t.Errorf("%q: Deliverable or DefaultName disagrees with the class", c.Name)
		}
	}
	long := "APP_" + strings.Repeat("X", 60)
	if ClassifyName(long) != NameDefault || ClassifyName(long+"X") != NameNever {
		t.Fatal("the 64-character limit")
	}
}

// No name aqmas 0.12 stored becomes undeliverable or needs approval: LegacyName is the
// old rule and every name it accepts is allowed by default.
func TestLegacyNamesStayDefault(t *testing.T) {
	for _, c := range nameCases {
		if LegacyName(c.Name) && ClassifyName(c.Name) != NameDefault {
			t.Errorf("%q: accepted by 0.12, now %v", c.Name, ClassifyName(c.Name))
		}
	}
	for _, n := range []string{"GOOGLE_API_KEY", "NPM_TOKEN", "BUNDLE_GEMS__EXAMPLE__COM", "RAILS_ENV", "SMTP_PASS", "CARGO_REGISTRY_TOKEN"} {
		if LegacyName(n) {
			t.Errorf("%q: 0.12 refused it", n)
		}
	}
}

func TestOutsideDefaults(t *testing.T) {
	e := Edit{Op: "import", Entries: []Entry{{"RAILS_ENV", "x"}, {"PORT", "1"}, {"APP_SECRET", "s"}, {"SEKRETS", "y"}}}
	if got := e.OutsideDefaults([]string{"SEKRETS"}); !slices.Equal(got, []string{"PORT", "RAILS_ENV"}) {
		t.Fatal(got)
	}
	if got := (Edit{Op: "unset", Entries: []Entry{{"RAILS_ENV", ""}}}).OutsideDefaults(nil); got == nil || len(got) != 0 {
		t.Fatal("an unset adds nothing, and the list is never nil", got)
	}
	if got := (Edit{Op: "put", Entries: []Entry{{"APP_SECRET", "s"}}}).OutsideDefaults(nil); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
	// Approvable names pass Validate and the commitment; never names do not.
	b := Binding{Org: "o", Service: "s", Set: "x"}
	e.Salt = make([]byte, 32)
	if _, err := e.Commit(b); err != nil {
		t.Fatal(err)
	}
	e.Entries = append(e.Entries, Entry{"NODE_OPTIONS", "--require x"})
	if _, err := e.Commit(b); err == nil {
		t.Fatal("a never name was committed")
	}
}

// TestNameVectors keeps test/vectors/envnames.json (the web page's test input) in step
// with the Go rules. AQMAS_UPDATE_VECTORS=1 rewrites it.
func TestNameVectors(t *testing.T) {
	const path = "../../test/vectors/envnames.json"
	type vector struct {
		Name   string `json:"name"`
		Class  string `json:"class"`
		Legacy bool   `json:"legacy"`
	}
	words := map[NameClass]string{NameDefault: "default", NameApprovable: "approvable", NameNever: "never"}
	var want []vector
	for _, c := range nameCases {
		want = append(want, vector{c.Name, words[c.Class], LegacyName(c.Name)})
	}
	if os.Getenv("AQMAS_UPDATE_VECTORS") != "" {
		out, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	var got []vector
	if err != nil || json.Unmarshal(raw, &got) != nil || !slices.Equal(got, want) {
		t.Fatal("test/vectors/envnames.json is missing or stale: run with AQMAS_UPDATE_VECTORS=1", err)
	}
}
