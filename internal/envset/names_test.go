package envset

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// blockedNames must be blocked: the issues' and the security review's lists (Forgejo #2,
// #3; decisions 261201-*).
var blockedNames = strings.Fields(`
	GOPATH GOROOT GOFLAGS GOPROXY GOPRIVATE GONOSUMDB GONOPROXY GOSUMDB GOINSECURE GOTOOLCHAIN GOOS GOARCH
	GOARM GOAMD64 GODEBUG GOENV GOCACHE GOMODCACHE GOWORK GOEXPERIMENT GOTELEMETRY GOBIN GOGC GOMAXPROCS
	GOMEMLIMIT GOTRACEBACK GOCOVERDIR GO111MODULE GOPACKAGESDRIVER CGO_LDFLAGS
	SHELL SHELLOPTS HISTFILE HISTCONTROL TERM TERMINFO TERMINFO_DIRS TERM_PROGRAM VIMINIT VIMRUNTIME MYVIMRC EXINIT
	RUSTFLAGS RUSTC_WRAPPER RUSTUP_TOOLCHAIN RUST_LOG PROMPT_COMMAND PS1 PS4 EDITOR GIT_EDITOR NPM_CONFIG_REGISTRY
	PATH LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES BASH_ENV ENV IFS HOME ZDOTDIR CDPATH GIT_SSH_COMMAND
	SSH_AUTH_SOCK NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONSTARTUP RUBYOPT RUBYLIB PERL5OPT PERL5LIB JAVA_TOOL_OPTIONS
	JDK_JAVA_OPTIONS CLASSPATH MAVEN_OPTS DOTNET_STARTUP_HOOKS LESSOPEN PAGER BROWSER SUDO_ASKPASS SUDO_EDITOR CC CXX
	CFLAGS MAKEFLAGS GLIBC_TUNABLES OPENSSL_CONF HTTPS_PROXY HTTP_PROXY ALL_PROXY NO_PROXY SSL_CERT_FILE KUBECONFIG
	DOCKER_HOST GEM_HOME PIP_CONFIG_FILE YARN_YARN_PATH SIDEKIQ_OPTIONS RELEASE_COMMAND AQMAS_CONFIG_DIR LANG LC_ALL
	BUNDLE_GEMFILE BUNDLE_PATH BUNDLE_MIRROR__RUBYGEMS__ORG BUNDLE_LOCAL__RACK__COM BUNDLE_BUILD__NOKOGIRI__IO
	BUNDLE_GEM__COC BUNDLE_PATH__SYSTEM BUNDLE_GITHUB__HTTPS BUNDLE_GEMS__EXAMPLE__123 BUNDLE_FOO_BAR__COM
	CARGO_HOME CARGO_BUILD_RUSTC_WRAPPER
	PIP_INDEX_URL PIP_EXTRA_INDEX_URL UV_INDEX_URL UV_INDEX_PRIVATE_PASSWORD POETRY_REPOSITORIES_X_URL NPM_MIRROR
	ANSIBLE_GALAXY_SERVER HEX_MIRROR HEX_REPO_URL MISE_DATA_DIR
	R_PROFILE_USER R_ENVIRON_USER R_LIBS_USER GOOGLE_APPLICATION_CREDENTIALS SOPS_AGE_KEY_CMD VAULT_TOKEN_FILE
	SIGNING_KEY_PATH AWS_WEB_IDENTITY_TOKEN_FILE AZURE_FEDERATED_TOKEN_FILE RSYNC_RSH CVS_RSH BORG_RSH BORG_PASSCOMMAND
	RSYNC_CONNECT_PROG MAKE M4 YACC LEX CONFIG_SITE ELECTRON_RUN_AS_NODE PUPPETEER_EXECUTABLE_PATH CHROME_BIN
	CHROME_PATH FIREFOX_BIN ASAN_SYMBOLIZER_PATH LLVM_SYMBOLIZER_PATH MANOPT GROFF_COMMAND_PREFIX HGEDITOR FCEDIT
	PARALLEL WINELOADER VK_LAYER_PATH VK_ICD_FILENAMES VK_INSTANCE_LAYERS LIBGL_DRIVERS_PATH VDPAU_DRIVER_PATH
	OMP_TOOL_LIBRARIES CUDA_INJECTION64_PATH HSA_TOOLS_LIB LADSPA_PATH GDK_PIXBUF_MODULE_FILE MAGICK_CODER_MODULE_PATH
	MOZ_PLUGIN_PATH WINEDLLPATH WINEDLLOVERRIDES DOCKER_CLI_PLUGIN_EXTRA_DIRS NUGET_PLUGIN_PATHS MPLBACKEND HGRCPATH
	RIPGREP_CONFIG_PATH BAT_CONFIG_PATH JUPYTER_CONFIG_DIR JUPYTER_PATH IPYTHONDIR MPLCONFIGDIR CONDARC COMPOSER
	COMPOSER_HOME CONTAINERS_CONF CONTAINER_HOST RCLONE_CONFIG PASSWORD_STORE_EXTENSIONS_DIR NETRC CLAUDE_CONFIG_DIR
	CODEX_HOME OPENCODE_CONFIG ANTHROPIC_BASE_URL OPENAI_BASE_URL OPENAI_API_BASE AWS_CA_BUNDLE HTTPLIB2_CA_CERTS
	GRPC_DEFAULT_SSL_ROOTS_FILE_PATH WEBSOCKET_CLIENT_CA_BUNDLE PGSSLROOTCERT UV_INSTALLER_GITHUB_BASE_URL
	UV_PYTHON_DOWNLOADS_JSON_URL USER LOGNAME TMOUT MAILPATH MAIL RESOLV_HOST_CONF AWS_PROFILE S3_ENDPOINT
	JAVA_HOME GEMRC NPMRC GUNICORN_CMD_ARGS LOG_FILE
`)

// allowedNames must be allowed: credentials (including those 0.12 refused) and plain
// configuration.
var allowedNames = strings.Fields(`
	GOOGLE_API_KEY GOOGLE_MAPS_API_KEY GOOGLE_TAG_MANAGER_ID SHELF_API_KEY HISTORY_API_KEY TERMINAL_API_KEY VIMEO_API_KEY
	RUSTY_BUCKET_KEY PROMPTLAYER_API_KEY EDITORIAL_TOKEN NPM_TOKEN
	ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT SMTP_PASS SIGNING_PASSPHRASE GCP_CREDENTIALS DEPLOY_PRIVATE_KEY
	ACME_PORTAL_SECRET_12345 ACME_ACCESS_TOKEN_12345 CLOUDINARY_API_KEY_TEST SEKRETS
	BUNDLE_GEMS__EXAMPLE__COM BUNDLE_PKGS__EXAMPLE__CO__UK BUNDLE_MY___GEMS__EXAMPLE__IO
	CARGO_REGISTRY_TOKEN CARGO_REGISTRIES_INTERNAL_TOKEN POETRY_PYPI_TOKEN_PYPI GEM_HOST_API_KEY HEX_API_KEY COMPOSER_AUTH
	RAILS_ENV PORT TEST_DATABASE SIDEKIQ_CONCURRENCY DB_POOL LOG_LEVEL RAILS_MAX_THREADS NODE_ENV DATABASE_HOST DB_HOST
	FEATURE_FLAGS TZ HOSTNAME APP_SECRET APP_OPTIONS_JSON DATABASE_URL REDIS_URL SENTRY_DSN SMTP_USER GH_TOKEN GITHUB_TOKEN
	STRIPE_KEY ANTHROPIC_API_KEY OPENAI_API_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY DOCKER_PASSWORD DOCKER_USERNAME
	GPG_PRIVATE_KEY GPG_PASSPHRASE RSYNC_PASSWORD BORG_PASSPHRASE SOPS_AGE_KEY CLAUDE_CODE_OAUTH_TOKEN SSL_KEY
`)

func TestBlocklist(t *testing.T) {
	for _, n := range blockedNames {
		if Deliverable(n) || BlockReason(n) == "" || !ValidName(n) {
			t.Errorf("%s is not blocked", n)
		}
	}
	for _, n := range allowedNames {
		if !Deliverable(n) {
			t.Errorf("%s is blocked: %s", n, BlockReason(n))
		}
	}
	for _, n := range []string{"lower_case", "http_proxy", "npm_config_registry", "1ABC", "A-B", "", "APP_" + strings.Repeat("X", 61)} {
		if ValidName(n) || Deliverable(n) {
			t.Errorf("%q is a name", n)
		}
	}
	if !Deliverable("APP_" + strings.Repeat("X", 60)) {
		t.Fatal("the 64-character limit")
	}
	// The blocklist comes first: a 0.12 name that is now blocked is blocked.
	if !LegacyName("PIP_INDEX_URL") || Deliverable("PIP_INDEX_URL") {
		t.Fatal("blocklist precedence")
	}
}

// parityNames are generated from every rule, each with names just inside and just outside
// it, so the page's copy of the rules is checked against all of them.
func parityNames() []string {
	set := map[string]bool{}
	add := func(n string) {
		if ValidName(n) {
			set[n] = true
		}
	}
	for _, r := range neverPrefixes {
		add(r.p + "X")
		add(r.p + "X_TOKEN")
		add("Z" + r.p + "X")
		add(strings.TrimSuffix(r.p, "_") + "X_KEY")
	}
	for _, r := range neverSuffixes {
		add("X" + r.p)
		add("X" + r.p + "_ID")
		add("X" + strings.TrimPrefix(r.p, "_"))
	}
	for _, r := range neverParts {
		add("X" + r.p + "_Y")
		add("X" + strings.TrimPrefix(r.p, "_") + "Y")
	}
	for n := range neverExact {
		add(n)
		add(n + "_X")
		add("X_" + n)
	}
	for _, w := range []string{"GO", "PS", "RPS", "PROMPT", "HIST", "TERM", "VIM", "GVIM", "NVIM", "RUST", "LESS", "EMACS", "MAIL", "NPM", "PYTHON", "PERL", "RUBY", "NODE", "JAVA"} {
		add(w)
		add(w + "X")
		add(w + "1")
		add(w + "_X")
		add(w + "X_KEY")
	}
	for _, n := range append(append(slices.Clone(blockedNames), allowedNames...), "NODE_ENV", "NODE_ENVX", "BUNDLE_A__B", "BUNDLE_GEMS__EXAMPLE__COM_X", "CARGO_REGISTRIES__TOKEN") {
		add(n)
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// TestNameVectors keeps test/vectors/envnames.json (the web page's test input) in step
// with the Go rules. AQMAS_UPDATE_VECTORS=1 rewrites it.
func TestNameVectors(t *testing.T) {
	const path = "../../test/vectors/envnames.json"
	type vector struct {
		Name    string `json:"name"`
		Blocked bool   `json:"blocked"`
		Legacy  bool   `json:"legacy"`
	}
	var want []vector
	for _, n := range parityNames() {
		want = append(want, vector{n, !Deliverable(n), LegacyName(n)})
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
	if len(want) < 600 {
		t.Fatalf("only %d vectors", len(want))
	}
}

func TestResolve(t *testing.T) {
	old := []string{"APP_TOKEN", "LD_PRELOAD", "OLD_KEY"}
	sent := []string{"APP_TOKEN", "NODE_OPTIONS", "PORT", "RAILS_ENV"}
	if _, err := Resolve("import", sent, old, Review{}); err == nil || !strings.Contains(err.Error(), "NODE_OPTIONS is blocked") {
		t.Fatal("a blocked name was kept:", err)
	}
	out, err := Resolve("import", sent, old, Review{Drop: []string{"PORT"}, Rename: []Rename{{"NODE_OPTIONS", "APP_NODE_SETTINGS"}}})
	if err != nil || out.Changes != "APP_NODE_SETTINGS:add,APP_TOKEN:replace,LD_PRELOAD:remove,OLD_KEY:remove,RAILS_ENV:add" || !slices.Equal(out.Names, []string{"APP_NODE_SETTINGS", "APP_TOKEN", "RAILS_ENV"}) || len(out.Withheld) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	// A put keeps the set's other names; a blocked one it already held stays withheld.
	out, err = Resolve("put", []string{"PORT"}, old, Review{Rename: []Rename{{"PORT", "OLD_KEY"}}})
	if err != nil || out.Changes != "OLD_KEY:replace" || !slices.Equal(out.Names, old) || !slices.Equal(out.Withheld, []string{"LD_PRELOAD"}) {
		t.Fatalf("rename onto an existing name is a replace: %+v %v", out, err)
	}
	for name, rv := range map[string]Review{
		"rename into a blocked name":    {Rename: []Rename{{"PORT", "LD_AUDIT"}}},
		"rename into another kept name": {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"PORT", "RAILS_ENV"}}},
		"two renames into one name":     {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"PORT", "X_KEY"}, {"RAILS_ENV", "X_KEY"}}},
		"rename to itself":              {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"PORT", "PORT"}}},
		"rename to a bad name":          {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"PORT", "port"}}},
		"rename a dropped name":         {Drop: []string{"NODE_OPTIONS", "PORT"}, Rename: []Rename{{"PORT", "X_KEY"}}},
		"rename a name not sent":        {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"OLD_KEY", "X_KEY"}}},
		"drop a name not sent":          {Drop: []string{"NODE_OPTIONS", "OLD_KEY"}},
		"drop unsorted":                 {Drop: []string{"PORT", "NODE_OPTIONS"}},
		"drop everything":               {Drop: sent},
		"renames unsorted":              {Drop: []string{"NODE_OPTIONS"}, Rename: []Rename{{"RAILS_ENV", "A_KEY"}, {"PORT", "B_KEY"}}},
		"swap through a blocked rename": {Rename: []Rename{{"NODE_OPTIONS", "NODE_PATH"}}},
	} {
		if _, err := Resolve("import", sent, old, rv); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Resolve("unset", []string{"LD_PRELOAD"}, old, Review{}); err != nil {
		t.Fatal("unset of a blocked stored name:", err)
	}
	if _, err := Resolve("unset", []string{"LD_PRELOAD"}, old, Review{Drop: []string{"LD_PRELOAD"}}); err == nil {
		t.Fatal("a review on an unset")
	}
	if m := (Review{Drop: []string{"PORT"}, Rename: []Rename{{"NODE_OPTIONS", "X"}}}).Moves(sent); len(m) != 3 || m["NODE_OPTIONS"] != "X" || m["APP_TOKEN"] != "APP_TOKEN" {
		t.Fatal(m)
	}
}

func TestRenameStored(t *testing.T) {
	old := []string{"APP_TOKEN", "PIP_INDEX_URL"}
	names, err := RenameStored(old, []Rename{{"PIP_INDEX_URL", "PRIVATE_INDEX_CREDENTIAL"}})
	if err != nil || !slices.Equal(names, []string{"APP_TOKEN", "PRIVATE_INDEX_CREDENTIAL"}) {
		t.Fatal(names, err)
	}
	for _, r := range [][]Rename{nil, {{"MISSING", "X_KEY"}}, {{"PIP_INDEX_URL", "APP_TOKEN"}}, {{"PIP_INDEX_URL", "UV_INDEX_URL"}}, {{"APP_TOKEN", "A_KEY"}, {"PIP_INDEX_URL", "A_KEY"}}, {{"PIP_INDEX_URL", "x"}}} {
		if _, err := RenameStored(old, r); err == nil {
			t.Errorf("%v accepted", r)
		}
	}
}

// Blocked names import (they reach the card); names that are not names do not.
func TestBlockedNamesParse(t *testing.T) {
	entries, err := ParseFile([]byte("APP_TOKEN=a\nNODE_OPTIONS='--require x'\n"))
	if err != nil || len(entries) != 2 || Validate(entries) == nil || CheckEntries(entries) != nil {
		t.Fatal(entries, err)
	}
	if _, err := (Edit{Op: "import", Salt: make([]byte, 32), Entries: entries}).Commit(Binding{Org: "o", Service: "s", Set: "x"}); err != nil {
		t.Fatal("an edit with a blocked name has a commitment:", err)
	}
	if _, err := ParseFile([]byte("node_options=x\n")); err == nil {
		t.Fatal("a lower-case name")
	}
}
