package envset

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Environment names (docs/API.md "Env names"; decisions 261201-*). A name is
// well-formed when it matches ^[A-Z][A-Z0-9_]{0,63}$ (upper case only, which also keeps
// out lower-case variables such as http_proxy and npm_config_*). A well-formed name is
// allowed unless the blocklist below blocks it. Nothing else is decided by the name:
// every change to a set is the owner's passkey tap on a card that lists every name,
// and at that review the owner may drop any name or store it under another one
// (Review). A blocked name may arrive in an edit, but it is never stored under that
// name, and a stored one that a later blocklist covers is never delivered (it is
// withheld until the owner renames or drops it).
//
// The blocklist covers names that change how a program runs or where it reads code,
// configuration, credentials or trust from: the dynamic loader, shells, interpreters,
// toolchains, package managers and their sources, programs other programs start,
// option and flag variables, file and directory locations, TLS trust, proxies and API
// endpoints, and aqmas itself. Its rules are checked before anything else; the few
// exceptions are written into the rule they relax (BundlerHost, Cargo and Poetry
// tokens, NODE_ENV).

// ValidName reports whether s is a well-formed environment name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// Deliverable reports whether aqmas stores and delivers a value under s: well-formed and
// not blocked.
func Deliverable(s string) bool { return ValidName(s) && BlockReason(s) == "" }

// BlockReason says why a well-formed name is blocked ("" when it is not).
func BlockReason(s string) string {
	if neverExact[s] != "" {
		return neverExact[s]
	}
	if neverWords.MatchString(s) {
		return "a tool reads it as one of its own settings"
	}
	for _, r := range neverPrefixes {
		if strings.HasPrefix(s, r.p) && (r.except == nil || !r.except(s)) {
			return r.why
		}
	}
	for _, r := range neverSuffixes {
		if strings.HasSuffix(s, r.p) {
			return r.why
		}
	}
	for _, r := range neverParts {
		if strings.Contains(s, r.p) {
			return r.why
		}
	}
	return ""
}

type rule struct {
	p, why string
	except func(string) bool
}

const (
	whyLoader   = "the dynamic loader or C library reads it"
	whyShell    = "a shell reads it"
	whyRuntime  = "an interpreter or runtime reads it as its configuration"
	whyBuild    = "a compiler, build tool or toolchain reads it"
	whyPackages = "a package manager reads it (it can change where code is installed from)"
	whyProgram  = "it names a program that another program starts"
	whyOptions  = "it carries options or flags a program applies"
	whyPath     = "it names a file or directory: a host-chosen location, not a credential"
	whyLibrary  = "it names libraries, modules or plugins a program loads"
	whyTLS      = "it changes which certificates a program trusts"
	whyEndpoint = "it changes which server a program talks to"
	whyTool     = "a tool reads it as its configuration"
	whyDesktop  = "the desktop session or a graphics or sound stack reads it"
	whyIdentity = "programs read it as the user's identity or environment"
	whyAqmas    = "aqmas reads it"
)

// isOneOf is an exception for exactly these names.
func isOneOf(names ...string) func(string) bool {
	return func(s string) bool { return slices.Contains(names, s) }
}

// BundlerHost reports a Bundler gem-source credential: BUNDLE_ and a host name in Bundler's
// spelling ("." as "__", "-" as "___"), at least two labels, the last 2 to 24 letters, such
// as BUNDLE_GEMS__EXAMPLE__COM. Bundler's dotted settings look the same and are excluded:
// mirror.* (where gems come from), local.* (a checkout used instead of a gem), build.*
// (native build options), gem.*, path.*, git.* and github.https (bundle gem and source
// settings). BUNDLE_GITHUB__COM, the credential for github.com, is a host.
func BundlerHost(s string) bool {
	host, ok := strings.CutPrefix(s, "BUNDLE_")
	if !ok {
		return false
	}
	labels := strings.Split(strings.ReplaceAll(host, "___", "-"), "__")
	if len(labels) < 2 || s == "BUNDLE_GITHUB__HTTPS" || slices.Contains([]string{"MIRROR", "LOCAL", "BUILD", "GEM", "PATH", "GIT"}, labels[0]) {
		return false
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return tld.MatchString(labels[len(labels)-1])
}

var (
	hostLabel   = regexp.MustCompile(`^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$`)
	tld         = regexp.MustCompile(`^[A-Z]{2,24}$`)
	cargoToken  = regexp.MustCompile(`^CARGO_(REGISTRY_TOKEN|REGISTRIES_[A-Z0-9_]+_TOKEN)$`)
	poetryToken = regexp.MustCompile(`^POETRY_PYPI_TOKEN_[A-Z0-9_]+$`)
	isNodeEnv   = isOneOf("NODE_ENV")
	// pgSetting: libpq's own variables are PG and capitals (PGHOST, PGSERVICEFILE,
	// PGSSLMODE, PGPASSFILE); PGPASSWORD and PGUSER are the credentials it reads.
	pgSetting        = regexp.MustCompile(`^PG[A-Z0-9]*$`)
	notPGSetting     = func(s string) bool { return !pgSetting.MatchString(s) || s == "PGPASSWORD" || s == "PGUSER" }
	neverWordsSource = `^(GO[A-Z0-9]*|R?PS[0-9]|R?PROMPT[0-9]*|HIST[A-Z]*|TERM[A-Z]*|[GN]?VIM[A-Z]*|RUST[A-Z]*|LESS[A-Z]*|EMACS[A-Z]*|MAIL[A-Z]*|NPM[A-Z]*|PYTHON[A-Z0-9]*|PERL[A-Z0-9]*|RUBY[A-Z]*|NODE[A-Z]*|JAVA[A-Z]*)$`
)

// neverWords: a tool's own word followed by capitals and digits with no underscore, the way
// those tools name their settings (GOPATH, GOFLAGS, GO111MODULE, HISTFILE, TERMINFO,
// VIMINIT, RUSTFLAGS, LESSOPEN, PS1, PROMPT, MAILPATH, NPMRC, PERL5LIB, RUBYOPT). A vendor's
// credential such as GOOGLE_API_KEY has an underscore after the vendor's word.
var neverWords = regexp.MustCompile(neverWordsSource)

// neverPrefixes: whole namespaces a program reads as its own configuration.
var neverPrefixes = []rule{
	// Where a command connects to, or trusts (Forgejo #3 review: VAULT_ADDR next to
	// VAULT_TOKEN sends the token elsewhere).
	{p: "VAULT_", why: whyEndpoint, except: isOneOf("VAULT_TOKEN")}, {p: "TWINE_", why: whyPackages, except: isOneOf("TWINE_USERNAME", "TWINE_PASSWORD")},
	{p: "PG", why: whyEndpoint, except: notPGSetting}, {p: "SOCKS", why: whyEndpoint},
	// What a command runs.
	{p: "CLAUDE_", why: whyTool}, {p: "ANTHROPIC_", why: whyEndpoint, except: isOneOf("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")},
	{p: "CMAKE", why: whyBuild}, {p: "NVCC_", why: whyBuild}, {p: "PDM_", why: whyPackages}, {p: "HATCH_", why: whyPackages}, {p: "PIPX_", why: whyPackages},
	{p: "VIRTUALENV_", why: whyRuntime}, {p: "OPAM", why: whyPackages}, {p: "OCAML", why: whyRuntime}, {p: "TS_NODE_", why: whyRuntime}, {p: "TMUX", why: whyTool},
	{p: "AQMAS_", why: whyAqmas},
	{p: "LD_", why: whyLoader}, {p: "DYLD_", why: whyLoader}, {p: "GCONV_", why: whyLoader}, {p: "GLIBC_", why: whyLoader}, {p: "MALLOC_", why: whyLoader}, {p: "RESOLV_", why: whyLoader},
	{p: "BASH", why: whyShell}, {p: "ZSH", why: whyShell}, {p: "KSH_", why: whyShell}, {p: "FISH_", why: whyShell}, {p: "PROMPT_", why: whyShell}, {p: "ENV_", why: whyShell},
	{p: "GIT_", why: whyTool}, {p: "SSH_", why: whyTool}, {p: "SUDO_", why: whyTool}, {p: "SYSTEMD_", why: whyTool}, {p: "DBUS_", why: whyTool}, {p: "KRB5", why: whyTool},
	{p: "XDG_", why: whyDesktop}, {p: "LC_", why: whyIdentity}, {p: "SSLKEYLOG", why: whyTLS}, {p: "OPENSSL_", why: whyTLS}, {p: "AWS_CONFIG", why: whyTool}, {p: "AWS_SHARED", why: whyTool},
	{p: "PYTHON", why: whyRuntime}, {p: "PERL", why: whyRuntime}, {p: "RUBY", why: whyRuntime}, {p: "NODE_", why: whyRuntime, except: isNodeEnv}, {p: "BUN_", why: whyRuntime}, {p: "DENO_", why: whyRuntime},
	{p: "JAVA_", why: whyRuntime}, {p: "JDK_", why: whyRuntime}, {p: "DOTNET_", why: whyRuntime}, {p: "CORECLR_", why: whyRuntime}, {p: "COMPLUS_", why: whyRuntime}, {p: "MONO_", why: whyRuntime},
	{p: "ERL_", why: whyRuntime}, {p: "ELIXIR_", why: whyRuntime}, {p: "MIX_", why: whyBuild}, {p: "HEX_", why: whyPackages, except: isOneOf("HEX_API_KEY")}, {p: "LUA_", why: whyRuntime}, {p: "R_", why: whyRuntime}, {p: "PHP_", why: whyRuntime},
	{p: "JULIA_", why: whyRuntime}, {p: "GHC_", why: whyBuild}, {p: "NIX_", why: whyPackages}, {p: "CGO_", why: whyBuild}, {p: "RUSTC_", why: whyBuild}, {p: "RUSTUP_", why: whyBuild}, {p: "RUST_", why: whyBuild},
	{p: "NPM_CONFIG_", why: whyPackages}, {p: "YARN_", why: whyPackages}, {p: "PNPM_", why: whyPackages}, {p: "COREPACK_", why: whyPackages}, {p: "PIP_", why: whyPackages}, {p: "PIPENV_", why: whyPackages},
	{p: "UV_", why: whyPackages}, {p: "POETRY_", why: whyPackages, except: poetryToken.MatchString}, {p: "CONDA", why: whyPackages}, {p: "BUNDLE_", why: whyPackages, except: BundlerHost},
	{p: "CARGO_", why: whyPackages, except: cargoToken.MatchString}, {p: "GEM_", why: whyPackages, except: isOneOf("GEM_HOST_API_KEY")}, {p: "COMPOSER", why: whyPackages, except: isOneOf("COMPOSER_AUTH")}, {p: "NUGET_", why: whyPackages},
	{p: "MAVEN_", why: whyBuild}, {p: "GRADLE_", why: whyBuild}, {p: "SBT_", why: whyBuild}, {p: "PYENV_", why: whyRuntime}, {p: "RBENV_", why: whyRuntime}, {p: "NVM_", why: whyRuntime},
	{p: "VOLTA_", why: whyRuntime}, {p: "ASDF_", why: whyRuntime}, {p: "MISE_", why: whyRuntime}, {p: "HOMEBREW_", why: whyPackages},
	{p: "PKG_CONFIG", why: whyBuild}, {p: "CCACHE_", why: whyBuild}, {p: "DISTCC_", why: whyBuild}, {p: "QT_", why: whyDesktop}, {p: "GTK_", why: whyDesktop}, {p: "GTK3_", why: whyDesktop}, {p: "GIO_", why: whyDesktop},
	{p: "GST_", why: whyDesktop}, {p: "GDK_", why: whyDesktop}, {p: "VK_", why: whyDesktop}, {p: "LIBGL_", why: whyDesktop}, {p: "VDPAU_", why: whyDesktop}, {p: "LADSPA_", why: whyDesktop}, {p: "MAGICK_", why: whyLibrary},
	{p: "TERM_", why: whyTool}, {p: "NVIM_", why: whyTool}, {p: "PSQL_", why: whyTool}, {p: "TF_CLI_", why: whyTool}, {p: "ANSIBLE_", why: whyTool}, {p: "CLOUDSDK_", why: whyTool},
	{p: "KUBECTL_", why: whyTool}, {p: "HELM_", why: whyTool}, {p: "CONTAINERS_", why: whyTool}, {p: "WINE", why: whyLoader}, {p: "CUDA_", why: whyLibrary}, {p: "HSA_", why: whyLibrary},
	{p: "OMP_", why: whyLibrary}, {p: "MOZ_", why: whyLibrary}, {p: "ELECTRON_", why: whyRuntime}, {p: "PUPPETEER_", why: whyProgram}, {p: "JUPYTER_", why: whyTool}, {p: "IPYTHON", why: whyTool},
	{p: "RCLONE_", why: whyTool}, {p: "PASSWORD_STORE_", why: whyTool}, {p: "OPENCODE_", why: whyTool},
	{p: "GROFF_", why: whyTool}, {p: "ASAN_", why: whyLibrary}, {p: "UBSAN_", why: whyLibrary}, {p: "LSAN_", why: whyLibrary},
	{p: "MSAN_", why: whyLibrary}, {p: "TSAN_", why: whyLibrary}, {p: "LLVM_", why: whyBuild}, {p: "GNUPG", why: whyTool},
}

// neverSuffixes: the shape of the name says what it is.
var neverSuffixes = []rule{
	{p: "_OPTIONS", why: whyOptions}, {p: "_OPTS", why: whyOptions}, {p: "FLAGS", why: whyOptions}, {p: "ADDOPTS", why: whyOptions},
	{p: "_ARGS", why: whyOptions}, {p: "_PRELOAD", why: whyLoader},
	{p: "_CC", why: whyBuild}, {p: "_CXX", why: whyBuild}, {p: "_LD", why: whyBuild}, {p: "_AR", why: whyBuild}, {p: "_LINKER", why: whyBuild},
	{p: "_LAUNCHER", why: whyProgram}, {p: "_COMPILER", why: whyBuild}, {p: "_TRANSPILER", why: whyBuild}, {p: "_EMULATOR", why: whyProgram},
	{p: "_PYTHON", why: whyProgram}, {p: "_INTERPRETER", why: whyProgram}, {p: "_BINARY", why: whyProgram}, {p: "_LIBRARY", why: whyLibrary},
	{p: "_PLUGIN", why: whyLibrary}, {p: "_MODULE", why: whyLibrary}, {p: "_PREFIX", why: whyPath}, {p: "_ROOT", why: whyPath}, {p: "_RUNTIME", why: whyPath},
	{p: "_SSH", why: whyProgram}, {p: "CMD", why: whyProgram}, {p: "_CFG", why: whyTool}, {p: "INPUTS", why: whyPath}, {p: "TARGETS", why: whyTool}, {p: "PROPS", why: whyTool},
	{p: "_CDNURL", why: whyPackages}, {p: "_BINARY_SITE", why: whyPackages}, {p: "_DOWNLOAD_HOST", why: whyPackages}, {p: "_HOSTED_URL", why: whyPackages},
	{p: "_REPOSITORIES", why: whyPackages},
	{p: "_ADDR", why: whyEndpoint}, {p: "_CACERT", why: whyTLS}, {p: "_SKIP_VERIFY", why: whyTLS}, {p: "_SSLMODE", why: whyTLS},
	{p: "_ASKPASS", why: whyProgram}, {p: "_EDITOR", why: whyProgram}, {p: "_PAGER", why: whyProgram}, {p: "_BROWSER", why: whyProgram}, {p: "_WRAPPER", why: whyProgram},
	{p: "_COMMAND", why: whyProgram}, {p: "_SHELL", why: whyProgram}, {p: "_RSH", why: whyProgram}, {p: "_CMD", why: whyProgram}, {p: "_PROG", why: whyProgram},
	{p: "_HELPER", why: whyProgram}, {p: "_BIN", why: whyProgram}, {p: "_PASSCOMMAND", why: whyProgram},
	{p: "_LIBRARIES", why: whyLibrary}, {p: "_LIB", why: whyLibrary}, {p: "_LIBS", why: whyLibrary}, {p: "_MODULES", why: whyLibrary}, {p: "_LAYERS", why: whyLibrary},
	{p: "_PLUGINS", why: whyLibrary}, {p: "_HOOK", why: whyProgram}, {p: "_HOOKS", why: whyProgram},
	{p: "PATH", why: whyPath}, {p: "PATHS", why: whyPath}, {p: "DIR", why: whyPath}, {p: "DIRS", why: whyPath}, {p: "HOME", why: whyPath}, {p: "LIB", why: whyLibrary},
	{p: "_FILE", why: whyPath}, {p: "_FILES", why: whyPath}, {p: "_FILENAMES", why: whyPath}, {p: "_SOCK", why: whyPath}, {p: "_SOCKET", why: whyPath},
	{p: "CONFIG", why: whyTool}, {p: "_CONF", why: whyTool}, {p: "RC", why: whyTool}, {p: "RCPATH", why: whyTool},
	{p: "_CA_BUNDLE", why: whyTLS}, {p: "_CA_CERTS", why: whyTLS}, {p: "_CA_CERT", why: whyTLS}, {p: "_CAINFO", why: whyTLS}, {p: "_CAPATH", why: whyTLS},
	{p: "SSLROOTCERT", why: whyTLS}, {p: "_PROXY", why: whyEndpoint},
}

// neverParts: anywhere in the name.
var neverParts = []rule{
	{p: "_EXECUTABLE", why: whyProgram}, {p: "_ROOTS", why: whyTLS}, {p: "_ENVIRON", why: whyRuntime}, {p: "_PROFILE", why: whyRuntime},
	{p: "_PLUGIN_PATH", why: whyLibrary}, {p: "_BASE_URL", why: whyEndpoint}, {p: "_API_BASE", why: whyEndpoint}, {p: "_ENDPOINT", why: whyEndpoint},
	{p: "MIRROR", why: whyPackages}, {p: "_INDEX_URL", why: whyPackages}, {p: "_EXTRA_INDEX", why: whyPackages}, {p: "_REPOSITORIES_", why: whyPackages},
	{p: "_SYMBOLIZER", why: whyProgram},
	{p: "_INSECURE", why: whyTLS}, {p: "_AUTHORITY_HOST", why: whyEndpoint}, {p: "_METADATA_", why: whyEndpoint}, {p: "_EMULATOR_HOST", why: whyEndpoint},
	{p: "_REPOSITORY_URL", why: whyPackages}, {p: "_SERVICE_HOST", why: whyEndpoint},
}

var neverExact = map[string]string{}

func init() {
	for _, x := range [][2]string{ // in order: the first reason a name gets is kept (the page does the same)
		{whyLoader, `NLSPATH LOCPATH HOSTALIASES LOCALDOMAIN RES_OPTIONS TZDIR`},
		{whyShell, `PATH CDPATH FPATH MANPATH INFOPATH IFS ENV SHELL SHELLOPTS ZDOTDIR INPUTRC POSIXLY_CORRECT TMOUT FCEDIT PARALLEL HOSTFILE GLOBIGNORE FIGNORE TIMEFORMAT OPTERR`},
		{whyRuntime, `CLASSPATH VIRTUAL_ENV TCLLIBPATH TCL_LIBRARY TK_LIBRARY PHPRC NODE_ENV_FILE`},
		{whyBuild, `MAKE MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS CC CXX CPP LD AR AS NM RANLIB STRIP OBJCOPY OBJDUMP FC F77 M4 YACC LEX BISON LDLIBS CROSS_COMPILE HOSTCC CONFIG_SITE LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH`},
		{whyProgram, `EDITOR VISUAL PAGER MANPAGER BROWSER MANOPT HGEDITOR CHROME_BIN CHROME_PATH FIREFOX_BIN`},
		{whyTool, `DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY CONTAINER_HOST GH_HOST GH_REPO GPG_AGENT_INFO GPG_TTY MPLBACKEND MPLCONFIGDIR PSQLRC CURL_HOME WGETRC KUBECONFIG TERRAFORM_CONFIG TF_PLUGIN_CACHE_DIR AZURE_CONFIG_DIR NETRC HGRCPATH EXINIT MYVIMRC MYGVIMRC GOOGLE_APPLICATION_CREDENTIALS GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES AWS_WEB_IDENTITY_TOKEN_FILE AZURE_FEDERATED_TOKEN_FILE AWS_PROFILE AWS_DEFAULT_PROFILE`},
		{whyTLS, `SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE REQUESTS_CA_BUNDLE AWS_CA_BUNDLE PGSSLROOTCERT`},
		{whyDesktop, `DISPLAY WAYLAND_DISPLAY XAUTHORITY`},
		{whyIdentity, `HOME PWD OLDPWD LANG LANGUAGE TMPDIR TMP TEMP USER LOGNAME`},
		{whyEndpoint, `ALL_PROXY NO_PROXY MYSQL_HOST GITLAB_HOST GL_HOST OLLAMA_HOST BUILDKIT_HOST CONTAINER_CONNECTION GITHUB_API_URL TURBO_API DOCKER_CONTENT_TRUST_SERVER AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`},
		{whyProgram, `GCC_EXEC_PREFIX LDSHARED LDCXXSHARED LINK OBJC OBJCXX CUDACXX CUDAHOSTCXX HIPCXX SWIFTC PROTOC INSTALL SED AWK GREP CC_FOR_BUILD CXX_FOR_BUILD CYPRESS_RUN_BINARY CYPRESS_INSTALL_BINARY TF_REATTACH_PROVIDERS CVS_SERVER CVSEDITOR HGMERGE USE_BAZEL_VERSION SPROMPT EXECIGNORE PLTCOLLECTS TEXMFCNF RAKULIB`},
		{whyLibrary, `NCCL_NET_PLUGIN SDL_DYNAMIC_API OCL_ICD_VENDORS CUSTOMBEFOREMICROSOFTCOMMONTARGETS CUSTOMAFTERMICROSOFTCOMMONTARGETS`},
		{whyPackages, `PUB_HOSTED_URL VCPKG_BINARY_SOURCES RENV_CONFIG_REPOS_OVERRIDE COURSIER_REPOSITORIES PLAYWRIGHT_DOWNLOAD_HOST CHROMEDRIVER_CDNURL SENTRYCLI_CDNURL SASS_BINARY_SITE`},
	} {
		for _, n := range strings.Fields(x[1]) {
			if neverExact[n] == "" {
				neverExact[n] = x[0]
			}
		}
	}
}

// CredentialShaped reports a name that looks like a credential: ending in _TOKEN, _KEY,
// _SECRET, _PASSWORD, _PASS, _PASSPHRASE, _SALT, _CREDENTIAL(S), _DSN, _USER, _USERNAME or
// _ID (also with one qualifier after the credential word, API_KEY_TEST), APP_*, a Bundler
// gem-source credential, a Cargo or Poetry token. It decides nothing: the card lists every
// other name it adds or changes apart, as a setting that can change where a command sends
// credentials or what it runs (decision 261201-011454-03). Blocked names are not shaped.
func CredentialShaped(s string) bool {
	if !Deliverable(s) {
		return false
	}
	if strings.HasPrefix(s, "APP_") || credentialQualified.MatchString(s) || BundlerHost(s) || cargoToken.MatchString(s) || poetryToken.MatchString(s) {
		return true
	}
	for _, x := range []string{"_TOKEN", "_KEY", "_SECRET", "_PASSWORD", "_PASS", "_PASSPHRASE", "_SALT", "_CREDENTIAL", "_CREDENTIALS", "_DSN", "_USER", "_USERNAME", "_ID"} {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

var credentialQualified = regexp.MustCompile(`_(TOKEN|KEY|SECRET|PASSWORD|PASS|PASSPHRASE|CREDENTIALS?)_[A-Z0-9]+$`)

// LegacyName is the rule of aqmas 0.12 and earlier (APP_* or a credential suffix, minus a
// prefix list). A 0.12 CLI refuses, after collecting, any other name, so the broker refuses
// such a CLI a set that holds one (docs/API.md "Env names").
func LegacyName(s string) bool {
	if !nameRE.MatchString(s) {
		return false
	}
	for _, p := range []string{"AQMAS_", "LD_", "DYLD_", "BASH", "ZSH", "SHEL", "PROMPT", "PS4", "GIT_", "SSH_", "GCONV_", "PYTHON", "PERL", "RUBY", "NODE_", "BUN_", "NPM_", "GO", "CARGO_", "RUST", "HIST", "XDG_", "LC_", "SSLKEYLOG", "ENV_", "JAVA_", "JDK_", "KRB5", "BUNDLE_", "VIM", "EDITOR", "TERM", "AWS_CONFIG", "AWS_SHARED"} {
		if strings.HasPrefix(s, p) {
			return false
		}
	}
	if strings.HasPrefix(s, "APP_") {
		return true
	}
	for _, x := range []string{"_TOKEN", "_KEY", "_PASSWORD", "_SECRET", "_URL", "_DSN", "_USER", "_USERNAME", "_ID"} {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// Blocked lists the names of names that are well-formed and blocked, sorted.
func Blocked(names []string) []string {
	out := []string{}
	for _, n := range names {
		if ValidName(n) && BlockReason(n) != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// Rename is one of the owner's choices on an edit: the value sent (or stored) under From
// is stored under To.
type Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Review is the owner's choices on the names an edit sends: names not stored at all, and
// names stored under another name. Both sorted (Rename by From). The zero Review keeps
// everything as sent.
type Review struct {
	Drop   []string `json:"drop"`
	Rename []Rename `json:"rename"`
}

// Outcome is what committing an edit with a Review does to the set: the key changes by
// final name, the set's names afterwards, and which of those are withheld from delivery
// because they are blocked (names the set already held, which the edit did not touch).
type Outcome struct {
	Changes  string   `json:"changes"`
	Names    []string `json:"names"`
	Withheld []string `json:"withheld"`
}

// Resolve applies the owner's review to an edit. op is import, put or unset (a proposal or
// a draft); sent are the names the edit sends; old the set's names at the base revision.
// Every kept name must end up deliverable under its final name: a blocked name has to be
// dropped or renamed. A rename may land on a name the set holds (that value is replaced;
// the changes say so) but not on another name this edit keeps. An unset takes no review.
func Resolve(op string, sent, old []string, rv Review) (Outcome, error) {
	var none Outcome
	if rv.Drop == nil {
		rv.Drop = []string{}
	}
	if rv.Rename == nil {
		rv.Rename = []Rename{}
	}
	if op == "unset" {
		if len(rv.Drop)+len(rv.Rename) > 0 {
			return none, errors.New("an unset removes a name: there is nothing to drop or rename")
		}
		if len(sent) != 1 || !slices.Contains(old, sent[0]) {
			return none, errors.New("cannot unset missing key")
		}
		names := slices.DeleteFunc(slices.Clone(old), func(n string) bool { return n == sent[0] })
		return Outcome{Changes: sent[0] + ":remove", Names: names, Withheld: Blocked(names)}, nil
	}
	if op != "import" && op != "put" {
		return none, errors.New("unknown edit operation")
	}
	for i, n := range rv.Drop {
		if !slices.Contains(sent, n) || i > 0 && rv.Drop[i-1] >= n {
			return none, errors.New("drop names the sent keys, sorted, each once")
		}
	}
	final := map[string]string{} // sent name -> stored name
	for _, n := range sent {
		if !slices.Contains(rv.Drop, n) {
			final[n] = n
		}
	}
	for i, r := range rv.Rename {
		if i > 0 && rv.Rename[i-1].From >= r.From {
			return none, errors.New("renames are sorted by the sent name, each once")
		}
		if _, kept := final[r.From]; !kept {
			return none, fmt.Errorf("%s is not a kept key of this edit", r.From)
		}
		if !ValidName(r.To) {
			return none, errors.New("a new name is capital letters, digits and underscores (at most 64, starting with a letter)")
		}
		if r.To == r.From {
			return none, fmt.Errorf("%s is renamed to itself", r.From)
		}
		if why := BlockReason(r.To); why != "" {
			return none, fmt.Errorf("%s is blocked: %s", r.To, why)
		}
		final[r.From] = r.To
	}
	stored := []string{}
	for from, to := range final {
		if why := BlockReason(to); why != "" {
			return none, fmt.Errorf("%s is blocked (%s): drop it or rename it", from, why)
		}
		if slices.Contains(stored, to) {
			return none, fmt.Errorf("two kept keys would both be stored as %s", to)
		}
		stored = append(stored, to)
	}
	if len(stored) == 0 {
		return none, errors.New("every key is dropped: discard instead")
	}
	var ops, names []string
	for _, n := range stored {
		kind := "add"
		if slices.Contains(old, n) {
			kind = "replace"
		}
		ops = append(ops, n+":"+kind)
	}
	if op == "import" {
		names = slices.Clone(stored)
		for _, n := range old {
			if !slices.Contains(stored, n) {
				ops = append(ops, n+":remove")
			}
		}
	} else {
		names = slices.Clone(old)
		for _, n := range stored {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	slices.Sort(ops)
	slices.Sort(names)
	return Outcome{Changes: strings.Join(ops, ","), Names: names, Withheld: Blocked(names)}, nil
}

// Moves returns, for each kept sent name, the name it is stored under (dropped names are
// absent). Call after Resolve succeeded.
func (rv Review) Moves(sent []string) map[string]string {
	out := map[string]string{}
	for _, n := range sent {
		if !slices.Contains(rv.Drop, n) {
			out[n] = n
		}
	}
	for _, r := range rv.Rename {
		if _, ok := out[r.From]; ok {
			out[r.From] = r.To
		}
	}
	return out
}

// RenameStored checks a rename of names a set already holds (the Vault's "Rename or drop"
// on a stored key): sorted by From, each From held, each To well-formed, not blocked, not
// held and not used twice. It returns the set's names afterwards.
func RenameStored(old []string, renames []Rename) ([]string, error) {
	if len(renames) == 0 {
		return nil, errors.New("nothing to rename")
	}
	names := slices.Clone(old)
	for i, r := range renames {
		if i > 0 && renames[i-1].From >= r.From || !slices.Contains(old, r.From) {
			return nil, errors.New("renames name the set's keys, sorted, each once")
		}
		if !ValidName(r.To) {
			return nil, errors.New("a new name is capital letters, digits and underscores (at most 64, starting with a letter)")
		}
		if why := BlockReason(r.To); why != "" {
			return nil, fmt.Errorf("%s is blocked: %s", r.To, why)
		}
		if slices.Contains(old, r.To) || slices.ContainsFunc(renames[:i], func(x Rename) bool { return x.To == r.To }) {
			return nil, fmt.Errorf("%s is taken", r.To)
		}
		names[slices.Index(names, r.From)] = r.To
	}
	slices.Sort(names)
	return names, nil
}

// NameRule says which names aqmas stores and delivers, for messages.
const NameRule = "capital letters, digits and underscores (at most 64, starting with a letter), except blocked names: those a shell, the loader, an interpreter, a package manager or another tool reads as its configuration (PATH, LD_*, BASH_ENV, GIT_*, NODE_OPTIONS, *_PATH, *_FILE, *_CONFIG, *_PROXY, ...)"
