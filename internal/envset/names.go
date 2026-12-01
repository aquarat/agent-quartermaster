package envset

import (
	"regexp"
	"slices"
	"strings"
)

// Environment names (docs/API.md "Env names"; decisions 261130-233028-01 to -04).
// Every name is in exactly one class:
//
//   - NameDefault: stored and delivered with no more than the usual tap: names shaped
//     like a credential, and every name aqmas 0.12 accepted (so no stored set breaks).
//   - NameApprovable: any other well-formed name that is not in the never list. It is
//     stored only by an edit whose approval card lists it as outside the default names
//     (Proposal.OutsideDefaults, Draft.OutsideDefaults, the Vault form's
//     outside_defaults); once committed it is one of the set's names, so the set's
//     revisions are its allow-list and adding another name always takes a new tap.
//   - NameNever: names that change how a program runs (the dynamic loader, shells,
//     interpreters, toolchains, package managers, editors and pagers, TLS trust and
//     proxies, aqmas itself). These are refused outright, never approvable: aqmas run
//     puts the values into a command's environment, where such a name executes code.
type NameClass int

const (
	NameNever NameClass = iota
	NameApprovable
	NameDefault
)

func (c NameClass) String() string {
	switch c {
	case NameDefault:
		return "allowed by default"
	case NameApprovable:
		return "needs the owner's approval"
	}
	return "never allowed"
}

// ClassifyName says which class a name is in.
func ClassifyName(s string) NameClass {
	switch {
	case !nameRE.MatchString(s):
		return NameNever
	case LegacyName(s), bundlerHost(s), toolCredential(s):
		return NameDefault
	case neverName(s):
		return NameNever
	case credentialName(s):
		return NameDefault
	}
	return NameApprovable
}

// Deliverable reports whether aqmas may store and deliver the name at all (default or
// approvable). It is what Validate checks: a set's names were approved when its revision
// was committed.
func Deliverable(s string) bool { return ClassifyName(s) != NameNever }

// DefaultName reports whether the name is allowed without the owner allowing it for a set.
func DefaultName(s string) bool { return ClassifyName(s) == NameDefault }

// legacyPrefixes and legacySuffixes are aqmas 0.12's SafeName, kept as LegacyName.
var legacyPrefixes = []string{"AQMAS_", "LD_", "DYLD_", "BASH", "ZSH", "SHEL", "PROMPT", "PS4", "GIT_", "SSH_", "GCONV_", "PYTHON", "PERL", "RUBY", "NODE_", "BUN_", "NPM_", "GO", "CARGO_", "RUST", "HIST", "XDG_", "LC_", "SSLKEYLOG", "ENV_", "JAVA_", "JDK_", "KRB5", "BUNDLE_", "VIM", "EDITOR", "TERM", "AWS_CONFIG", "AWS_SHARED"}
var legacySuffixes = []string{"_TOKEN", "_KEY", "_PASSWORD", "_SECRET", "_URL", "_DSN", "_USER", "_USERNAME", "_ID"}

// LegacyName is the rule of aqmas 0.12 and earlier: APP_* or a credential suffix, minus a
// prefix list. Every such name is still allowed by default. The broker uses it to keep an
// older CLI, which refuses every other name after collecting the values, from asking for a
// set it could not deliver.
func LegacyName(s string) bool {
	if !nameRE.MatchString(s) {
		return false
	}
	for _, p := range legacyPrefixes {
		if strings.HasPrefix(s, p) {
			return false
		}
	}
	if strings.HasPrefix(s, "APP_") {
		return true
	}
	for _, x := range legacySuffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// credentialSuffixes: a name ending in one of these is allowed by default.
var credentialSuffixes = []string{"_TOKEN", "_KEY", "_PASSWORD", "_SECRET", "_URL", "_DSN", "_USER", "_USERNAME", "_ID", "_SALT", "_PASS", "_PASSPHRASE", "_CREDENTIAL", "_CREDENTIALS"}

// credentialQualified: a credential word followed by one qualifier, as in
// CLOUDINARY_API_KEY_TEST or ACME_CLIENT_SECRET_12345 (an account or portal ID).
var credentialQualified = regexp.MustCompile(`_(TOKEN|KEY|SECRET|PASSWORD|PASS|PASSPHRASE|CREDENTIALS?)_[A-Z0-9]+$`)

func credentialName(s string) bool {
	if strings.HasPrefix(s, "APP_") || credentialQualified.MatchString(s) {
		return true
	}
	for _, x := range credentialSuffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// toolCredential: credentials a tool reads from its own namespace, which is otherwise in
// the never list: a Cargo registry token, a Poetry PyPI token.
var toolCredentialRE = regexp.MustCompile(`^(CARGO_REGISTRY_TOKEN|CARGO_REGISTRIES_[A-Z0-9_]+_TOKEN|POETRY_PYPI_TOKEN_[A-Z0-9_]+)$`)

func toolCredential(s string) bool { return toolCredentialRE.MatchString(s) }

// bundlerHost reports a Bundler gem-source credential: BUNDLE_ and a host name in
// Bundler's spelling ("." as "__", "-" as "___"), such as BUNDLE_GEMS__EXAMPLE__COM. Every
// other BUNDLE_ name is Bundler configuration and never allowed, notably the dotted
// settings that look the same: mirror.* (where gems are fetched from), local.* (a local
// checkout used instead of a gem) and build.* (options passed to a gem's native build).
func bundlerHost(s string) bool {
	host, ok := strings.CutPrefix(s, "BUNDLE_")
	if !ok {
		return false
	}
	labels := strings.Split(strings.ReplaceAll(host, "___", "-"), "__")
	if len(labels) < 2 || slices.Contains([]string{"MIRROR", "LOCAL", "BUILD"}, labels[0]) {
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
	hostLabel = regexp.MustCompile(`^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$`)
	tld       = regexp.MustCompile(`^[A-Z]{2,24}$`)
)

// neverPrefixes are whole namespaces a loader, shell, interpreter, toolchain, package
// manager or system tool reads as its own configuration.
var neverPrefixes = []string{
	"AQMAS_",                                      // aqmas itself
	"LD_", "DYLD_", "GCONV_", "GLIBC_", "MALLOC_", // the dynamic loader and C library
	"BASH", "ZSH", "KSH_", "PROMPT_", "ENV_", // shells (BASH_ENV, BASH_FUNC_*, ZSH_*)
	"GIT_", "SSH_", "SUDO_", "SYSTEMD_", "DBUS_", "KRB5", "GH_", // tools that run other programs
	"XDG_", "LC_", "SSLKEYLOG", "OPENSSL_", "AWS_CONFIG", "AWS_SHARED",
	"PYTHON", "PERL", "RUBY", "NODE_", "BUN_", "DENO_", "JAVA_", "JDK_", "DOTNET_", "CORECLR_", "COMPLUS_", "MONO_",
	"ERL_", "ELIXIR_", "MIX_", "LUA_", "R_", "PHP_", "JULIA_", "GHC_", "NIX_", "CGO_", "RUSTC_", "RUSTUP_", "RUST_",
	"NPM_CONFIG_", "YARN_", "PNPM_", "COREPACK_", "PIP_", "PIPENV_", "UV_", "POETRY_", "CONDA_", "BUNDLE_", "CARGO_",
	"MAVEN_", "GRADLE_", "SBT_", "PYENV_", "RBENV_", "NVM_", "VOLTA_", "ASDF_", "MISE_", "HOMEBREW_",
	"PKG_CONFIG", "CCACHE_", "DISTCC_", "QT_", "GTK_", "GIO_", "GST_", "TERM_", "NVIM_", "PSQL_",
	"TF_CLI_", "ANSIBLE_", "CLOUDSDK_", "KUBECTL_", "HELM_",
}

// neverSuffixes: a command, a wrapper, an interpreter's options, a proxy, flags for a
// compiler or linker.
var neverSuffixes = []string{"_OPTIONS", "_OPTS", "_ASKPASS", "_EDITOR", "_PAGER", "_BROWSER", "_WRAPPER", "_COMMAND", "_SHELL", "_PROXY", "_PRELOAD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"}

// neverWords: a tool's own word followed by more capitals and no underscore, the way
// those tools name their settings (GOPATH, GOFLAGS, HISTFILE, TERMINFO, VIMINIT,
// RUSTFLAGS, LESSOPEN, PS1, PROMPT). A vendor's credential such as GOOGLE_API_KEY has an
// underscore after the word and is not one of them.
var neverWords = regexp.MustCompile(`^(GO[A-Z0-9]*|R?PS[0-9]|R?PROMPT[0-9]*|HIST[A-Z]*|TERM[A-Z]*|[GN]?VIM[A-Z]*|RUST[A-Z]*|LESS[A-Z]*|EMACS[A-Z]*)$`)

var neverExact = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`
		PATH CDPATH FPATH MANPATH INFOPATH CLASSPATH LIBRARY_PATH CPATH C_INCLUDE_PATH
		CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH NLSPATH LOCPATH HOSTALIASES LOCALDOMAIN
		RESOLV_HOST_CONF TZDIR TERMINFO_DIRS IFS ENV HOME PWD OLDPWD SHELL SHELLOPTS ZDOTDIR INPUTRC
		EDITOR VISUAL PAGER MANPAGER BROWSER POSIXLY_CORRECT LANG LANGUAGE TMPDIR TMP TEMP
		DISPLAY WAYLAND_DISPLAY XAUTHORITY MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS
		CC CXX CPP LD AR AS NM RANLIB STRIP OBJCOPY OBJDUMP FC F77 LDLIBS CROSS_COMPILE HOSTCC
		PSQLRC CURL_HOME WGETRC KUBECONFIG DOCKER_CONFIG DOCKER_HOST DOCKER_CONTEXT
		DOCKER_CERT_PATH DOCKER_TLS_VERIFY TERRAFORM_CONFIG TF_PLUGIN_CACHE_DIR AZURE_CONFIG_DIR
		GNUPGHOME GPG_AGENT_INFO GEMRC GEM_HOME GEM_PATH GEM_SPEC_CACHE PHPRC TCLLIBPATH
		TCL_LIBRARY TK_LIBRARY MYVIMRC MYGVIMRC EXINIT VIRTUAL_ENV SSL_CERT_FILE SSL_CERT_DIR
		CURL_CA_BUNDLE REQUESTS_CA_BUNDLE GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES HEX_MIRROR`) {
		neverExact[n] = true
	}
}

// neverName reports a name in the never list. NODE_ENV is the one exception in a never
// namespace: Node reads it only as the application's mode, so it is approvable.
func neverName(s string) bool {
	if neverExact[s] || neverWords.MatchString(s) {
		return true
	}
	if s == "NODE_ENV" {
		return false
	}
	for _, p := range neverPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	for _, x := range neverSuffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// OutsideDefaults lists the names an edit adds that are outside the default names and not
// in the set already (old: its names now), sorted and never nil. Committing the edit
// allows them for the set, so the approval card lists them and the signed record carries
// them. An unset adds nothing.
func (e Edit) OutsideDefaults(old []string) []string {
	out := []string{}
	if e.Op == "unset" {
		return out
	}
	for _, x := range e.Entries {
		if ClassifyName(x.Name) == NameApprovable && !slices.Contains(old, x.Name) && !slices.Contains(out, x.Name) {
			out = append(out, x.Name)
		}
	}
	slices.Sort(out)
	return out
}

// NameRule says which names aqmas stores and delivers, for messages.
const NameRule = "capital letters, digits and underscores (at most 64, starting with a letter). Allowed by default: APP_* and names ending in _TOKEN, _KEY, _SECRET, _PASSWORD, _PASS, _PASSPHRASE, _SALT, _CREDENTIAL(S), _URL, _DSN, _USER, _USERNAME or _ID (also with one qualifier after the credential word, such as API_KEY_TEST), and Bundler gem-source credentials (BUNDLE_GEMS__EXAMPLE__COM). Any other name is stored once the owner allows it for the set on the approval card. Never: a name a shell, loader, interpreter or tool reads as configuration (PATH, LD_*, BASH_ENV, GIT_*, NODE_OPTIONS, ...)"

// NeverRule is the reason a never-allowed name is refused.
const NeverRule = "aqmas never stores or delivers this name: a shell, the loader, an interpreter or a tool reads it as configuration, so it could change what a command runs"
