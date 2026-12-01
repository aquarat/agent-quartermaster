// Environment names: internal/envset/names.go, rule for rule. test/vectors/envnames.json
// (generated from the Go rules) checks the two agree. A well-formed name is allowed unless
// the blocklist blocks it; this page computes that itself and never takes the broker's word
// for it (decisions 261201-*).

export const NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
export const validName = (s: string): boolean => NAME_RE.test(s);

const WHY = {
  loader: "the dynamic loader or C library reads it",
  shell: "a shell reads it",
  runtime: "an interpreter or runtime reads it as its configuration",
  build: "a compiler, build tool or toolchain reads it",
  packages: "a package manager reads it (it can change where code is installed from)",
  program: "it names a program that another program starts",
  options: "it carries options or flags a program applies",
  path: "it names a file or directory: a host-chosen location, not a credential",
  library: "it names libraries, modules or plugins a program loads",
  tls: "it changes which certificates a program trusts",
  endpoint: "it changes which server a program talks to",
  tool: "a tool reads it as its configuration",
  desktop: "the desktop session or a graphics or sound stack reads it",
  identity: "programs read it as the user's identity or environment",
  aqmas: "aqmas reads it",
} as const;

const HOST_LABEL = /^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$/;
/** A Bundler gem-source credential (BUNDLE_GEMS__EXAMPLE__COM); not Bundler's dotted settings. */
export function bundlerHost(s: string): boolean {
  if (!s.startsWith("BUNDLE_")) return false;
  const labels = s.slice(7).replaceAll("___", "-").split("__");
  if (labels.length < 2 || s === "BUNDLE_GITHUB__HTTPS" || ["MIRROR", "LOCAL", "BUILD", "GEM", "PATH", "GIT"].includes(labels[0]!)) return false;
  return labels.every((l) => HOST_LABEL.test(l)) && /^[A-Z]{2,24}$/.test(labels.at(-1)!);
}
const oneOf =
  (...names: string[]) =>
  (s: string) =>
    names.includes(s);
type Rule = [string, string, ((s: string) => boolean)?];
const NEVER_WORDS = /^(GO[A-Z0-9]*|R?PS[0-9]|R?PROMPT[0-9]*|HIST[A-Z]*|TERM[A-Z]*|[GN]?VIM[A-Z]*|RUST[A-Z]*|LESS[A-Z]*|EMACS[A-Z]*|MAIL[A-Z]*|NPM[A-Z]*|PYTHON[A-Z0-9]*|PERL[A-Z0-9]*|RUBY[A-Z]*|NODE[A-Z]*|JAVA[A-Z]*)$/;
const P = (why: string, ...ps: string[]): Rule[] => ps.map((p) => [p, why]);
const notPGSetting = (s: string) => !/^PG[A-Z0-9]*$/.test(s) || s === "PGPASSWORD" || s === "PGUSER";
const PREFIXES: Rule[] = [
  ["VAULT_", WHY.endpoint, oneOf("VAULT_TOKEN")],
  ["TWINE_", WHY.packages, oneOf("TWINE_USERNAME", "TWINE_PASSWORD")],
  ["PG", WHY.endpoint, notPGSetting],
  ...P(WHY.endpoint, "SOCKS"),
  ...P(WHY.tool, "CLAUDE_"),
  ["ANTHROPIC_", WHY.endpoint, oneOf("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")],
  ...P(WHY.build, "CMAKE", "NVCC_"),
  ...P(WHY.packages, "PDM_", "HATCH_", "PIPX_"),
  ...P(WHY.runtime, "VIRTUALENV_"),
  ...P(WHY.packages, "OPAM"),
  ...P(WHY.runtime, "OCAML", "TS_NODE_"),
  ...P(WHY.tool, "TMUX"),
  ...P(WHY.aqmas, "AQMAS_"),
  ...P(WHY.loader, "LD_", "DYLD_", "GCONV_", "GLIBC_", "MALLOC_", "RESOLV_"),
  ...P(WHY.shell, "BASH", "ZSH", "KSH_", "FISH_", "PROMPT_", "ENV_"),
  ...P(WHY.tool, "GIT_", "SSH_", "SUDO_", "SYSTEMD_", "DBUS_", "KRB5"),
  ...P(WHY.desktop, "XDG_"),
  ...P(WHY.identity, "LC_"),
  ...P(WHY.tls, "SSLKEYLOG", "OPENSSL_"),
  ...P(WHY.tool, "AWS_CONFIG", "AWS_SHARED"),
  ...P(WHY.runtime, "PYTHON", "PERL", "RUBY"),
  ["NODE_", WHY.runtime, oneOf("NODE_ENV")],
  ...P(WHY.runtime, "BUN_", "DENO_", "JAVA_", "JDK_", "DOTNET_", "CORECLR_", "COMPLUS_", "MONO_", "ERL_", "ELIXIR_"),
  ...P(WHY.build, "MIX_"),
  ["HEX_", WHY.packages, oneOf("HEX_API_KEY")],
  ...P(WHY.runtime, "LUA_", "R_", "PHP_", "JULIA_"),
  ...P(WHY.build, "GHC_"),
  ...P(WHY.packages, "NIX_"),
  ...P(WHY.build, "CGO_", "RUSTC_", "RUSTUP_", "RUST_"),
  ...P(WHY.packages, "NPM_CONFIG_", "YARN_", "PNPM_", "COREPACK_", "PIP_", "PIPENV_", "UV_"),
  ["POETRY_", WHY.packages, (s) => /^POETRY_PYPI_TOKEN_[A-Z0-9_]+$/.test(s)],
  ...P(WHY.packages, "CONDA"),
  ["BUNDLE_", WHY.packages, bundlerHost],
  ["CARGO_", WHY.packages, (s) => /^CARGO_(REGISTRY_TOKEN|REGISTRIES_[A-Z0-9_]+_TOKEN)$/.test(s)],
  ["GEM_", WHY.packages, oneOf("GEM_HOST_API_KEY")],
  ["COMPOSER", WHY.packages, oneOf("COMPOSER_AUTH")],
  ...P(WHY.packages, "NUGET_"),
  ...P(WHY.build, "MAVEN_", "GRADLE_", "SBT_"),
  ...P(WHY.runtime, "PYENV_", "RBENV_", "NVM_", "VOLTA_", "ASDF_", "MISE_"),
  ...P(WHY.packages, "HOMEBREW_"),
  ...P(WHY.build, "PKG_CONFIG", "CCACHE_", "DISTCC_"),
  ...P(WHY.desktop, "QT_", "GTK_", "GTK3_", "GIO_", "GST_", "GDK_", "VK_", "LIBGL_", "VDPAU_", "LADSPA_"),
  ...P(WHY.library, "MAGICK_"),
  ...P(WHY.tool, "TERM_", "NVIM_", "PSQL_", "TF_CLI_", "ANSIBLE_", "CLOUDSDK_", "KUBECTL_", "HELM_", "CONTAINERS_"),
  ...P(WHY.loader, "WINE"),
  ...P(WHY.library, "CUDA_", "HSA_", "OMP_", "MOZ_"),
  ...P(WHY.runtime, "ELECTRON_"),
  ...P(WHY.program, "PUPPETEER_"),
  ...P(WHY.tool, "JUPYTER_", "IPYTHON", "RCLONE_", "PASSWORD_STORE_", "OPENCODE_", "GROFF_"),
  ...P(WHY.library, "ASAN_", "UBSAN_", "LSAN_", "MSAN_", "TSAN_"),
  ...P(WHY.build, "LLVM_"),
  ...P(WHY.tool, "GNUPG"),
];
const SUFFIXES: Rule[] = [
  ...P(WHY.options, "_OPTIONS", "_OPTS", "FLAGS", "ADDOPTS", "_ARGS"),
  ...P(WHY.loader, "_PRELOAD"),
  ...P(WHY.build, "_CC", "_CXX", "_LD", "_AR", "_LINKER"),
  ...P(WHY.program, "_LAUNCHER"),
  ...P(WHY.build, "_COMPILER", "_TRANSPILER"),
  ...P(WHY.program, "_EMULATOR", "_PYTHON", "_INTERPRETER", "_BINARY"),
  ...P(WHY.library, "_LIBRARY", "_PLUGIN", "_MODULE"),
  ...P(WHY.path, "_PREFIX", "_ROOT", "_RUNTIME"),
  ...P(WHY.program, "_SSH", "CMD"),
  ...P(WHY.tool, "_CFG"),
  ...P(WHY.path, "INPUTS"),
  ...P(WHY.tool, "TARGETS", "PROPS"),
  ...P(WHY.packages, "_CDNURL", "_BINARY_SITE", "_DOWNLOAD_HOST", "_HOSTED_URL", "_REPOSITORIES"),
  ...P(WHY.endpoint, "_ADDR"),
  ...P(WHY.tls, "_CACERT", "_SKIP_VERIFY", "_SSLMODE"),
  ...P(WHY.program, "_ASKPASS", "_EDITOR", "_PAGER", "_BROWSER", "_WRAPPER", "_COMMAND", "_SHELL", "_RSH", "_CMD", "_PROG", "_HELPER", "_BIN", "_PASSCOMMAND"),
  ...P(WHY.library, "_LIBRARIES", "_LIB", "_LIBS", "_MODULES", "_LAYERS", "_PLUGINS"),
  ...P(WHY.program, "_HOOK", "_HOOKS"),
  ...P(WHY.path, "PATH", "PATHS", "DIR", "DIRS", "HOME"),
  ...P(WHY.library, "LIB"),
  ...P(WHY.path, "_FILE", "_FILES", "_FILENAMES", "_SOCK", "_SOCKET"),
  ...P(WHY.tool, "CONFIG", "_CONF", "RC", "RCPATH"),
  ...P(WHY.tls, "_CA_BUNDLE", "_CA_CERTS", "_CA_CERT", "_CAINFO", "_CAPATH", "SSLROOTCERT"),
  ...P(WHY.endpoint, "_PROXY"),
];
const PARTS: Rule[] = [
  ...P(WHY.program, "_EXECUTABLE"),
  ...P(WHY.tls, "_ROOTS"),
  ...P(WHY.runtime, "_ENVIRON", "_PROFILE"),
  ...P(WHY.library, "_PLUGIN_PATH"),
  ...P(WHY.endpoint, "_BASE_URL", "_API_BASE", "_ENDPOINT"),
  ...P(WHY.packages, "MIRROR", "_INDEX_URL", "_EXTRA_INDEX", "_REPOSITORIES_"),
  ...P(WHY.program, "_SYMBOLIZER"),
  ...P(WHY.tls, "_INSECURE"),
  ...P(WHY.endpoint, "_AUTHORITY_HOST", "_METADATA_", "_EMULATOR_HOST"),
  ...P(WHY.packages, "_REPOSITORY_URL"),
  ...P(WHY.endpoint, "_SERVICE_HOST"),
];
const EXACT = new Map<string, string>();
for (const [why, names] of [
  [WHY.loader, "NLSPATH LOCPATH HOSTALIASES LOCALDOMAIN RES_OPTIONS TZDIR"],
  [WHY.shell, "PATH CDPATH FPATH MANPATH INFOPATH IFS ENV SHELL SHELLOPTS ZDOTDIR INPUTRC POSIXLY_CORRECT TMOUT FCEDIT PARALLEL HOSTFILE GLOBIGNORE FIGNORE TIMEFORMAT OPTERR"],
  [WHY.runtime, "CLASSPATH VIRTUAL_ENV TCLLIBPATH TCL_LIBRARY TK_LIBRARY PHPRC NODE_ENV_FILE"],
  [WHY.build, "MAKE MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS CC CXX CPP LD AR AS NM RANLIB STRIP OBJCOPY OBJDUMP FC F77 M4 YACC LEX BISON LDLIBS CROSS_COMPILE HOSTCC CONFIG_SITE LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH"],
  [WHY.program, "EDITOR VISUAL PAGER MANPAGER BROWSER MANOPT HGEDITOR CHROME_BIN CHROME_PATH FIREFOX_BIN"],
  [WHY.tool, "DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY CONTAINER_HOST GH_HOST GH_REPO GPG_AGENT_INFO GPG_TTY MPLBACKEND MPLCONFIGDIR PSQLRC CURL_HOME WGETRC KUBECONFIG TERRAFORM_CONFIG TF_PLUGIN_CACHE_DIR AZURE_CONFIG_DIR NETRC HGRCPATH EXINIT MYVIMRC MYGVIMRC GOOGLE_APPLICATION_CREDENTIALS GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES AWS_WEB_IDENTITY_TOKEN_FILE AZURE_FEDERATED_TOKEN_FILE AWS_PROFILE AWS_DEFAULT_PROFILE"],
  [WHY.tls, "SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE REQUESTS_CA_BUNDLE AWS_CA_BUNDLE PGSSLROOTCERT"],
  [WHY.desktop, "DISPLAY WAYLAND_DISPLAY XAUTHORITY"],
  [WHY.identity, "HOME PWD OLDPWD LANG LANGUAGE TMPDIR TMP TEMP USER LOGNAME"],
  [WHY.endpoint, "ALL_PROXY NO_PROXY MYSQL_HOST GITLAB_HOST GL_HOST OLLAMA_HOST BUILDKIT_HOST CONTAINER_CONNECTION GITHUB_API_URL TURBO_API DOCKER_CONTENT_TRUST_SERVER AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"],
  [WHY.program, "GCC_EXEC_PREFIX LDSHARED LDCXXSHARED LINK OBJC OBJCXX CUDACXX CUDAHOSTCXX HIPCXX SWIFTC PROTOC INSTALL SED AWK GREP CC_FOR_BUILD CXX_FOR_BUILD CYPRESS_RUN_BINARY CYPRESS_INSTALL_BINARY TF_REATTACH_PROVIDERS CVS_SERVER CVSEDITOR HGMERGE USE_BAZEL_VERSION SPROMPT EXECIGNORE PLTCOLLECTS TEXMFCNF RAKULIB"],
  [WHY.library, "NCCL_NET_PLUGIN SDL_DYNAMIC_API OCL_ICD_VENDORS CUSTOMBEFOREMICROSOFTCOMMONTARGETS CUSTOMAFTERMICROSOFTCOMMONTARGETS"],
  [WHY.packages, "PUB_HOSTED_URL VCPKG_BINARY_SOURCES RENV_CONFIG_REPOS_OVERRIDE COURSIER_REPOSITORIES PLAYWRIGHT_DOWNLOAD_HOST CHROMEDRIVER_CDNURL SENTRYCLI_CDNURL SASS_BINARY_SITE"],
] as const)
  for (const n of names.split(" ")) if (!EXACT.has(n)) EXACT.set(n, why);

/** envset.BlockReason: why a well-formed name is blocked ("" when it is not). */
export function blockReason(s: string): string {
  const exact = EXACT.get(s);
  if (exact) return exact;
  if (NEVER_WORDS.test(s)) return "a tool reads it as one of its own settings";
  for (const [p, why, except] of PREFIXES) if (s.startsWith(p) && !except?.(s)) return why;
  for (const [p, why] of SUFFIXES) if (s.endsWith(p)) return why;
  for (const [p, why] of PARTS) if (s.includes(p)) return why;
  return "";
}
/** envset.CredentialShaped: allowed and shaped like a credential (…_TOKEN, …_KEY, …_SECRET,
 * …_PASSWORD, APP_…, a Bundler gem-source credential, …). It decides nothing; the card lists
 * every other name apart, as a setting the host chose (decision 261201-011454-03). */
export function credentialShaped(s: string): boolean {
  if (!deliverable(s)) return false;
  if (s.startsWith("APP_") || /_(TOKEN|KEY|SECRET|PASSWORD|PASS|PASSPHRASE|CREDENTIALS?)_[A-Z0-9]+$/.test(s) || bundlerHost(s) || /^CARGO_(REGISTRY_TOKEN|REGISTRIES_[A-Z0-9_]+_TOKEN)$/.test(s) || /^POETRY_PYPI_TOKEN_[A-Z0-9_]+$/.test(s)) return true;
  return ["_TOKEN", "_KEY", "_SECRET", "_PASSWORD", "_PASS", "_PASSPHRASE", "_SALT", "_CREDENTIAL", "_CREDENTIALS", "_DSN", "_USER", "_USERNAME", "_ID"].some((x) => s.endsWith(x));
}
/** envset.Deliverable: well-formed and not blocked. */
export const deliverable = (s: string): boolean => validName(s) && blockReason(s) === "";
/** envset.Blocked: the well-formed blocked names among names, sorted, each once. */
export const blockedNames = (names: string[]): string[] => [...new Set(names.filter((n) => validName(n) && blockReason(n) !== ""))].sort();

const LEGACY_PREFIX = ["AQMAS_", "LD_", "DYLD_", "BASH", "ZSH", "SHEL", "PROMPT", "PS4", "GIT_", "SSH_", "GCONV_", "PYTHON", "PERL", "RUBY", "NODE_", "BUN_", "NPM_", "GO", "CARGO_", "RUST", "HIST", "XDG_", "LC_", "SSLKEYLOG", "ENV_", "JAVA_", "JDK_", "KRB5", "BUNDLE_", "VIM", "EDITOR", "TERM", "AWS_CONFIG", "AWS_SHARED"];
/** envset.LegacyName: the rule of aqmas 0.12. */
export function legacyName(s: string): boolean {
  if (!validName(s) || LEGACY_PREFIX.some((p) => s.startsWith(p))) return false;
  return s.startsWith("APP_") || ["_TOKEN", "_KEY", "_PASSWORD", "_SECRET", "_URL", "_DSN", "_USER", "_USERNAME", "_ID"].some((x) => s.endsWith(x));
}

/** The owner's choices on the names an edit sends: dropped, and stored under another name.
 * `rename` holds [from, to] pairs sorted by from, as the signed text has them. */
export interface NameReview {
  drop: string[];
  rename: [string, string][];
}
export interface Outcome {
  changes: string;
  names: string[];
  withheld: string[];
}
const sortStr = (a: string[]) => [...a].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));

/** envset.Resolve: what committing an edit with the owner's review does to the set, or why
 * it cannot be committed. */
export function resolveReview(op: string, sent: string[], old: string[], rv: NameReview): Outcome {
  if (op === "unset") {
    if (rv.drop.length + rv.rename.length) throw Error("an unset removes a name: there is nothing to drop or rename");
    if (sent.length !== 1 || !old.includes(sent[0]!)) throw Error("cannot unset missing key");
    const names = old.filter((n) => n !== sent[0]);
    return { changes: sent[0] + ":remove", names, withheld: blockedNames(names) };
  }
  if (op !== "import" && op !== "put") throw Error("unknown edit operation");
  rv.drop.forEach((n, i) => {
    if (!sent.includes(n) || (i > 0 && rv.drop[i - 1]! >= n)) throw Error("drop names the sent keys, sorted, each once");
  });
  const final = new Map<string, string>();
  for (const n of sent) if (!rv.drop.includes(n)) final.set(n, n);
  rv.rename.forEach(([from, to], i) => {
    if (i > 0 && rv.rename[i - 1]![0] >= from) throw Error("renames are sorted by the sent name, each once");
    if (!final.has(from)) throw Error(`${from} is not a kept key of this edit`);
    if (!validName(to)) throw Error("a new name is capital letters, digits and underscores (at most 64, starting with a letter)");
    if (to === from) throw Error(`${from} is renamed to itself`);
    const why = blockReason(to);
    if (why) throw Error(`${to} is blocked: ${why}`);
    final.set(from, to);
  });
  const stored: string[] = [];
  for (const [from, to] of final) {
    const why = blockReason(to);
    if (why) throw Error(`${from} is blocked (${why}): drop it or rename it`);
    if (stored.includes(to)) throw Error(`two kept keys would both be stored as ${to}`);
    stored.push(to);
  }
  if (!stored.length) throw Error("every key is dropped: discard instead");
  const ops = stored.map((n) => n + (old.includes(n) ? ":replace" : ":add"));
  let names: string[];
  if (op === "import") {
    names = [...stored];
    for (const n of old) if (!stored.includes(n)) ops.push(n + ":remove");
  } else names = [...old, ...stored.filter((n) => !old.includes(n))];
  names = sortStr(names);
  return { changes: sortStr(ops).join(","), names, withheld: blockedNames(names) };
}

/** envset.RenameStored: the set's names after renaming stored keys, or why not. */
export function renameStored(old: string[], renames: [string, string][]): string[] {
  if (!renames.length) throw Error("nothing to rename");
  const names = [...old];
  renames.forEach(([from, to], i) => {
    if ((i > 0 && renames[i - 1]![0] >= from) || !old.includes(from)) throw Error("renames name the set's keys, sorted, each once");
    if (!validName(to)) throw Error("a new name is capital letters, digits and underscores (at most 64, starting with a letter)");
    const why = blockReason(to);
    if (why) throw Error(`${to} is blocked: ${why}`);
    if (old.includes(to) || renames.slice(0, i).some((x) => x[1] === to)) throw Error(`${to} is taken`);
    names[names.indexOf(from)] = to;
  });
  return sortStr(names);
}
