// The vocabulary of Forgejo grants (docs/FORGEJO.md §2), mirroring internal/fjaccess rule for
// rule: the two levels, the capabilities and whether each is high risk (titles identical to
// Go's), how repository names and patterns are written, bounds (GitHub's plus `issues`), when
// one access lies within another, and the form of an issue filed with its exact text. No DOM,
// no I/O.
//
// Calls act as the item's bot account (a Forgejo user made a collaborator on the repositories
// agents may use), never as the owner; what the bot cannot reach on Forgejo no grant reaches.

export const LEVEL_READ = "read";
export const LEVEL_WRITE = "write";
/** In order: each includes the one before. */
export const LEVELS = [LEVEL_READ, LEVEL_WRITE] as const;
/** An unknown level is -1. */
export const levelRank = (l: string): number => (LEVELS as readonly string[]).indexOf(l);

export interface Capability {
  name: string;
  title: string;
  high_risk: boolean;
}

/** The catalogue, in the order cards list them (internal/fjaccess.Capabilities). */
export const CAPABILITIES: readonly Capability[] = [
  { name: "account", title: "the bot's account-wide lists and searches: its repositories with their metadata, organisations and teams, notifications, activity feeds, packages by name, issue, repository and user search. Not limited to the granted repositories: they return issues, pull requests, comments and commit messages of every repository the bot can read, but no files. At write: mark notifications read, star, follow", high_risk: false },
  { name: "forks", title: "fork the granted repositories into the bot's account or an organisation", high_risk: false },
  { name: "approve", title: "approve pull requests as the bot", high_risk: true },
  { name: "actions", title: "dispatch, re-run and cancel workflows; delete runs and artifacts", high_risk: true },
  { name: "workflows", title: "change workflow files (.forgejo/workflows, .gitea/workflows, .github/workflows) through the API", high_risk: true },
  { name: "secrets", title: "read and change Actions secrets and variables", high_risk: true },
  { name: "admin", title: "repository settings, collaborators, webhooks, deploy keys (they outlive this grant), branch and tag protection, mirrors, runners", high_risk: true },
  { name: "delete", title: "delete, transfer or rename repositories", high_risk: true },
  { name: "create", title: "create repositories (named in the grant), also from templates and by migration", high_risk: true },
  { name: "org", title: "organisation administration: settings, members, teams, organisation secrets, variables, webhooks and runners", high_risk: true },
  { name: "packages", title: "delete packages and link them to repositories", high_risk: true },
  { name: "user", title: "the bot account's own profile, settings, emails, keys, tokens and applications", high_risk: true },
  { name: "registry", title: "the container registry of the owners named in the grant: pull images (read), push them (write)", high_risk: false },
];

export function lookupCap(name: string): Capability | undefined {
  return CAPABILITIES.find((c) => c.name === name);
}
export const capNames = (): string[] => CAPABILITIES.map((c) => c.name);
export const isHighRisk = (name: string): boolean => lookupCap(name)?.high_risk === true;

// Limits (docs/FORGEJO.md §2.5, §2.6).
export const HIGH_RISK_MAX_SECONDS = 3600;
export const MAX_TTL_SECONDS = 8 * 3600;
export const MIN_TTL_SECONDS = 60;
export const DEFAULT_TTL_SECONDS = 3600;
export const MAX_REPOSITORIES = 100;
export const DEFAULT_MAX_REPOS = 10;
export const MAX_PATTERNS = 100;
/** The most a bounds limit can be ([ttl] rule_max_hours at its highest); the page offers no more than the broker's ceiling, which the broker checks. */
export const MAX_STANDING_SECONDS = 720 * 3600;
export const MAX_ISSUE_TITLE = 255; // characters
export const MAX_ISSUE_BODY = 65536; // bytes, footer included
export const MAX_ISSUE_LABELS = 10;

const OWNER_RE = /^[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?$/;
const REPO_RE = /^[a-z0-9._-]{1,100}$/;

/** A lower-case Forgejo user or organisation name. */
export function validOwner(s: string): boolean {
  return OWNER_RE.test(s) && !s.includes("..") && !s.includes("--") && !s.includes("__");
}

function cut(s: string): [string, string, boolean] {
  const i = s.indexOf("/");
  return i < 0 ? [s, "", false] : [s.slice(0, i), s.slice(i + 1), true];
}

/** An exact lower-case `owner/name`. */
export function validName(s: string): boolean {
  const [o, n, ok] = cut(s);
  if (!ok || !validOwner(o) || !REPO_RE.test(n)) return false;
  return n !== "." && n !== ".." && !n.endsWith(".git") && !n.endsWith(".wiki");
}

/** An exact name, `owner/*` or `*\/*`. */
export function validPattern(s: string): boolean {
  if (s === "*/*") return true;
  const [o, n, ok] = cut(s);
  if (ok && n === "*") return validOwner(o);
  return validName(s);
}

export const isWildcard = (s: string): boolean => s.endsWith("/*");

/** Lower-cases a name or pattern and strips one trailing ".git". */
export function normalise(s: string): string {
  const t = s.trim().toLowerCase();
  return t.endsWith(".git") ? t.slice(0, -4) : t;
}

/** Whether pattern covers the exact name. */
export function match(pattern: string, name: string): boolean {
  if (pattern === "*/*") return true;
  const [po, pn] = cut(pattern);
  const [no, nn] = cut(name);
  return po === no && (pn === "*" || pn === nn);
}

/** Whether pattern a covers everything pattern b covers. */
export function patternCovers(a: string, b: string): boolean {
  if (a === "*/*") return true;
  if (b === "*/*") return false;
  if (isWildcard(b)) return a === b;
  return match(a, b);
}

/** Sorted (bytewise, as Go), de-duplicated copy. */
export function sortedSet(list: readonly string[]): string[] {
  return [...new Set(list)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
const sameList = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

export interface Access {
  repositories: string[];
  level: string;
  caps: string[];
  /** Owners whose container registry the grant reaches (with the registry capability). */
  registry?: string[];
}

export const accessHighRisk = (a: { caps: readonly string[] }): boolean => a.caps.some(isHighRisk);

/** The form of an access (fjaccess.Access.Validate); the message is the refusal. */
export function accessProblem(a: Access, wildcards: boolean): string | null {
  if (levelRank(a.level) < 0) return `unknown level "${a.level}" (read or write)`;
  if (!sameList(a.repositories, sortedSet(a.repositories)) || !sameList(a.caps, sortedSet(a.caps))) return "repositories and capabilities must be sorted and distinct";
  for (const r of a.repositories) {
    if (r === "*/*") return "*/* is a bound, not something a request can name";
    if (isWildcard(r) && !wildcards) return `${r}: this item does not allow wildcards in requests`;
    if (!validPattern(r)) return `"${r}" is not a repository name (owner/name, lower case)`;
  }
  for (const c of a.caps) if (!lookupCap(c)) return `unknown capability "${c}"`;
  if (!a.repositories.length && !a.caps.length) return "name at least one repository or capability";
  return registryProblem(a);
}

/** The registry owners (Access.registryValid): valid, sorted, distinct, present exactly when
 * the access has the registry capability. */
export function registryProblem(a: Access): string | null {
  const reg = a.registry ?? [];
  if (reg.length && !sameList(reg, sortedSet(reg))) return "registry owners must be sorted and distinct";
  if (reg.length > MAX_REPOSITORIES) return `at most ${MAX_REPOSITORIES} registry owners`;
  for (const o of reg) if (!validOwner(o)) return `"${o}" is not an owner name (lower case)`;
  const has = a.caps.includes("registry");
  if (has && !reg.length) return "the registry capability names the owners whose registry it reaches";
  if (!has && reg.length) return "registry owners come with the registry capability";
  return null;
}

/** Whether a asks for no more than b allows. */
export function within(a: Access, b: Access): boolean {
  if (levelRank(a.level) < 0 || levelRank(a.level) > levelRank(b.level)) return false;
  if (!a.repositories.every((r) => b.repositories.some((p) => patternCovers(p, r)))) return false;
  if (!(a.registry ?? []).every((o) => (b.registry ?? []).includes(o))) return false;
  return a.caps.every((c) => b.caps.includes(c));
}

/** An item's signed ceiling on what hosts may ask for. Key names are the wire's. Issues filed
 * with their exact text go to the same repositories. */
export interface Bounds {
  repositories: string[];
  levels: string[];
  caps: string[];
  wildcards: boolean;
  max_repositories: number;
  default_ttl_seconds: number;
  max_ttl_seconds: number;
  standing_cap_seconds: number;
  /** May hosts ask to file issues with their exact text (§2.6). */
  issues: boolean;
  /** Where the bastion reaches the container registry (https://HOST[:PORT], §6); absent or
   * empty: the Forgejo address's host. Signed: the bot's token is sent there. */
  registry_url?: string;
}

const REGISTRY_URL_RE = /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]+\])(?::([1-9][0-9]{0,4}))?$/;

/** fjaccess.ValidRegistryURL: https://HOST[:PORT] in lower case, no path, user, query or fragment. */
export function validRegistryURL(s: string): boolean {
  const m = REGISTRY_URL_RE.exec(s);
  return !!m && s.length <= 300 && (m[2] === undefined || Number(m[2]) <= 65535);
}

/** A new item's bounds (fjaccess.DefaultBounds): whatever the bot can reach, both levels, every
 * capability, no wildcards in requests, no "don't ask again", issues on. */
export function defaultBounds(): Bounds {
  return {
    repositories: ["*/*"],
    levels: [...LEVELS],
    caps: sortedSet(capNames()),
    wildcards: false,
    max_repositories: DEFAULT_MAX_REPOS,
    default_ttl_seconds: DEFAULT_TTL_SECONDS,
    max_ttl_seconds: DEFAULT_TTL_SECONDS,
    standing_cap_seconds: 0,
    issues: true,
  };
}

const int = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n);

/** fjaccess.Bounds.Validate. */
export function boundsProblem(b: Bounds): string | null {
  if (!Array.isArray(b.repositories) || !b.repositories.length || b.repositories.length > MAX_PATTERNS || !sameList(b.repositories, sortedSet(b.repositories))) return `1 to ${MAX_PATTERNS} repository patterns, sorted and distinct`;
  for (const r of b.repositories) if (!validPattern(r)) return `"${r}" is not a pattern (owner/name, owner/*, */*)`;
  if (!Array.isArray(b.levels) || !b.levels.length || b.levels.length > LEVELS.length || !sameList(b.levels, LEVELS.slice(0, b.levels.length))) return "levels are read, or read and write";
  if (!Array.isArray(b.caps) || !sameList(b.caps, sortedSet(b.caps))) return "capabilities must be sorted and distinct";
  for (const c of b.caps) if (!lookupCap(c)) return `unknown capability "${c}"`;
  if (typeof b.wildcards !== "boolean") return "wildcards is true or false";
  if (typeof b.issues !== "boolean") return "issues is true or false";
  if (!int(b.max_repositories) || b.max_repositories < 1 || b.max_repositories > MAX_REPOSITORIES) return `max_repositories is 1 to ${MAX_REPOSITORIES}`;
  if (!int(b.max_ttl_seconds) || b.max_ttl_seconds < MIN_TTL_SECONDS || b.max_ttl_seconds > MAX_TTL_SECONDS || b.max_ttl_seconds % 60 !== 0) return "max_ttl_seconds is 60 to 28800, in whole minutes";
  if (!int(b.default_ttl_seconds) || b.default_ttl_seconds < MIN_TTL_SECONDS || b.default_ttl_seconds > b.max_ttl_seconds || b.default_ttl_seconds % 60 !== 0) return "default_ttl_seconds is 60 to max_ttl_seconds, in whole minutes";
  if (!int(b.standing_cap_seconds) || b.standing_cap_seconds < 0 || b.standing_cap_seconds > MAX_STANDING_SECONDS || b.standing_cap_seconds % 60 !== 0) return "standing_cap_seconds is 0 to 2592000, in whole minutes";
  if (b.registry_url !== undefined && (typeof b.registry_url !== "string" || (b.registry_url !== "" && !validRegistryURL(b.registry_url)))) return "registry_url is https://HOST or https://HOST:PORT, lower case, without a path";
  return null;
}

/** fjaccess.Bounds.Covers: the bounds' patterns cover a repository name or pattern. */
export const boundsCover = (b: Bounds, r: string): boolean => b.repositories.some((p) => patternCovers(p, r));

/** fjaccess.Bounds.Admits: a request's access against the bounds (null = admitted). */
export function admitsProblem(b: Bounds, a: Access): string | null {
  const p = accessProblem(a, b.wildcards);
  if (p) return p;
  if (!b.levels.includes(a.level)) return `this item does not offer level ${a.level}`;
  if (a.repositories.length > b.max_repositories) return `at most ${b.max_repositories} repositories a request`;
  for (const r of a.repositories) if (!boundsCover(b, r)) return `${r} is not among the repositories this item allows`;
  for (const c of a.caps) if (!b.caps.includes(c)) return `this item does not offer the capability ${c}`;
  for (const o of a.registry ?? []) if (!boundsCover(b, o + "/*")) return `the registry of ${o} is not among what this item allows (its repositories would need ${o}/* or */*)`;
  return null;
}

/** The bounds as they are signed: exactly these keys (the canonical encoder sorts them), and
 * registry_url only when set (Go's omitempty). */
export function boundsRecord(b: Bounds): Bounds {
  const out: Bounds = { repositories: [...b.repositories], levels: [...b.levels], caps: [...b.caps], wildcards: b.wildcards, max_repositories: b.max_repositories, default_ttl_seconds: b.default_ttl_seconds, max_ttl_seconds: b.max_ttl_seconds, standing_cap_seconds: b.standing_cap_seconds, issues: b.issues };
  if (b.registry_url) out.registry_url = b.registry_url;
  return out;
}

// ---- issues filed with their exact text (§2.6) ----

/** What the card shows and the passkey signs (the body with the broker's footer). */
export interface Issue {
  repository: string;
  title: string;
  body: string;
  labels: string[];
}

const utf8 = new TextEncoder();
/** Valid text without control characters other than newline and tab (and, when `multiline` is
 * false, without either), bidirectional controls, or the line and paragraph separators. */
function textOK(s: string, multiline: boolean): boolean {
  // No lone surrogates: the string has exactly one UTF-8 encoding (Go: utf8.ValidString).
  try {
    encodeURIComponent(s);
  } catch {
    return false;
  }
  for (const ch of s) {
    if (multiline && (ch === "\n" || ch === "\t")) continue;
    if (/[\p{Cc}\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\u2028\u2029]/u.test(ch)) return false;
  }
  return true;
}

/** fjaccess.Issue.Validate: the form of an issue (the body checked with its footer). */
export function issueProblem(i: Issue): string | null {
  if (!validName(i.repository)) return `"${i.repository}" is not a repository name (owner/name, lower case)`;
  if (!i.title.trim() || i.title !== i.title.trim()) return "the title is empty or has surrounding space";
  if ([...i.title].length > MAX_ISSUE_TITLE) return `the title is longer than ${MAX_ISSUE_TITLE} characters`;
  if (!textOK(i.title, false)) return "the title contains a control character or a line break";
  if (utf8.encode(i.body).length > MAX_ISSUE_BODY) return `the body is longer than ${MAX_ISSUE_BODY} bytes`;
  if (!textOK(i.body, true)) return "the body contains a control character (only newlines and tabs are allowed)";
  if (i.labels.length > MAX_ISSUE_LABELS || !sameList(i.labels, sortedSet(i.labels))) return `at most ${MAX_ISSUE_LABELS} labels, sorted and distinct`;
  for (const l of i.labels) if (!l || l !== l.trim() || [...l].length > 50 || !textOK(l, false)) return `"${l}" is not a label name`;
  return null;
}

/** The line the broker appends to an issue's body, naming who asked (fjaccess.Footer). */
export function issueFooter(host: string, ref: string): string {
  return "\n\n---\n_Filed through aqmas by an agent on " + host + " (Ref " + ref + ")._";
}

/** The bot's name, typed in the setup: a valid owner name, lower-cased. */
export const botNameProblem = (s: string): string | null => (validOwner(s) ? null : "a Forgejo user name: lower-case letters, digits, dot, dash and underscore, starting and ending with a letter or digit");
