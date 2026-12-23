// The vocabulary of GitHub grants (docs/GITHUB.md §2), mirroring internal/ghaccess rule for
// rule: the two levels, the capabilities and whether each is high risk (titles identical to
// Go's), how repository names and patterns are written, bounds, and when one access lies
// within another. No DOM, no I/O. test/vectors/github.json holds the cases both sides check.

export const LEVEL_READ = "read";
export const LEVEL_WRITE = "write";
/** In order: each includes the one before. */
export const LEVELS = [LEVEL_READ, LEVEL_WRITE] as const;
export type Level = (typeof LEVELS)[number];
/** An unknown level is -1. */
export const levelRank = (l: string): number => (LEVELS as readonly string[]).indexOf(l);

export interface Capability {
  name: string;
  title: string;
  high_risk: boolean;
}

/** The catalogue, in the order cards list them (internal/ghaccess.Capabilities). */
export const CAPABILITIES: readonly Capability[] = [
  { name: "account", title: "account-wide lists: your repositories with their metadata (description, visibility, dates, languages, counts), organisations by name, notifications, stars, issue and repository search; never the content of repositories outside the grant", high_risk: false },
  { name: "gists", title: "your gists: read, create, edit, delete", high_risk: false },
  { name: "forks", title: "fork the granted repositories into your account or an organisation", high_risk: false },
  { name: "approve", title: "approve pull requests as you", high_risk: true },
  { name: "actions", title: "run, re-run and cancel workflows; delete runs, logs, artifacts and caches", high_risk: true },
  { name: "workflows", title: "change workflow files under .github/workflows", high_risk: true },
  { name: "secrets", title: "read and change Actions, Dependabot, Codespaces and environment secrets and variables; create Codespaces (they receive Codespaces secrets)", high_risk: true },
  { name: "admin", title: "repository settings and visibility, branch protection, rulesets, webhooks, deploy keys (they outlive this grant), collaborators, environments, Pages, runners", high_risk: true },
  { name: "delete", title: "delete, transfer or rename repositories", high_risk: true },
  { name: "create", title: "create repositories (named in the grant)", high_risk: true },
  { name: "org", title: "organisation administration: settings, members, teams, organisation secrets and webhooks", high_risk: true },
  { name: "user", title: "your account's profile, settings, emails, blocks, social accounts and status", high_risk: true },
  { name: "user-keys", title: "adds keys that outlive this grant (an SSH key is git access to every repository you can reach) and exports repositories", high_risk: true },
];
export const CAP_WORKFLOWS = "workflows";

export function lookupCap(name: string): Capability | undefined {
  return CAPABILITIES.find((c) => c.name === name);
}
export const capNames = (): string[] => CAPABILITIES.map((c) => c.name);
export const isHighRisk = (name: string): boolean => lookupCap(name)?.high_risk === true;

// Limits (docs/GITHUB.md §2.5).
export const HIGH_RISK_MAX_SECONDS = 3600;
export const MAX_TTL_SECONDS = 8 * 3600;
export const MIN_TTL_SECONDS = 60;
export const DEFAULT_TTL_SECONDS = 3600;
export const MAX_REPOSITORIES = 100;
export const DEFAULT_MAX_REPOS = 10;
export const MAX_PATTERNS = 100;
/** The most a bounds limit can be ([ttl] rule_max_hours at its highest); the page offers no more than the broker's ceiling, which the broker checks. */
export const MAX_STANDING_SECONDS = 720 * 3600;
export const TOKEN_EXPIRY_WARN_DAYS = 10;

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,38})\/[a-z0-9._-]{1,100}$/;
const OWNER_RE = /^[a-z0-9](?:[a-z0-9-]{0,38})$/;

/** A lower-case GitHub user or organisation login. */
export const validOwner = (s: string): boolean => OWNER_RE.test(s);

/** An exact lower-case `owner/name`. */
export function validName(s: string): boolean {
  if (!NAME_RE.test(s)) return false;
  const n = s.slice(s.indexOf("/") + 1);
  return n !== "." && n !== ".." && !n.endsWith(".git");
}

/** An exact name, `owner/*` or `*\/*`. */
export function validPattern(s: string): boolean {
  if (s === "*/*") return true;
  const i = s.indexOf("/");
  if (i >= 0 && s.slice(i + 1) === "*") return validOwner(s.slice(0, i));
  return validName(s);
}

export const isWildcard = (s: string): boolean => s.endsWith("/*");

/** Lower-cases a name or pattern and strips one trailing ".git". */
export function normalise(s: string): string {
  const t = s.trim().toLowerCase();
  return t.endsWith(".git") ? t.slice(0, -4) : t;
}

function cut(s: string): [string, string] {
  const i = s.indexOf("/");
  return i < 0 ? [s, ""] : [s.slice(0, i), s.slice(i + 1)];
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
}

export const accessHighRisk = (a: { caps: readonly string[] }): boolean => a.caps.some(isHighRisk);

/** The form of an access (ghaccess.Access.Validate); the message is the refusal. */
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
  return null;
}

/** Whether a asks for no more than b allows. */
export function within(a: Access, b: Access): boolean {
  if (levelRank(a.level) < 0 || levelRank(a.level) > levelRank(b.level)) return false;
  if (!a.repositories.every((r) => b.repositories.some((p) => patternCovers(p, r)))) return false;
  return a.caps.every((c) => b.caps.includes(c));
}

/** An item's signed ceiling on what hosts may ask for. Key names are the wire's. */
export interface Bounds {
  repositories: string[];
  levels: string[];
  caps: string[];
  wildcards: boolean;
  max_repositories: number;
  default_ttl_seconds: number;
  max_ttl_seconds: number;
  standing_cap_seconds: number;
}

/** A new item's bounds: the owner's whole reach, both levels, every capability
 * (workflows only with a token that can use it), no wildcards, no "don't ask again". */
export function defaultBounds(workflows: boolean): Bounds {
  return {
    repositories: ["*/*"],
    levels: [...LEVELS],
    caps: sortedSet(capNames().filter((c) => c !== CAP_WORKFLOWS || workflows)),
    wildcards: false,
    max_repositories: DEFAULT_MAX_REPOS,
    default_ttl_seconds: DEFAULT_TTL_SECONDS,
    max_ttl_seconds: DEFAULT_TTL_SECONDS,
    standing_cap_seconds: 0,
  };
}

const int = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n);

/** ghaccess.Bounds.Validate; `workflows` says whether the item can use that capability. */
export function boundsProblem(b: Bounds, workflows: boolean): string | null {
  if (!Array.isArray(b.repositories) || !b.repositories.length || b.repositories.length > MAX_PATTERNS || !sameList(b.repositories, sortedSet(b.repositories))) return `1 to ${MAX_PATTERNS} repository patterns, sorted and distinct`;
  for (const r of b.repositories) if (!validPattern(r)) return `"${r}" is not a pattern (owner/name, owner/*, */*)`;
  if (!Array.isArray(b.levels) || !b.levels.length || !sameList(b.levels, LEVELS.slice(0, b.levels.length))) return "levels are read, or read and write";
  if (!Array.isArray(b.caps) || !sameList(b.caps, sortedSet(b.caps))) return "capabilities must be sorted and distinct";
  for (const c of b.caps) {
    if (!lookupCap(c)) return `unknown capability "${c}"`;
    if (c === CAP_WORKFLOWS && !workflows) return "workflows needs a token with the workflow scope";
  }
  if (typeof b.wildcards !== "boolean") return "wildcards is true or false";
  if (!int(b.max_repositories) || b.max_repositories < 1 || b.max_repositories > MAX_REPOSITORIES) return `max_repositories is 1 to ${MAX_REPOSITORIES}`;
  if (!int(b.max_ttl_seconds) || b.max_ttl_seconds < MIN_TTL_SECONDS || b.max_ttl_seconds > MAX_TTL_SECONDS || b.max_ttl_seconds % 60 !== 0) return "max_ttl_seconds is 60 to 28800, in whole minutes";
  if (!int(b.default_ttl_seconds) || b.default_ttl_seconds < MIN_TTL_SECONDS || b.default_ttl_seconds > b.max_ttl_seconds || b.default_ttl_seconds % 60 !== 0) return "default_ttl_seconds is 60 to max_ttl_seconds, in whole minutes";
  if (!int(b.standing_cap_seconds) || b.standing_cap_seconds < 0 || b.standing_cap_seconds > MAX_STANDING_SECONDS || b.standing_cap_seconds % 60 !== 0) return "standing_cap_seconds is 0 to 2592000, in whole minutes";
  return null;
}

/** ghaccess.Bounds.Admits: a request's access against the bounds (null = admitted). */
export function admitsProblem(b: Bounds, a: Access): string | null {
  const p = accessProblem(a, b.wildcards);
  if (p) return p;
  if (!b.levels.includes(a.level)) return `this item does not offer level ${a.level}`;
  if (a.repositories.length > b.max_repositories) return `at most ${b.max_repositories} repositories a request`;
  for (const r of a.repositories) if (!b.repositories.some((p2) => patternCovers(p2, r))) return `${r} is not among the repositories this item allows`;
  for (const c of a.caps) if (!b.caps.includes(c)) return `this item does not offer the capability ${c}`;
  return null;
}

/** The bounds as they are signed: exactly these keys (the canonical encoder sorts them). */
export function boundsRecord(b: Bounds): Bounds {
  return { repositories: [...b.repositories], levels: [...b.levels], caps: [...b.caps], wildcards: b.wildcards, max_repositories: b.max_repositories, default_ttl_seconds: b.default_ttl_seconds, max_ttl_seconds: b.max_ttl_seconds, standing_cap_seconds: b.standing_cap_seconds };
}
