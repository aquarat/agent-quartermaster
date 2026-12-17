// The vocabulary of Linear grants (docs/LINEAR.md §2), mirroring internal/linaccess rule for
// rule: the three levels, the capabilities and whether each is high risk (titles identical to
// Go's), bounds, and when one access lies within another. No DOM, no I/O.
//
// Calls act as the owner: the item holds the owner's personal API key, restricted in Linear to
// the teams agents may reach. A grant names only a level and capabilities.

export const LEVEL_READ = "read";
export const LEVEL_COMMENT = "comment";
export const LEVEL_WRITE = "write";
/** In order: each includes the ones before. */
export const LEVELS = [LEVEL_READ, LEVEL_COMMENT, LEVEL_WRITE] as const;
/** An unknown level is -1. */
export const levelRank = (l: string): number => (LEVELS as readonly string[]).indexOf(l);

/** The card's words for each level (linaccess.LevelTitles). */
export const LEVEL_TITLES: Readonly<Record<string, string>> = {
  read: "read everything the key reaches",
  comment: "read, and write comments and reactions (a mention notifies its user)",
  write: "read, comment, and create and edit issues, their relations, links and subscribers, and project status updates",
};

export interface Capability {
  name: string;
  title: string;
  high_risk: boolean;
}

/** The catalogue, in the order cards list them (internal/linaccess.Capabilities). */
export const CAPABILITIES: readonly Capability[] = [
  { name: "account", title: "your own Linear account: inbox and notifications, favourites, saved views, view preferences, settings and profile", high_risk: false },
  { name: "files", title: "upload files (fileUpload) to attach to issues and comments", high_risk: false },
  { name: "projects", title: "create and edit projects, milestones, documents and project links", high_risk: false },
  { name: "cycles", title: "create and edit cycles", high_risk: false },
  { name: "move", title: "move issues to another team the key reaches", high_risk: false },
  { name: "delete", title: "archive, delete and restore issues, comments, documents, projects, milestones and cycles", high_risk: true },
  { name: "labels", title: "create, edit and delete labels, workflow states and project statuses", high_risk: true },
  { name: "team-admin", title: "team settings, teams, memberships, templates, triage, intake addresses, schedules, Git automation, and who an issue or document is shared with", high_risk: true },
  { name: "initiatives", title: "read and write initiatives and their updates (workspace-wide)", high_risk: true },
];

export function lookupCap(name: string): Capability | undefined {
  return CAPABILITIES.find((c) => c.name === name);
}
export const capNames = (): string[] => CAPABILITIES.map((c) => c.name);
export const isHighRisk = (name: string): boolean => lookupCap(name)?.high_risk === true;

// Limits (docs/LINEAR.md §2.5).
export const HIGH_RISK_MAX_SECONDS = 3600;
export const MAX_TTL_SECONDS = 8 * 3600;
export const MIN_TTL_SECONDS = 60;
export const DEFAULT_TTL_SECONDS = 3600;
/** The most a bounds limit can be ([ttl] rule_max_hours at its highest); the page offers no more than the broker's ceiling, which the broker checks. */
export const MAX_STANDING_SECONDS = 720 * 3600;

/** Sorted (bytewise, as Go), de-duplicated copy. */
export function sortedSet(list: readonly string[]): string[] {
  return [...new Set(list)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
const sameList = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

export interface Access {
  level: string;
  caps: string[];
}

export const accessHighRisk = (a: { caps: readonly string[] }): boolean => a.caps.some(isHighRisk);

/** The form of an access (linaccess.Access.Validate); the message is the refusal. */
export function accessProblem(a: Access): string | null {
  if (levelRank(a.level) < 0) return `unknown level "${a.level}" (read, comment or write)`;
  if (!sameList(a.caps, sortedSet(a.caps))) return "capabilities must be sorted and distinct";
  for (const c of a.caps) if (!lookupCap(c)) return `unknown capability "${c}"`;
  return null;
}

/** Whether a asks for no more than b allows. */
export function within(a: Access, b: Access): boolean {
  if (levelRank(a.level) < 0 || levelRank(a.level) > levelRank(b.level)) return false;
  return a.caps.every((c) => b.caps.includes(c));
}

/** An item's signed ceiling on what hosts may ask for. Key names are the wire's. */
export interface Bounds {
  levels: string[];
  caps: string[];
  default_ttl_seconds: number;
  max_ttl_seconds: number;
  standing_cap_seconds: number;
}

/** A new item's bounds (linaccess.DefaultBounds): every level, every capability, one hour, no
 * "don't ask again". */
export function defaultBounds(): Bounds {
  return { levels: [...LEVELS], caps: sortedSet(capNames()), default_ttl_seconds: DEFAULT_TTL_SECONDS, max_ttl_seconds: DEFAULT_TTL_SECONDS, standing_cap_seconds: 0 };
}

const int = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n);

/** linaccess.Bounds.Validate. */
export function boundsProblem(b: Bounds): string | null {
  if (!Array.isArray(b.levels) || !b.levels.length || b.levels.length > LEVELS.length || !sameList(b.levels, LEVELS.slice(0, b.levels.length))) return "levels are read; read and comment; or read, comment and write";
  if (!Array.isArray(b.caps) || !sameList(b.caps, sortedSet(b.caps))) return "capabilities must be sorted and distinct";
  for (const c of b.caps) if (!lookupCap(c)) return `unknown capability "${c}"`;
  if (!int(b.max_ttl_seconds) || b.max_ttl_seconds < MIN_TTL_SECONDS || b.max_ttl_seconds > MAX_TTL_SECONDS || b.max_ttl_seconds % 60 !== 0) return "max_ttl_seconds is 60 to 28800, in whole minutes";
  if (!int(b.default_ttl_seconds) || b.default_ttl_seconds < MIN_TTL_SECONDS || b.default_ttl_seconds > b.max_ttl_seconds || b.default_ttl_seconds % 60 !== 0) return "default_ttl_seconds is 60 to max_ttl_seconds, in whole minutes";
  if (!int(b.standing_cap_seconds) || b.standing_cap_seconds < 0 || b.standing_cap_seconds > MAX_STANDING_SECONDS || b.standing_cap_seconds % 60 !== 0) return "standing_cap_seconds is 0 to 2592000, in whole minutes";
  return null;
}

/** linaccess.Bounds.Admits: a request's access against the bounds (null = admitted). */
export function admitsProblem(b: Bounds, a: Access): string | null {
  const p = accessProblem(a);
  if (p) return p;
  if (!b.levels.includes(a.level)) return `this item does not offer level ${a.level}`;
  for (const c of a.caps) if (!b.caps.includes(c)) return `this item does not offer the capability ${c}`;
  return null;
}

/** The bounds as they are signed: exactly these keys (the canonical encoder sorts them). */
export function boundsRecord(b: Bounds): Bounds {
  return { levels: [...b.levels], caps: [...b.caps], default_ttl_seconds: b.default_ttl_seconds, max_ttl_seconds: b.max_ttl_seconds, standing_cap_seconds: b.standing_cap_seconds };
}

/** One team the key reaches, as Linear named it when the key was checked. */
export interface Team {
  id: string;
  key: string;
  name: string;
}
