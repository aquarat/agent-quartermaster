// GitHub classic token scopes in plain words (docs/GITHUB.md §1.2): which scopes aqmas
// recommends, what each one enables among the levels and capabilities of §2.2, how GitHub nests
// them (a granted parent covers its children), and the guided setup's checks of a token as
// `GET /user` described it. No DOM, no I/O: the wizard and the item's status panel draw from it.
//
// GitHub's scope list (docs.github.com, "Scopes for OAuth apps") nests children under a parent:
// a token made with the parent reports only the parent in `X-OAuth-Scopes`.

/** The recommended scopes of the main token, in GITHUB.md §1's order. Never `workflow`. */
export const RECOMMENDED_SCOPES = ["repo", "read:org", "gist", "notifications", "user", "read:packages", "project", "delete_repo", "admin:repo_hook", "admin:org", "admin:public_key", "admin:gpg_key", "admin:ssh_signing_key", "codespace"] as const;
export const WORKFLOW_SCOPE = "workflow";

/** Parent → the scopes it includes (one level; `covers` follows the chain). */
const CHILDREN: Record<string, readonly string[]> = {
  repo: ["repo:status", "repo_deployment", "public_repo", "repo:invite", "security_events"],
  "admin:repo_hook": ["write:repo_hook"],
  "write:repo_hook": ["read:repo_hook"],
  "admin:org": ["write:org", "manage_runners:org"],
  "write:org": ["read:org"],
  "admin:public_key": ["write:public_key"],
  "write:public_key": ["read:public_key"],
  user: ["read:user", "user:email", "user:follow"],
  project: ["read:project"],
  "write:packages": ["read:packages"],
  "admin:gpg_key": ["write:gpg_key"],
  "write:gpg_key": ["read:gpg_key"],
  "admin:ssh_signing_key": ["write:ssh_signing_key"],
  "write:ssh_signing_key": ["read:ssh_signing_key"],
  codespace: ["codespace:secrets"],
  "admin:enterprise": ["manage_runners:enterprise", "manage_billing:enterprise", "read:enterprise"],
  audit_log: ["read:audit_log"],
  "write:discussion": ["read:discussion"],
};

const descendants = (s: string): string[] => (CHILDREN[s] ?? []).flatMap((c) => [c, ...descendants(c)]);

/** Whether the granted scopes include `scope`, itself or through a parent. */
export function covers(granted: readonly string[], scope: string): boolean {
  return granted.some((g) => g === scope || descendants(g).includes(scope));
}

/** What a recommended scope enables, in the words and capability names of GITHUB.md §2.2. */
export interface ScopeUse {
  scope: string;
  /** Without it: what GitHub refuses (one phrase). */
  without: string;
  /** The capabilities that stop working, wholly or partly. */
  caps: string[];
  /** The levels affected, if any. */
  levels: string[];
}
export const SCOPE_USES: readonly ScopeUse[] = [
  { scope: "repo", without: "private repositories (reading and writing) and writes to public ones", caps: ["approve", "actions", "secrets", "admin", "forks", "create"], levels: ["read", "write"] },
  { scope: "read:org", without: "organisation membership and teams (gh reads them for organisation repositories)", caps: ["account"], levels: [] },
  { scope: "gist", without: "your gists", caps: ["gists"], levels: [] },
  { scope: "notifications", without: "your notifications", caps: ["account"], levels: [] },
  { scope: "user", without: "your profile, emails and follows", caps: ["user", "account"], levels: [] },
  { scope: "read:packages", without: "reading packages through the API", caps: [], levels: [] },
  { scope: "project", without: "Projects (the write level's project changes and account-wide Projects)", caps: ["account"], levels: ["write"] },
  { scope: "delete_repo", without: "deleting repositories", caps: ["delete"], levels: [] },
  { scope: "admin:repo_hook", without: "repository webhooks", caps: ["admin"], levels: [] },
  { scope: "admin:org", without: "organisation administration (settings, members, teams, organisation secrets and webhooks)", caps: ["org"], levels: [] },
  { scope: "admin:public_key", without: "adding and removing SSH keys of your account", caps: ["user-keys"], levels: [] },
  { scope: "admin:gpg_key", without: "GPG keys of your account", caps: ["user-keys", "user"], levels: [] },
  { scope: "admin:ssh_signing_key", without: "SSH signing keys of your account", caps: ["user-keys"], levels: [] },
  { scope: "codespace", without: "Codespaces (creating them, their secrets and exports)", caps: ["secrets", "user", "user-keys"], levels: [] },
];
const useOf = (s: string) => SCOPE_USES.find((u) => u.scope === s)!;

export type Severity = "ok" | "info" | "warn" | "bad";
/** One finding about a token, in plain words. `blocks`: the guided setup does not go on. */
export interface Finding {
  severity: Severity;
  text: string;
  blocks?: boolean;
  /** Set on the main token's workflow finding: going on needs the owner's explicit consent. */
  ack?: "main-workflow";
  /** What the finding is about, where a caller picks some out. */
  topic?: "expiry";
}

/** What a pasted string looks like, before anything is sent: GitHub's token prefixes. */
export function tokenShape(token: string): Finding | null {
  const t = token.trim();
  if (!t) return null;
  if (/\s/.test(t)) return { severity: "bad", blocks: true, text: "A token is one word: no spaces or line breaks. Copy it again from GitHub." };
  if (t.startsWith("github_pat_")) return { severity: "bad", blocks: true, text: "This is a fine-grained token (github_pat_…). aqmas needs a classic one (ghp_…): a fine-grained token reaches only organisations that approve it. On GitHub choose “Generate new token (classic)”; the button above opens that page." };
  if (/^gh[usr]_/.test(t)) return { severity: "bad", blocks: true, text: "This is an app or installation token, not a personal access token. Make a classic personal access token (ghp_…) with the button above." };
  if (t.startsWith("gho_")) return { severity: "warn", text: "This is an OAuth token (gho_…, for example from gh auth token), not a personal access token made for aqmas: it has another app's scopes and no expiry you chose, and deleting it signs that app out. A classic token made with the button above is better." };
  if (t.startsWith("ghp_")) return t.length < 40 ? { severity: "warn", text: "Shorter than a classic token (ghp_ and 36 characters): did the copy cut it off?" } : null;
  if (/^[0-9a-f]{40}$/.test(t)) return { severity: "info", text: "An old-format classic token (40 hex characters). It works; a new token is ghp_…." };
  return { severity: "warn", text: "This does not look like a GitHub token (a classic one starts with ghp_). Check that you copied the token itself." };
}

const list = (xs: readonly string[]) => xs.join(", ");
const DAY = 86_400_000;

/** The token's expiry in plain words, and how it ranks. */
export function expiryFinding(expiresAt: string, now = Date.now(), warnDays = 10): Finding {
  const topic = "expiry" as const;
  if (!expiresAt) return { topic, severity: "warn", text: "No expiry: the token works until you delete it on GitHub, also if it leaks. 90 days is recommended; aqmas reminds you ten days before." };
  const at = Date.parse(expiresAt);
  if (!Number.isFinite(at)) return { topic, severity: "warn", text: "Its expiry date cannot be read." };
  const date = new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  if (at <= now) return { topic, severity: "bad", blocks: true, text: `It expired on ${date}: GitHub refuses it.` };
  const days = Math.ceil((at - now) / DAY);
  const left = days === 1 ? "1 day" : `${days} days`;
  if (days <= warnDays) return { topic, severity: "warn", text: `It expires on ${date}, in ${left}: make a new one and Replace before then.` };
  if (days > 366) return { topic, severity: "info", text: `It expires on ${date}, in ${left}. A shorter life (90 days) limits what a leak can do.` };
  return { topic, severity: "ok", text: `It expires on ${date}, in ${left}. aqmas reminds you ten days before.` };
}

/** "expires 4 Dec 2026 (in 4 days)", "expired on 1 Dec 2026", "no expiry". */
export function expiryShort(expiresAt: string, now = Date.now()): string {
  if (!expiresAt) return "no expiry";
  const at = Date.parse(expiresAt);
  if (!Number.isFinite(at)) return "expiry unreadable";
  const date = new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  if (at <= now) return `expired on ${date}`;
  const days = Math.ceil((at - now) / DAY);
  return `expires ${date} (in ${days === 1 ? "1 day" : `${days} days`})`;
}

/** Recommended scopes the token lacks, each with what that disables; a narrower scope that
 * covers part of one (public_repo for repo) is said so. */
export function missingScopes(granted: readonly string[]): { scope: string; partial: string[]; use: ScopeUse }[] {
  return RECOMMENDED_SCOPES.filter((s) => !covers(granted, s)).map((s) => ({ scope: s, partial: descendants(s).filter((d) => covers(granted, d)), use: useOf(s) }));
}

/** Granted scopes no aqmas capability needs (`workflow` is judged on its own). With `instead`
 * when a recommended scope inside it would do (write:packages → read:packages). */
export function extraScopes(granted: readonly string[]): { scope: string; instead: string[] }[] {
  const needed = (g: string) => (RECOMMENDED_SCOPES as readonly string[]).some((r) => r === g || descendants(r).includes(g));
  return granted.filter((g) => g !== WORKFLOW_SCOPE && !needed(g)).map((g) => ({ scope: g, instead: RECOMMENDED_SCOPES.filter((r) => descendants(g).includes(r)) }));
}

/** Capabilities a token cannot serve fully, with the scopes it lacks for each. */
export function capsLacking(granted: readonly string[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const m of missingScopes(granted)) for (const c of m.use.caps) out.set(c, [...(out.get(c) ?? []), m.scope]);
  return out;
}

/** Every finding about one token, most serious first. `role` "main" or "workflow". */
export function tokenFindings(role: "main" | "workflow", rec: { scopes: string[]; expires_at: string }, now = Date.now()): Finding[] {
  const out: Finding[] = [];
  const g = rec.scopes;
  if (!g.length) out.push({ severity: "bad", blocks: true, text: "GitHub reported no scopes: this is a fine-grained token or a classic one made without any scope. aqmas needs a classic token with the scopes listed above." });
  if (role === "main" && g.includes(WORKFLOW_SCOPE))
    out.push({ severity: "bad", ack: "main-workflow", text: "The main token has the workflow scope. Then GitHub no longer keeps workflow files behind the high-risk workflows capability: any write grant can change .github/workflows, and through them reach the repository's secrets. Make the main token without workflow, and a separate workflow token." });
  if (role === "workflow" && g.length && !g.includes(WORKFLOW_SCOPE)) out.push({ severity: "bad", blocks: true, text: "The workflow token has no workflow scope, so it adds nothing. Tick workflow on GitHub, or leave this token out." });
  if (g.length) {
    // The workflow token is judged against the main token (pairFindings), not the list.
    const miss = role === "main" ? missingScopes(g) : [];
    for (const m of miss) {
      const what = [...m.use.levels.map((l) => `the ${l} level`), ...m.use.caps.map((c) => `the ${c} capability`)];
      out.push({ severity: "warn", text: `Without ${m.scope}${m.partial.length ? ` (it has only ${list(m.partial)})` : ""}: GitHub refuses ${m.use.without}${what.length ? `, so ${list(what)} will not fully work` : ""}.` });
    }
    const extra = extraScopes(g);
    for (const x of extra) out.push({ severity: "info", text: x.instead.length ? `${x.scope} is more than aqmas needs: ${list(x.instead)} is enough.` : `${x.scope} is not needed by anything aqmas offers. Leaving it out keeps a leaked token less useful.` });
    if (role === "main" && !miss.length) out.push({ severity: "ok", text: "Has every recommended scope." });
    if (role === "workflow" && g.includes(WORKFLOW_SCOPE)) out.push({ severity: "ok", text: "Has the workflow scope." });
  }
  out.push(expiryFinding(rec.expires_at, now));
  const rank: Record<Severity, number> = { bad: 0, warn: 1, info: 2, ok: 3 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

/** Findings about the pair: the two expiries, and a workflow token's scopes against the main's. */
export function pairFindings(main: { scopes: string[]; expires_at: string }, workflow: { digest: string; scopes: string[]; expires_at: string }): Finding[] {
  if (!workflow.digest) return [{ severity: "info", text: "No workflow token: agents cannot change files under .github/workflows through aqmas (GitHub refuses them). You can add one later with Replace." }];
  const out: Finding[] = [];
  if (main.expires_at !== workflow.expires_at) out.push({ severity: "info", text: "The two tokens expire on different dates; aqmas reminds you of each. Making both on the same day keeps one rotation." });
  const lessThanMain = main.scopes.filter((s) => s !== WORKFLOW_SCOPE && !covers(workflow.scopes, s));
  if (lessThanMain.length) out.push({ severity: "warn", text: `The workflow token lacks ${list(lessThanMain)}, which the main token has: a grant with the workflows capability uses only the workflow token, so those calls fail there.` });
  return out;
}

/** The scopes as they are now on GitHub against those sealed in the item (a classic token's
 * scopes can be edited on GitHub without changing the token). Empty when they agree. */
export function scopeDrift(sealed: readonly string[], live: readonly string[]): { added: string[]; removed: string[] } {
  return { added: live.filter((s) => !sealed.includes(s)), removed: sealed.filter((s) => !live.includes(s)) };
}

// ---- GitHub's new-token page ----

/** GitHub's page for a new classic token, with the note and scopes filled in. The `scopes`
 * (comma-separated) and `description` parameters are community-documented, not in GitHub's own
 * documentation: the page always lists the scopes to tick by hand as well. */
export const GITHUB_NEW_TOKEN = "https://github.com/settings/tokens/new";
export const GITHUB_TOKENS = "https://github.com/settings/tokens";

export function newTokenURL(scopes: readonly string[], description: string): string {
  const s = scopes.filter((x) => /^[a-z_:]+$/.test(x)).join(",");
  return `${GITHUB_NEW_TOKEN}?scopes=${s}&description=${encodeURIComponent(description.slice(0, 200))}`;
}

/** The note a token gets on GitHub, so the owner can find it again to delete it. */
export function tokenNote(role: "main" | "workflow", path: string, now = new Date()): string {
  return `aqmas ${role} token (${path}), ${now.toISOString().slice(0, 10)}`;
}

export const mainTokenURL = (path: string, now?: Date) => newTokenURL(RECOMMENDED_SCOPES, tokenNote("main", path, now));
export const workflowTokenURL = (path: string, now?: Date) => newTokenURL([...RECOMMENDED_SCOPES, WORKFLOW_SCOPE], tokenNote("workflow", path, now));
