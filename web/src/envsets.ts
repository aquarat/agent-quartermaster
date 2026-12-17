import { type Api } from "./api";
import { type SealView } from "./sealPanel";
import { type Catalogue } from "./catalogue";
import { type Authenticator } from "./webauthn";
import { checkTap, type Review } from "./review";
import { opensList } from "./approvals";
import { h, replace, type Child } from "./dom";
import { reasonField } from "./reason";
import { approvalCard, reasonBox } from "./card";
import { countdown, newestFirst, visibleText } from "./format";
import { askedAt, type QueueItem } from "./queue";
import { readyCeremony } from "./readyCard";
import { blockReason, blockedNames, credentialShaped, deliverable, resolveReview, validName, type NameReview, type Outcome } from "./envnames";
import { ruleSteps } from "./vault";
export interface Binding {
  path: string;
  title: string;
  org: string;
  service: string;
  set: string;
  revision: number;
  service_revision: number;
  policy_revision: number;
  admission_generation: number;
  enrollment: string;
  host: string;
  class: string;
  names: string[];
  default_seconds: number;
  soft_cap_seconds: number;
  offers_indefinite: boolean;
}
export interface Draft extends Binding {
  id: string;
  operation: string;
  commitment: string;
  changes: string;
  expires_at: number;
}
export interface Release extends Binding {
  id: string;
  grant_id: string;
  mode: string;
  address: string;
  reason: string;
  ttl_seconds: number;
  deadline: number;
  not_after: number;
  status: string;
  consumed: boolean;
  /** 0.19.0: the only keys this release delivers (sorted); absent: every key of the set. */
  only?: string[];
  /** 0.19.0: the released keys that are files (written as private files, their variables
   * holding the paths); absent: none. */
  files?: string[];
}
/** A "don't ask again" rule: later matching releases are approved without a tap. */
export interface Standing extends Binding {
  id: string;
  mode: string;
  address: string;
  max_ttl_seconds: number;
  created_at: number;
  expires_at: number;
  uses: number;
  /** 0.19.0: the release's only list; the rule covers requests for some of those keys only. */
  only?: string[];
}
/** A host asks to store values (docs/API.md "Env proposals"): the owner commits or discards
 * it with a tap of its own. Key order is the broker's (envset.Proposal): it is what is signed. */
export interface EnvProposal extends Binding {
  id: string;
  /** Six characters, the Ref the CLI printed. */
  ref: string;
  operation: string;
  commitment: string;
  /** As a draft: `NAME:add`, `NAME:replace`, `NAME:remove`, comma-separated. */
  changes: string;
  /** The host's `--why`: unverified, and signed as blank. */
  reason: string;
  address: string;
  new_service: boolean;
  new_set: boolean;
  status: string;
  created_at: number;
  expires_at: number;
  result_revision: number;
  /** 0.19.0: the proposed keys that are files (absent when none). */
  files?: string[];
}
export interface EnvState {
  drafts: Draft[];
  releases: Release[];
  /** Pending proposals. Never part of an approval window or a batch. */
  proposals?: EnvProposal[];
  standing?: Standing[];
  /** Per set id: the longest "don't ask again" its cards may offer (seconds; 0 = off). */
  standing_caps?: Record<string, number>;
  /** Pending multi-set requests (0.15.0). */
  groups?: EnvGroup[];
  /** Per card id (release, proposal, draft; 0.15.0): what `aqmas checkout --file` can do with
   * the revision a release delivers, or with the values a proposal or draft sends. */
  file_delivery?: Record<string, FileDelivery>;
}
/** What `aqmas checkout --file` can do, by key name (docs/API.md "Checkout files"); a name in
 * none of the lists is written bare. Never a value. */
export interface FileDelivery {
  /** Written single-quoted (NAME='value'), only when the host adds --quote. */
  quote: string[];
  /** No file can carry the value: aqmas run (or checkout-shell) only. */
  process: string[];
  /** Stored before the broker recorded this: checked only after the approval. */
  unknown: string[];
}
const listed = (l: unknown): string[] => (Array.isArray(l) ? l.filter((n): n is string => typeof n === "string") : []);
/** The card's lines about checkout files: for the values a proposal or staged draft sends
 * (`sent`), or for a release in `mode` (only a file checkout has something to say). Each line
 * is [text, warn]. */
export function fileDeliveryWords(d: FileDelivery | undefined, on: "sent" | string): [string, boolean][] {
  if (!d) return [];
  const quote = listed(d.quote), process = listed(d.process), unknown = listed(d.unknown), out: [string, boolean][] = [];
  const them = (l: string[]) => (l.length === 1 ? "its value holds" : "their values hold");
  if (on === "sent") {
    if (process.length) out.push([`aqmas checkout --file cannot deliver ${process.join(", ")}; aqmas run can (and so can aqmas checkout-shell): ${them(process)} a line break, a single quote, a backslash, a $ or a control character, which programs that read .env files do not agree on. A file checkout of this set will be refused before you are asked.`, true]);
    if (quote.length) out.push([`aqmas checkout --file writes ${quote.join(", ")} only single-quoted, when the host adds --quote: dotenv libraries and docker compose read that, docker run --env-file does not.`, false]);
    return out;
  }
  if (on !== "file") return [];
  if (process.length) out.push([`aqmas checkout --file cannot deliver ${process.join(", ")}: if you approve, the checkout fails after collecting the values; aqmas run can deliver them.`, true]);
  if (quote.length) out.push([`Written single-quoted (NAME='value'): ${quote.join(", ")}. Dotenv libraries and docker compose read that; docker run --env-file does not.`, false]);
  if (unknown.length) out.push([`Not checked before your approval: ${unknown.join(", ")} (stored before aqmas recorded which values a file can carry). If one of them cannot be written to a file, the checkout fails after you approve; aqmas run can deliver it.`, true]);
  return out;
}
/** A FileDelivery restricted to the keys a release with `only` delivers. */
const onlyDelivery = (d: FileDelivery, only: string[]): FileDelivery => ({
  quote: d.quote.filter((n) => only.includes(n)),
  process: d.process.filter((n) => only.includes(n)),
  unknown: d.unknown.filter((n) => only.includes(n)),
});
const fileLines = (d: FileDelivery | undefined, on: string) => fileDeliveryWords(d, on).map(([t, warn]) => h("p", { class: warn ? "warn env-file" : "hint muted env-file" }, visibleText(t)));
const MODES = ["process", "file", "shell", "get"];
/** What a delivery mode does, in the owner's words. */
export function modeWords(mode: string, host: string, names: string[]): string {
  const what = names.length === 1 ? names[0]! : `${names.length} values`;
  switch (mode) {
    case "get":
      return `GET: the value of ${what} is handed to the requesting process on ${host} (aqmas get prints it). From then on it is in that process and has left aqmas.`;
    case "process":
      return `Run: ${what} go${names.length === 1 ? "es" : ""} into the environment of one command on ${host} (aqmas run).`;
    case "file":
      return `File: ${what} written to a RAM-backed .env file on ${host} until check-in or expiry (aqmas checkout).`;
    default:
      return `Shell: ${what} exported into a shell on ${host} (aqmas checkout-shell).`;
  }
}
export const hoursWords = (seconds: number) =>
  seconds > 86400 && seconds % 86400 === 0 ? `${seconds / 86400} days` : seconds % 3600 === 0 ? `${seconds / 3600} hour${seconds === 3600 ? "" : "s"}` : `${Math.round(seconds / 60)} minutes`;
/** The plain meaning of a "don't ask again" choice. */
export function standingWords(seconds: number, host: string, path: string, mode: string): string {
  const how = mode === "get" ? "aqmas get" : mode === "process" ? "aqmas run" : mode === "file" ? "aqmas checkout" : "aqmas checkout-shell";
  return `For the next ${hoursWords(seconds)}, ${host} gets ${path} whenever it asks with ${how}, without asking you. Each delivery is logged. It ends early if the value changes, the host or policy changes, or you revoke it here.`;
}
/** The "don't ask again" durations a card may offer: the usual steps up to the set's limit,
 * which the broker sends within its ceiling ([ttl] rule_max_hours): 3, 7 and 30 days only
 * where both allow them. */
export function standingChoices(cap: number): number[] {
  return ruleSteps(cap);
}
const bindingKeys = [
  "path",
  "title",
  "org",
  "service",
  "set",
  "revision",
  "service_revision",
  "policy_revision",
  "admission_generation",
  "enrollment",
  "host",
  "class",
  "names",
  "default_seconds",
  "soft_cap_seconds",
  "offers_indefinite",
];
const exactly = (o: unknown, keys: string[]) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
/** JSON as the broker encodes it: U+2028 and U+2029 escaped (Go's encoding/json does). */
const safeJSON = (o: unknown, keys?: string[]) =>
  JSON.stringify(o, keys)
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
const releaseKeys = [
  "path", "title", "org", "service", "set", "revision", "service_revision", "policy_revision", "admission_generation", "enrollment", "host", "class", "names", "default_seconds", "soft_cap_seconds", "offers_indefinite",
  "id", "grant_id", "mode", "address", "reason", "ttl_seconds", "deadline", "not_after", "status", "consumed",
];
const strings = (a: unknown): a is string[] => Array.isArray(a) && a.every((x) => typeof x === "string");
const strictlySorted = (l: string[]) => l.every((n, i) => i === 0 || l[i - 1]! < n);
/** The keys a record holds beyond `base`, when they are exactly some of `tail` in that order and
 * come last (Go appends omitempty fields at the end); null for anything else. */
function trailing(o: unknown, base: string[], tail: string[]): string[] | null {
  if (!o || typeof o !== "object" || Array.isArray(o)) return null;
  const keys = Object.keys(o);
  const extra = keys.filter((k) => !base.includes(k));
  if (keys.length !== base.length + extra.length || !base.every((k) => Object.hasOwn(o, k))) return null;
  // Only the known optional keys, in Go's order, after every other key.
  if (extra.some((k, i) => !tail.includes(k) || (i > 0 && tail.indexOf(extra[i - 1]!) >= tail.indexOf(k)))) return null;
  if (keys.slice(base.length).join(",") !== extra.join(",")) return null;
  return extra;
}
/** A release's optional keys (0.19.0): `only` (sorted, distinct, at least one, each a key of
 * the revision) and `files` (distinct, each a released key). Null when anything is off. */
function releaseTail(item: Release): string[] | null {
  const extra = trailing(item, releaseKeys, ["only", "files"]);
  if (!extra || !strings(item.names)) return null;
  if (item.only !== undefined && !(strings(item.only) && item.only.length >= 1 && item.only.length <= 64 && strictlySorted(item.only) && item.only.every((n) => item.names.includes(n)))) return null;
  const released = item.only ?? item.names;
  if (item.files !== undefined && !(strings(item.files) && item.files.length >= 1 && new Set(item.files).size === item.files.length && item.files.every((n) => released.includes(n)))) return null;
  return extra;
}
/** The keys a release delivers: its `only` list, or every key of the revision. */
export const releasedNames = (item: { names: string[]; only?: string[] }): string[] => item.only ?? item.names;
/** Whether a release is one this page can show and sign: exactly the contract's keys (with
 * `only` and `files` only as 0.19.0 appends them). */
export function releaseReadable(item: Release): boolean {
  return !!releaseTail(item) && !!item.path && !!item.enrollment && Number.isSafeInteger(item.revision) && Array.isArray(item.names) && MODES.includes(item.mode);
}
/** A release's signed metadata: the release with the reason blank (the host's, unverified),
 * in the broker's key order, `only` and `files` last when present. */
export function releaseMetadata(item: Release): string {
  const tail = releaseTail(item);
  if (!tail) throw Error("Unknown or incomplete env profile");
  return safeJSON({ ...item, reason: "" }, releaseKeys.concat(tail));
}
/** What a partial release or one with files adds to the card, in the owner's words ("" for
 * nothing). */
export function onlyWords(item: { names: string[]; only?: string[] }): string {
  if (!item.only) return "";
  const rest = item.names.filter((n) => !item.only!.includes(n));
  return `Only ${item.only.length === 1 ? "this key" : `these ${item.only.length}`} of the set's ${item.names.length} keys${rest.length ? `; not released: ${rest.join(", ")}` : ""}.`;
}
export function filesWords(files: string[] | undefined): string {
  return files?.length ? `Files: ${files.join(", ")} (written as private files, paths in their variables).` : "";
}
export async function envReview(
  api: Api,
  v: SealView,
  item: Draft | Release,
  action: string,
  ttl: number,
  rp: string,
  standing = 0,
  names: NameReview = { drop: [], rename: [] },
) {
  const draft = "commitment" in item;
  const keys = bindingKeys.concat(["id", "operation", "commitment", "changes", "expires_at"]);
  if (
    draft
      ? Object.keys(item).length !== keys.length ||
        !keys.every((k) => Object.hasOwn(item, k)) ||
        !item.path ||
        !item.enrollment ||
        !Number.isSafeInteger(item.revision) ||
        !Array.isArray(item.names) ||
        !/^[0-9a-f]{64}$/.test(item.commitment) ||
        item.class !== "owner-device" ||
        !["import", "put", "unset"].includes(item.operation)
      : !releaseReadable(item)
  )
    throw Error("Unknown or incomplete env profile");
  if (standing !== 0 && (action !== "approve" || draft || ttl <= 0 || !Number.isSafeInteger(standing) || standing < 60)) throw Error("Don't-ask-again goes with a timed approval only");
  const metadata = draft ? safeJSON(item, keys) : releaseMetadata(item);
  // "Don't ask again" is in the request and in the signed text only when chosen; a commit
  // always signs the owner's review of the names and the outcome this page computed.
  const outcome = draft && action === "commit" ? resolveReview(item.operation, sentNames(item.operation, item.changes), item.names, names) : null;
  if (!outcome && names.drop.length + names.rename.length) throw Error("Only a commit drops or renames names");
  const choice = { ...(standing > 0 ? { standing_seconds: standing } : {}), ...(outcome ? signedReview(names, outcome) : {}) };
  const b = await api.envPost!<Review>("challenge", {
    id: item.id,
    action,
    ttl_seconds: ttl,
    ...(standing > 0 ? { standing_seconds: standing } : {}),
    ...(outcome ? { drop: names.drop, rename: names.rename } : {}),
  });
  // Approving a release opens the set's bucket (format 2); the other actions open nothing.
  const tap = await checkTap(
    b,
    {
      v: 3,
      object: "env",
      action,
      id: item.id,
      installation: v.installation,
      epoch: v.epoch,
      metadata,
      ttl_seconds: ttl,
      ...choice,
    },
    rp,
    { allowOpen: action === "approve" },
  );
  return {
    opens: tap.lines,
    canonical: b.canonical,
    detail:
      `${action} · ${item.title} · Ref ${item.id.slice(-6)}\n` +
      (draft
        ? `Revision ${item.revision} → ${item.revision + 1}. Changes as sent: ${item.changes}.${outcome ? " " + outcomeWords(names, outcome) : ""} Compare the full commitment against the uploading CLI.`
        : `${modeWords(item.mode, item.host, releasedNames(item))}${item.only ? " " + onlyWords(item) : ""}${item.files ? " " + filesWords(item.files) : ""} From ${item.address}. ${action === "approve" ? (ttl === -1 ? "INDEFINITE — until revoked" : `${ttl} seconds${ttl > item.soft_cap_seconds ? " — BEYOND SOFT CAP" : ""}`) : action}. Collection is once only. Copied values remain usable at the provider.${standing > 0 ? " DON'T ASK AGAIN: " + standingWords(standing, item.host, item.path, item.mode) : ""} Requester explanation (unverified): ${item.reason}`) +
      "\n" +
      JSON.stringify(JSON.parse(metadata), null, 2),
    tap: async (auth: Authenticator, note?: string) =>
      api.envPost!("finish", {
        challenge_id: b.challenge_id,
        ...(await tap.sign(auth)),
        ...(note ? { note } : {}),
      }),
  };
}
const proposalKeys = bindingKeys.concat(["id", "ref", "operation", "commitment", "changes", "reason", "address", "new_service", "new_set", "status", "created_at", "expires_at", "result_revision"]);
/** The names an edit sends, from its changes: the added and replaced ones (an unset: the one removed). */
export function sentNames(op: string, changes: string): string[] {
  const c = proposalChanges(changes);
  return op === "unset" ? c.removed : [...c.added, ...c.replaced].sort();
}
/** What a commit signs besides the record: the owner's review and its outcome, flat (the
 * canonical check compares keys from one list, so nothing nested). */
function signedReview(rv: NameReview, out: Outcome) {
  return { drop: rv.drop, rename: rv.rename, result_changes: out.changes, result_names: out.names, result_withheld: out.withheld };
}
/** The outcome of the owner's review, in words. */
export function outcomeWords(rv: NameReview, out: Outcome): string {
  const parts = [`Stored as: ${out.changes || "no change"}.`];
  if (rv.drop.length) parts.push(`Dropped (not stored): ${rv.drop.join(", ")}.`);
  if (rv.rename.length) parts.push(`Renamed: ${rv.rename.map(([a, b]) => `${b} (value chosen by the host, sent as ${a})`).join(", ")}.`);
  if (out.withheld.length) parts.push(`Still withheld (blocked names the set already holds; rename or drop them in the Vault): ${out.withheld.join(", ")}.`);
  return parts.join(" ");
}
/** The blocked names among those sent, with the reason, for the card ("" for none). */
export function blockedWords(sent: string[]): string {
  const b = blockedNames(sent);
  if (!b.length) return "";
  return `${b.length === 1 ? "1 name is" : `${b.length} names are`} blocked: aqmas never delivers a value under ${b.length === 1 ? "it" : "them"}. Drop ${b.length === 1 ? "it" : "each one"} or store ${b.length === 1 ? "it" : "it"} under another name below before committing. ${b.map((n) => `${n}: ${blockReason(n)}.`).join(" ")}`;
}
/** The owner's review of the names an edit sends: each kept (ticked) or dropped, and
 * optionally stored under another name. `review()` is the choice as signed, `outcome()` what
 * it does to the set (or the error that stops the commit). */
export function namesReviewer(op: string, sent: string[], old: string[]) {
  const rows: { name: string; keep: HTMLInputElement; as: HTMLInputElement; note: HTMLElement; li: HTMLElement }[] = [];
  const status = h("p", { class: "env-names-outcome" });
  const review = (): NameReview => ({
    drop: rows.filter((r) => !r.keep.checked).map((r) => r.name).sort(),
    rename: rows
      .filter((r) => r.keep.checked && r.as.value.trim() !== "" && r.as.value.trim() !== r.name)
      .map((r): [string, string] => [r.name, r.as.value.trim()])
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
  });
  const outcome = (): Outcome | Error => {
    try {
      return resolveReview(op, sent, old, review());
    } catch (e) {
      return e as Error;
    }
  };
  const refresh = () => {
    for (const r of rows) {
      const to = r.keep.checked ? r.as.value.trim() || r.name : "";
      const why = to ? (validName(to) ? blockReason(to) : "not a name: capital letters, digits and underscores") : "";
      const parts: string[] = [];
      if (!r.keep.checked) parts.push("dropped: not stored");
      else if (why) parts.push(`blocked: ${why}`);
      else {
        parts.push(old.includes(to) ? "replaces the stored value" : "new name");
        if (to !== r.name) parts.push(`value chosen by the host, sent as ${r.name}`);
        if (!credentialShaped(to)) parts.push("a setting, not a credential");
      }
      r.note.textContent = parts.join("; ");
      r.note.className = "env-name-note " + (!r.keep.checked ? "muted" : why ? "error" : !credentialShaped(to) || to !== r.name ? "warn" : "");
      r.li.classList.toggle("setting", r.keep.checked && !why && !credentialShaped(to));
    }
    const out = outcome();
    status.textContent = out instanceof Error ? `Cannot commit yet: ${out.message}.` : `Committing stores: ${out.changes}.${out.withheld.length ? ` Still withheld (blocked names the set already holds): ${out.withheld.join(", ")}.` : ""}`;
    status.className = "env-names-outcome " + (out instanceof Error ? "error" : "muted");
  };
  const row = (name: string) => {
    const keep = h("input", { type: "checkbox", "aria-label": `Store ${name}` });
    keep.checked = true;
    const as = h("input", { type: "text", class: "text mono env-name-as", placeholder: "store as… (optional)", maxlength: "64", autocomplete: "off", spellcheck: "false", "aria-label": `Store ${name} under another name` });
    const note = h("span", { class: "env-name-note" });
    keep.addEventListener("change", refresh);
    as.addEventListener("input", () => {
      as.value = as.value.toUpperCase();
      refresh();
    });
    const li = h("li", { class: "env-name" + (blockReason(name) ? " blocked" : "") }, h("label", { class: "check" }, keep, " ", h("span", { class: "mono" }, visibleText(name))), " ", as, " ", note);
    li.setAttribute("data-name", name);
    rows.push({ name, keep, as, note, li });
    return li;
  };
  // Credentials apart from everything else: a setting the host chose is what can quietly send
  // a credential elsewhere or change what a command runs (decision 261201-011454-03).
  const creds = sent.filter((n) => credentialShaped(n)),
    others = sent.filter((n) => !credentialShaped(n));
  const el = h(
    "div",
    { class: "env-names-review" },
    h("h4", null, "Names to store"),
    h("p", { class: "hint muted" }, "Untick a name to leave it out, or type another name to store its value under. The values never come to this page."),
    others.length
      ? h(
          "div",
          { class: "env-names-group settings" },
          h("p", { class: "warn env-names-settings" }, SETTINGS_WARNING),
          h("ul", { class: "env-names" }, ...others.map(row)),
        )
      : null,
    creds.length ? h("div", { class: "env-names-group credentials" }, h("p", { class: "muted" }, "Credential-shaped names (…_TOKEN, …_KEY, …_SECRET, …_PASSWORD, APP_…):"), h("ul", { class: "env-names" }, ...creds.map(row))) : null,
    status,
  );
  refresh();
  return { el, review, outcome, refresh };
}
/** The card's warning for names that are not credential-shaped (decision 261201-011454-03). */
export const SETTINGS_WARNING = "Settings, not credentials: set by the host; a setting like this can change where a command sends credentials or what it runs — approve only if you expected it.";
/** Those names, for the card's summary ("" for none). */
export function settingsWords(sent: string[]): string {
  const s = sent.filter((n) => deliverable(n) && !credentialShaped(n));
  return s.length ? `${SETTINGS_WARNING} ${s.join(", ")}.` : "";
}
export type ProposalAction = "proposal-commit" | "proposal-discard";
/** A proposal's `changes`, by what happens to each key. Anything that is not
 * NAME:add|replace|remove is kept as it came, so the card never hides part of the signed text. */
export function proposalChanges(changes: string): { added: string[]; replaced: string[]; removed: string[]; other: string[] } {
  const out = { added: [] as string[], replaced: [] as string[], removed: [] as string[], other: [] as string[] };
  for (const part of changes === "" ? [] : changes.split(",")) {
    const i = part.lastIndexOf(":"),
      name = part.slice(0, i),
      op = part.slice(i + 1);
    if (i > 0 && op === "add") out.added.push(name);
    else if (i > 0 && op === "replace") out.replaced.push(name);
    else if (i > 0 && op === "remove") out.removed.push(name);
    else out.other.push(part);
  }
  return out;
}
const keysWords = (n: number) => `${n} key${n === 1 ? "" : "s"}`;
/** A proposal in the owner's words: the card and the review before the tap say the same. */
export function proposalWords(p: EnvProposal) {
  const c = proposalChanges(p.changes);
  const [, service = "", set = ""] = p.path.split("/");
  const sent = c.added.length + c.replaced.length;
  const one = c.added[0] ?? c.replaced[0] ?? c.removed[0] ?? "?";
  return {
    who: `${p.host} (${p.class}), from ${p.address}, wants to store values in ${p.path} (${p.title}).`,
    creates: p.new_service
      ? `Committing creates the service ${service} and creates the set ${set}: neither exists yet.`
      : p.new_set
        ? `Committing creates the set ${set}: it does not exist yet.`
        : "",
    operation:
      p.operation === "import"
        ? `Import: REPLACES the whole set. Afterwards ${p.path} holds exactly the ${keysWords(sent)} ${p.host} sent${c.removed.length ? `; ${keysWords(c.removed.length)} in it now ${c.removed.length === 1 ? "is" : "are"} removed` : ""}.`
        : p.operation === "put"
          ? `Put: sets one key, ${one}. The other keys stay as they are.`
          : `Unset: removes one key, ${one}. The other keys stay as they are.`,
    changes: c,
    revision: `${p.revision} → ${p.revision + 1}`,
    blocked: p.operation === "unset" ? "" : blockedWords(sentNames(p.operation, p.changes)),
    settings: p.operation === "unset" ? "" : settingsWords(sentNames(p.operation, p.changes)),
    values: `The values were chosen by ${p.host} and may name programs, files or URLs: you see their names here, never the values. Once committed they are what every later request for ${p.path} receives.`,
    compare: `Compare the commitment and Ref ${p.ref} with what the CLI printed on ${p.host}.`,
    files: p.files?.length ? `Files: ${p.files.join(", ")} (stored as files: hosts get them only as private files, with --files).` : "",
    reason: `Requester explanation (unverified): ${p.reason}`,
  };
}
/** A pending proposal's optional key (0.19.0): `files`, the proposed keys that are files
 * (distinct, each one the proposal sends). Null when anything is off. */
function proposalTail(p: EnvProposal): string[] | null {
  const extra = trailing(p, proposalKeys, ["files"]);
  if (!extra || typeof p.changes !== "string" || typeof p.operation !== "string") return null;
  if (p.files !== undefined) {
    const sent = p.operation === "unset" ? [] : sentNames(p.operation, p.changes);
    if (!(strings(p.files) && p.files.length >= 1 && new Set(p.files).size === p.files.length && p.files.every((n) => sent.includes(n)))) return null;
  }
  return extra;
}
/** Whether the broker's proposal is one this page can show and sign: exactly the contract's
 * keys (with `files` only as 0.19.0 appends it), typed as the broker sends them, and a Ref that
 * is the ID's own (the CLI prints it). */
export function proposalReadable(p: EnvProposal): boolean {
  return !(
    !proposalTail(p) ||
    typeof p.path !== "string" ||
    typeof p.title !== "string" ||
    typeof p.host !== "string" ||
    typeof p.class !== "string" ||
    typeof p.address !== "string" ||
    typeof p.reason !== "string" ||
    typeof p.id !== "string" ||
    p.ref !== p.id.slice(-6).toUpperCase() ||
    !p.path ||
    !p.enrollment ||
    !p.id ||
    !Number.isSafeInteger(p.revision) ||
    p.revision < 0 ||
    !Array.isArray(p.names) ||
    typeof p.changes !== "string" ||
    typeof p.new_service !== "boolean" ||
    typeof p.new_set !== "boolean" ||
    (p.new_service && !p.new_set) ||
    (p.new_set && (p.revision !== 0 || p.names.length !== 0 || p.operation === "unset")) ||
    p.status !== "pending" ||
    !/^[0-9a-f]{64}$/.test(p.commitment) ||
    !["import", "put", "unset"].includes(p.operation)
  );
}
/** Commit or discard a proposal: always one fresh tap for this one proposal. The signed
 * metadata is the whole proposal with the reason blank (it is the host's, unverified). */
export async function envProposalReview(api: Api, v: SealView, p: EnvProposal, action: ProposalAction, rp: string, names: NameReview = { drop: [], rename: [] }) {
  if (!proposalReadable(p)) throw Error("Unknown or incomplete env proposal");
  if (action !== "proposal-commit" && action !== "proposal-discard") throw Error("A proposal is committed or discarded, nothing else");
  const metadata = safeJSON({ ...p, reason: "" }, proposalKeys.concat(proposalTail(p)!));
  // The outcome of the owner's review, computed here (the blocklist is this page's own);
  // the broker's canonical must say exactly the same before anything is offered to tap.
  const outcome = action === "proposal-commit" ? resolveReview(p.operation, sentNames(p.operation, p.changes), p.names, names) : null;
  if (!outcome && names.drop.length + names.rename.length) throw Error("Only a commit drops or renames names");
  // No duration and no "don't ask again": neither is in the request or in the signed text.
  const b = await api.envPost!<Review>("challenge", { id: p.id, action, ttl_seconds: 0, ...(outcome ? { drop: names.drop, rename: names.rename } : {}) });
  const tap = await checkTap(b, { v: 3, object: "env", action, id: p.id, installation: v.installation, epoch: v.epoch, metadata, ttl_seconds: 0, ...(outcome ? signedReview(names, outcome) : {}) }, rp, { allowOpen: false });
  const w = proposalWords(p);
  return {
    canonical: b.canonical,
    detail:
      (action === "proposal-commit"
        ? [`Commit · ${p.title} · Ref ${p.ref}`, w.who, w.creates, w.operation, `Changes as sent: ${p.changes}. Revision ${w.revision}.`, w.files, outcome ? outcomeWords(names, outcome) : "", w.settings, w.values, `Commitment ${p.commitment}`, w.reason]
        : [`Discard · ${p.title} · Ref ${p.ref}`, `Nothing is stored; ${p.host} is told the proposal was discarded.`, w.reason]
      )
        .filter(Boolean)
        .join("\n") +
      "\n" +
      JSON.stringify(JSON.parse(metadata), null, 2),
    tap: async (auth: Authenticator, note?: string) => api.envPost!("finish", { challenge_id: b.challenge_id, ...(await tap.sign(auth)), ...(note ? { note } : {}) }),
  };
}
const standingKeys = bindingKeys.concat(["id", "mode", "address", "max_ttl_seconds", "created_at", "expires_at", "uses"]);
/** A rule's optional key (0.19.0): `only`, as its release had it. Null when anything is off. */
function standingTail(st: Standing): string[] | null {
  const extra = trailing(st, standingKeys, ["only"]);
  if (!extra || !strings(st.names)) return null;
  if (st.only !== undefined && !(strings(st.only) && st.only.length >= 1 && strictlySorted(st.only) && st.only.every((n) => st.names.includes(n)))) return null;
  return extra;
}
/** Revoke a "don't ask again" rule: the signed text is the rule itself. */
export async function envStandingRevoke(api: Api, v: SealView, st: Standing, rp: string) {
  const tail = standingTail(st);
  if (!tail || !MODES.includes(st.mode)) throw Error("Unknown or incomplete rule");
  // The use counter may move between review and tap; the broker signs it as 0.
  const metadata = safeJSON({ ...st, uses: 0 }, standingKeys.concat(tail));
  const b = await api.envPost!<Review>("challenge", { id: st.id, action: "standing-revoke", ttl_seconds: 0 });
  const tap = await checkTap(b, { v: 3, object: "env", action: "standing-revoke", id: st.id, installation: v.installation, epoch: v.epoch, metadata, ttl_seconds: 0 }, rp, { allowOpen: false });
  return {
    detail: `Stop "don't ask again" for ${st.path} on ${st.host}: its next request asks you again.`,
    tap: async (auth: Authenticator) => api.envPost!("finish", { challenge_id: b.challenge_id, ...(await tap.sign(auth)) }),
  };
}
// ---- multi-set releases (docs/API.md "Multi-set env releases") ----

export interface Selectors {
  paths: string[];
  globs: string[];
  regex: string;
}
/** One request for several sets of one organisation. Key order is the broker's
 * (envset.Group): it is what is signed, with the reason blank and no releases. */
export interface EnvGroup {
  id: string;
  ref: string;
  org: string;
  host: string;
  enrollment: string;
  address: string;
  selectors: Selectors;
  mode: string;
  reason: string;
  ttl_seconds: number;
  members: Binding[];
  over_limit: boolean;
  clash: string[];
  /** Matches a file checkout cannot carry (#6's FileDelivery): not members. */
  undeliverable: string[];
  listed: boolean;
  status: string;
  created_at: number;
  deadline: number;
  releases: Release[];
}
const groupKeys = ["id", "ref", "org", "host", "enrollment", "address", "selectors", "mode", "reason", "ttl_seconds", "members", "over_limit", "clash", "undeliverable", "listed", "status", "created_at", "deadline", "releases"];
const selectorKeys = ["paths", "globs", "regex"];
const GROUP_MODES = ["process", "file", "shell"];
/** The most sets one request may release (envset.MaxGroupSets). */
export const MAX_GROUP_SETS = 16;
const ordered = (o: Record<string, unknown>, keys: string[]) => Object.fromEntries(keys.map((k) => [k, o[k]]));
/** Whether the broker's group is one this page can show and sign: exactly the contract's keys. */
export function groupReadable(g: EnvGroup): boolean {
  return (
    exactly(g, groupKeys) &&
    exactly(g.selectors, selectorKeys) &&
    strings(g.selectors.paths) &&
    strings(g.selectors.globs) &&
    typeof g.selectors.regex === "string" &&
    typeof g.id === "string" &&
    g.ref === g.id.slice(-6).toUpperCase() &&
    GROUP_MODES.includes(g.mode) &&
    typeof g.reason === "string" &&
    typeof g.host === "string" &&
    typeof g.address === "string" &&
    Number.isSafeInteger(g.ttl_seconds) &&
    Array.isArray(g.members) &&
    g.members.length <= MAX_GROUP_SETS &&
    g.members.every((b) => exactly(b, bindingKeys) && typeof b.path === "string" && strings(b.names) && Number.isSafeInteger(b.revision)) &&
    // One organisation (g.org is its slug as the host named it; b.org its ID).
    new Set(g.members.map((b) => b.org)).size <= 1 &&
    g.members.every((b) => b.path.startsWith(g.org + "/")) &&
    new Set(g.members.map((b) => b.set)).size === g.members.length &&
    strings(g.clash) &&
    strings(g.undeliverable) &&
    typeof g.over_limit === "boolean" &&
    g.status === "pending"
  );
}
/** The signed metadata: the group as the broker made it, in its key order, reason blank. */
export function groupMetadata(g: EnvGroup): string {
  return safeJSON({
    ...ordered(g as unknown as Record<string, unknown>, groupKeys),
    selectors: ordered(g.selectors as unknown as Record<string, unknown>, selectorKeys),
    reason: "",
    members: g.members.map((b) => ordered(b as unknown as Record<string, unknown>, bindingKeys)),
    releases: [],
  });
}
/** The key names two or more of these sets hold (run and checkout-shell refuse them). */
export function clashes(members: Binding[]): string[] {
  const seen = new Map<string, number>();
  for (const b of members) for (const n of b.names) seen.set(n, (seen.get(n) ?? 0) + 1);
  return [...seen].filter(([, c]) => c > 1).map(([n]) => n).sort();
}
/** What one tap on a group does, in the owner's words. */
export function groupModeWords(mode: string, host: string, n: number): string {
  const sets = `${n} env set${n === 1 ? "" : "s"}`;
  return mode === "process"
    ? `Run: ${sets} go into the environment of one command on ${host} (aqmas run).`
    : mode === "file"
      ? `File: ${sets}, each written to its own RAM-backed .env file on ${host} until check-in or expiry (aqmas checkout).`
      : `Shell: ${sets} exported into one shell on ${host} (aqmas checkout-shell).`;
}
/** Approve the ticked members (or deny the whole request): one tap, which opens the union of
 * their buckets. The signed text names exactly the approved set IDs (in the card's order),
 * and through the metadata their revisions, the mode, the duration and the standing choice. */
export async function envGroupReview(api: Api, v: SealView, g: EnvGroup, action: "approve" | "deny", sets: string[], ttl: number, rp: string, standing = 0) {
  if (!groupReadable(g)) throw Error("Unknown or incomplete env request");
  const order = g.members.map((b) => b.set);
  if (action === "deny" ? sets.length !== 0 || ttl !== 0 || standing !== 0 : !sets.length || sets.some((s, i) => order.indexOf(s) < 0 || (i > 0 && order.indexOf(s) <= order.indexOf(sets[i - 1]!))))
    throw Error(action === "deny" ? "A denial takes no sets" : "Tick at least one set, or deny");
  const chosen = g.members.filter((b) => sets.includes(b.set));
  if (g.mode !== "file" && clashes(chosen).length) throw Error(`These sets share key names (${clashes(chosen).join(", ")}): untick one`);
  if (standing !== 0 && (action !== "approve" || ttl <= 0 || !Number.isSafeInteger(standing) || standing < 60)) throw Error("Don't-ask-again goes with a timed approval only");
  const metadata = groupMetadata(g);
  const b = await api.envPost!<Review>("group/challenge", { id: g.id, action, sets, ttl_seconds: ttl, ...(standing > 0 ? { standing_seconds: standing } : {}) });
  const tap = await checkTap(
    b,
    { v: 3, object: "env-group", action, id: g.id, installation: v.installation, epoch: v.epoch, metadata, sets, ttl_seconds: ttl, ...(standing > 0 ? { standing_seconds: standing } : {}) },
    rp,
    { allowOpen: action === "approve" },
  );
  return {
    opens: tap.lines,
    canonical: b.canonical,
    detail:
      (action === "approve"
        ? [
            `Approve · ${chosen.length} of ${g.members.length} sets · ${g.host} · Ref ${g.ref}`,
            groupModeWords(g.mode, g.host, chosen.length),
            // As on one release's card: a duration past a set's soft cap is said, per set.
            ...chosen.map((b) => `${b.path} revision ${b.revision}: ${b.names.join(", ")}${ttl > b.soft_cap_seconds ? " — BEYOND SOFT CAP" : ""}`),
            `${ttl === -1 ? "INDEFINITE — until revoked" : `${ttl} seconds`}. Each set is collected once. Copied values remain usable at the provider.`,
            standing > 0 ? `DON'T ASK AGAIN, for each set: ${standingWords(standing, g.host, chosen.map((b) => b.path).join(", "), g.mode)}` : "",
          ]
        : [`Deny · ${g.host} · Ref ${g.ref}`, "Nothing is released; the host is told the request was denied."]
      )
        .concat([`Requester explanation (unverified): ${g.reason}`])
        .filter(Boolean)
        .join("\n") +
      "\n" +
      JSON.stringify(JSON.parse(metadata), null, 2),
    tap: async (auth: Authenticator, note?: string) => api.envPost!("group/finish", { challenge_id: b.challenge_id, ...(await tap.sign(auth)), ...(note ? { note } : {}) }),
  };
}

// ---- the cards ----

type Prepared = { detail: string; opens?: string[]; canonical?: string; tap(a: Authenticator, note?: string): Promise<unknown> };

/** An approve or commit ready on the card (decision 261210-140000-01): the text for the card's
 * choices as they are now is prepared before the click, and a change of any of `inputs`
 * prepares again. Deny and discard keep their review step. */
function readyStep(auth: Authenticator, label: string, refresh: () => void, prepare: () => Promise<Prepared>, inputs: Child[]) {
  const rc = readyCeremony({ auth, label, prepare, done: () => refresh() });
  const chose = () => {
    rc.ready.button.closest("[data-queue]")?.setAttribute("data-chosen", "");
    rc.ready.invalidate();
  };
  const watch = (c: Child): void => {
    if (Array.isArray(c)) return c.forEach(watch);
    if (c instanceof HTMLElement) for (const ev of ["input", "change"]) c.addEventListener(ev, chose);
  };
  watch(inputs);
  return { button: rc.ready.button, after: [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details] };
}

/** The review-and-tap step every env card uses: the broker's text is checked against the card
 * before anything is offered; then one button starts the passkey prompt. Only the latest click's
 * review offers a tap (Commit then Discard must never leave the other's confirm under a finger). */
function reviewStep(auth: Authenticator, status: HTMLElement, refresh: () => void) {
  let seq = 0;
  /** `reason`: this refuses what an agent asked for; the owner may say why (shown to it, not signed). */
  return (label: string, cls: string, verb: string, done: string, prepare: () => Promise<Prepared>, reason?: boolean) => {
    const b = h(
      "button",
      {
        class: "btn " + cls,
        type: "button",
        on: {
          click: async () => {
            const mine = ++seq;
            b.disabled = true;
            replace(status, "Checking what the broker asks you to sign…");
            try {
              const r = await prepare();
              if (mine !== seq) return;
              const why = reason ? reasonField() : null;
              const confirm = h(
                "button",
                {
                  class: "btn confirm " + cls,
                  type: "button",
                  on: {
                    click: async () => {
                      confirm.disabled = true;
                      try {
                        await r.tap(auth, why?.value() || undefined);
                        replace(status, done);
                        refresh();
                      } catch (e) {
                        replace(status, h("p", { class: "error" }, visibleText((e as Error).message)));
                      }
                    },
                  },
                },
                `${verb} with passkey`,
              );
              replace(
                status,
                r.opens ? opensList(r.opens) : null,
                h("details", { class: "signed", open: true }, h("summary", null, "What you sign"), h("pre", null, visibleText(r.detail))),
                why?.el ?? null,
                h("div", { class: "actions" }, h("button", { class: "btn", type: "button", on: { click: () => (seq++, replace(status)) } }, "Cancel"), confirm),
              );
            } catch (e) {
              if (mine === seq) replace(status, h("p", { class: "error" }, visibleText((e as Error).message)));
            } finally {
              b.disabled = false;
            }
          },
        },
      },
      label,
    );
    return b;
  };
}

const when = (ms: number) => h("time", { class: "countdown", "data-until": String(ms), datetime: Number.isFinite(ms) ? new Date(ms).toISOString() : "" }, countdown(ms));

/** The duration and "don't ask again" controls of a release or a group. */
function durationControls(id: string, ttl: number, def: number, indefinite: boolean, cap: number, host: string, path: string, mode: string) {
  const amount = h("input", { type: "number", class: "text num", id: `env-ttl-${id}`, value: String(ttl > 0 ? ttl : def) });
  const ind = h("input", { type: "checkbox", id: `env-ind-${id}` });
  const again = h("select", { class: "text env-standing", id: `env-st-${id}` }, h("option", { value: "0" }, "Just this once"));
  const meaning = h("p", { class: "hint muted env-standing-words" });
  const els: Child[] = [h("label", { for: amount.id }, "TTL seconds ", amount)];
  if (ttl === -1 && indefinite) els.push(h("label", { class: "check", for: ind.id }, ind, " Indefinite (until revoked)"));
  // "Don't ask again": only up to the limit; nothing is preselected.
  const steps = standingChoices(cap);
  if (steps.length) {
    for (const s of steps) again.append(h("option", { value: String(s) }, `Don't ask again for ${hoursWords(s)}`));
    again.addEventListener("change", () => {
      const s = Number(again.value);
      meaning.textContent = s > 0 ? standingWords(s, host, path, mode) : "";
      meaning.className = s > 0 ? "warn env-standing-words" : "hint muted env-standing-words";
    });
    els.push(h("label", { for: again.id }, "Similar requests ", again), meaning);
  } else els.push(h("p", { class: "hint muted env-standing-off" }, "“Don't ask again” is off for this item (Vault → the item → More)."));
  return {
    els,
    ttl: () => (ind.checked ? -1 : Number(amount.value)),
    standing: () => (ind.checked ? 0 : Number(again.value)),
  };
}

/** The approval card for one proposal. Everything from the host (reason, path, title, key
 * names) goes in as text through visibleText. It has no duration, no "don't ask again" and no
 * checkbox: a proposal is decided alone, by a tap of its own. */
export function proposalCard(api: Api, auth: Authenticator, v: SealView, p: EnvProposal, refresh: () => void, files?: FileDelivery): HTMLElement {
  // A proposal this page cannot read is not drawn as one (its words could mislead) and
  // offers no tap; the other cards still render.
  if (!proposalReadable(p)) return h("div", { class: "card env-proposal" }, h("p", { class: "error" }, "A proposal arrived that this page cannot read safely; it cannot be decided here. Reload, or update the page."));
  const w = proposalWords(p),
    status = h("div", { role: "status", class: "env-proposal-status" });
  // Any name may be dropped or stored under another name; a blocked one must be.
  const reviewer = p.operation === "unset" ? null : namesReviewer(p.operation, sentNames(p.operation, p.changes), p.names);
  const names = (label: string, list: string[], cls: string) => (list.length ? [h("dt", null, label), h("dd", { class: "mono " + cls }, visibleText(list.join(", ")))] : []);
  const step = reviewStep(auth, status, refresh);
  // The broker's text is checked against this card before anything is offered to tap.
  const commit = readyStep(auth, "Commit with passkey", refresh, () => envProposalReview(api, v, p, "proposal-commit", location.hostname, reviewer ? reviewer.review() : undefined), reviewer ? [reviewer.el] : []);
  const act = (action: ProposalAction) => (action === "proposal-commit" ? commit.button : step("Discard…", "deny", "Discard", "Discarded.", () => envProposalReview(api, v, p, action, location.hostname), true));
  return approvalCard({
    kind: "Store values",
    host: p.host,
    address: p.address,
    ref: p.ref,
    expires: when(p.expires_at),
    className: "env-proposal",
    setId: p.set,
    attrs: { "data-id": p.id, "data-proposal": p.id },
    what: h("h3", { class: "target env-proposal-who" }, visibleText(w.who)),
    warnings: [
      w.creates ? h("p", { class: "warn env-proposal-creates" }, visibleText(w.creates)) : null,
      h("p", { class: p.operation === "import" ? "warn env-mode" : "env-mode" }, visibleText(w.operation)),
    ],
    more: [
      h(
        "dl",
        { class: "facts env-proposal-changes" },
        names("Added", w.changes.added, "added"),
        names("Replaced", w.changes.replaced, "replaced"),
        names("Removed", w.changes.removed, "removed"),
        names("Other (as sent)", w.changes.other, "other"),
        p.files ? [h("dt", null, "Files"), h("dd", { class: "env-files" }, h("span", { class: "mono" }, visibleText(p.files.join(", "))), " (stored as files: hosts get them only as private files, with --files)")] : [],
        p.changes === "" ? [h("dt", null, "Changes"), h("dd", null, "None: the set stays as it is, at a new revision.")] : [],
        h("dt", null, "Revision"),
        h("dd", null, w.revision),
        h("dt", null, "Commitment"),
        h("dd", { class: "mono commitment" }, p.commitment),
      ),
      w.blocked ? h("p", { class: "warn env-proposal-blocked" }, visibleText(w.blocked)) : null,
      w.settings ? h("p", { class: "warn env-proposal-settings" }, visibleText(w.settings)) : null,
      p.operation === "unset" ? null : fileLines(files, "sent"),
      h("p", { class: "env-proposal-values" }, visibleText(w.values)),
      h("p", { class: "hint muted env-proposal-compare" }, visibleText(w.compare)),
    ],
    reason: h("div", { class: "env-proposal-reason" }, reasonBox(p.reason)),
    controls: [reviewer ? reviewer.el : null],
    actions: [act("proposal-discard"), act("proposal-commit")],
    after: [status, ...commit.after],
  });
}

/** The card for a release a host asked for: pending (approve or deny) or approved (revoke). */
function releaseCard(api: Api, auth: Authenticator, v: SealView, item: Release, cap: number, refresh: () => void, files?: FileDelivery): HTMLElement {
  const status = h("div", { role: "status" });
  const step = reviewStep(auth, status, refresh);
  const released = releasedNames(item);
  const withheld = blockedNames(released);
  const base = {
    host: item.host,
    address: item.address,
    ref: item.id.slice(-6).toUpperCase(),
    className: "env-release",
    setId: item.set,
    attrs: { "data-id": item.id, "data-release": item.id } as Record<`data-${string}`, string>,
    what: h("h3", { class: "target" }, h("bdi", { class: "mono" }, visibleText(item.path)), visibleText(` · revision ${item.revision}`)),
    facts: [
      [h("dt", null, "Keys"), h("dd", { class: "mono env-keys" }, visibleText(released.join(", ")))],
      // A partial release (--only) says so, and names what stays behind.
      item.only ? [h("dt", null, "Only"), h("dd", { class: "env-only" }, visibleText(onlyWords(item)))] : null,
      item.files ? [h("dt", null, "Files"), h("dd", { class: "env-files" }, h("span", { class: "mono" }, visibleText(item.files.join(", "))), " (written as private files, paths in their variables)")] : null,
      [h("dt", null, "Asks for"), h("dd", null, item.ttl_seconds === -1 ? "until revoked (indefinite)" : `${item.ttl_seconds} seconds`)],
    ],
    reason: reasonBox(item.reason),
    after: [status],
  };
  if (item.status !== "pending")
    return approvalCard({
      ...base,
      kind: "Env release · approved",
      warnings: [h("p", { class: "env-mode" }, visibleText(modeWords(item.mode, item.host, released)))],
      actions: [step("Revoke…", "deny", "Revoke", "Applied.", () => envReview(api, v, item, "revoke", 0, location.hostname))],
    });
  const c = durationControls(item.id, item.ttl_seconds, item.default_seconds, item.offers_indefinite, cap, item.host, item.path, item.mode);
  // Ready on the card unless the value leaves aqmas (get) or the request is open-ended: those
  // keep the review step. A duration beyond the soft cap, indefinite, or with "don't ask again"
  // is said next to the button (readyCeremony's alerts), as the review step showed it.
  const approve = item.mode !== "get" && item.ttl_seconds > 0 ? readyStep(auth, "Approve with passkey", refresh, () => envReview(api, v, item, "approve", c.ttl(), location.hostname, c.standing()), c.els) : null;
  return approvalCard({
    ...base,
    kind: "Env release",
    high: item.mode === "get" ? "The value leaves aqmas" : undefined,
    expires: when(item.deadline),
    warnings: [
      h("p", { class: item.mode === "get" ? "warn env-mode" : "env-mode" }, visibleText(modeWords(item.mode, item.host, released))),
      // Blocked names the set holds are never delivered, whatever this approval says.
      withheld.length ? h("p", { class: "warn env-withheld" }, visibleText(`Not delivered (blocked; rename or drop them in the Vault): ${withheld.map((n) => `${n} (${blockReason(n)})`).join(", ")}.`)) : null,
      // Only what this release delivers (with only, the other keys are not released).
      fileLines(files && item.only ? onlyDelivery(files, item.only) : files, item.mode),
    ],
    controls: c.els,
    actions: [step("Deny…", "deny", "Deny", "Applied.", () => envReview(api, v, item, "deny", 0, location.hostname), true), approve ? approve.button : step("Approve…", "approve", "Approve", "Applied.", () => envReview(api, v, item, "approve", c.ttl(), location.hostname, c.standing()))],
    after: [status, ...(approve?.after ?? [])],
  });
}

/** A staged edit from an owner device (a CLI ticket): committed or discarded like a proposal. */
function draftCard(api: Api, auth: Authenticator, v: SealView, item: Draft, refresh: () => void, files?: FileDelivery): HTMLElement {
  const status = h("div", { role: "status" });
  const step = reviewStep(auth, status, refresh);
  // Any name may be dropped or renamed, and a blocked one must be before the commit is signed.
  const names = item.operation !== "unset" ? namesReviewer(item.operation, sentNames(item.operation, item.changes), item.names) : null;
  const commit = readyStep(auth, "Commit with passkey", refresh, () => envReview(api, v, item, "commit", 0, location.hostname, 0, names ? names.review() : undefined), names ? [names.el] : []);
  return approvalCard({
    kind: "Staged edit",
    host: item.host,
    ref: item.id.slice(-6).toUpperCase(),
    expires: when(item.expires_at),
    className: "env-draft",
    setId: item.set,
    attrs: { "data-id": item.id, "data-draft": item.id },
    what: h("h3", { class: "target" }, h("bdi", { class: "mono" }, visibleText(item.path)), visibleText(` · ${item.operation} · revision ${item.revision} → ${item.revision + 1}`)),
    facts: [
      [h("dt", null, "Changes as sent"), h("dd", { class: "mono" }, visibleText(item.changes || "none"))],
      [h("dt", null, "Commitment"), h("dd", { class: "mono commitment" }, item.commitment)],
    ],
    warnings: [item.operation !== "unset" ? fileLines(files, "sent") : null],
    controls: [names ? names.el : null],
    actions: [step("Discard…", "deny", "Discard", "Discarded.", () => envReview(api, v, item, "discard", 0, location.hostname)), commit.button],
    after: [status, ...commit.after],
  });
}

/** One request for several sets: every match listed with its revision and key names, each
 * ticked (untick to leave it out), one duration, one "don't ask again" for all, one tap. */
export function groupCard(api: Api, auth: Authenticator, v: SealView, g: EnvGroup, caps: Record<string, number>, refresh: () => void, files: Record<string, FileDelivery> = {}): HTMLElement {
  if (!groupReadable(g)) return h("div", { class: "card env-group" }, h("p", { class: "error" }, "A multi-set request arrived that this page cannot read safely; it cannot be decided here. Reload, or update the page."));
  const status = h("div", { role: "status" });
  const step = reviewStep(auth, status, refresh);
  const ticks = g.members.map((b) => {
    const x = h("input", { type: "checkbox", id: `env-grp-${g.id}-${b.set}`, checked: true });
    x.value = b.set;
    return x;
  });
  const chosen = () => ticks.filter((x) => x.checked).map((x) => x.value);
  const sel = g.selectors;
  // One "don't ask again" for all: only up to the smallest limit of the sets.
  const cap = g.members.length ? Math.min(...g.members.map((b) => caps[b.set] ?? 0)) : 0;
  const c = durationControls(g.id, g.ttl_seconds, g.members[0]?.default_seconds ?? 3600, g.members.length > 0 && g.members.every((b) => b.offers_indefinite), cap, g.host, `the ${g.members.length} sets`, g.mode);
  const clashNow = h("p", { class: "warn env-group-clash" });
  const redraw = () => {
    const cl = g.mode === "file" ? [] : clashes(g.members.filter((b) => chosen().includes(b.set)));
    clashNow.hidden = !cl.length;
    clashNow.textContent = cl.length ? `${g.mode === "process" ? "aqmas run" : "aqmas checkout-shell"} puts every set into one environment, and these key names are in more than one ticked set: ${cl.join(", ")}. Untick one.` : "";
  };
  for (const x of ticks) x.addEventListener("change", redraw);
  redraw();
  const nothing = g.members.length === 0;
  // Ready on the card as a release is (not get, not open-ended); ticking a set in or out, or a
  // duration, prepares again.
  const approve = !nothing && g.mode !== "get" && g.ttl_seconds > 0 ? readyStep(auth, "Approve with passkey", refresh, () => envGroupReview(api, v, g, "approve", chosen(), c.ttl(), location.hostname, c.standing()), [...ticks, ...c.els]) : null;
  return approvalCard({
    kind: "Env sets",
    host: g.host,
    address: g.address,
    ref: g.ref,
    expires: when(g.deadline),
    className: "env-group",
    attrs: { "data-id": g.id, "data-group": g.id },
    what: h("h3", { class: "target" }, visibleText(nothing ? `${g.host} asks for env sets that match nothing it may ask for` : groupModeWords(g.mode, g.host, g.members.length))),
    warnings: [
      g.over_limit ? h("p", { class: "warn env-group-over" }, `The selectors match more than ${MAX_GROUP_SETS} sets: none is listed and nothing can be approved. Deny, and have the host narrow them.`) : null,
      nothing && !g.over_limit && !g.undeliverable.length ? h("p", { class: "warn env-group-none" }, "The selectors matched no env set this host may ask for (or none deliverable this way). Deny it.") : null,
      g.clash.length ? h("p", { class: "warn" }, visibleText(`As asked, these key names are in more than one set: ${g.clash.join(", ")}.`)) : null,
      g.undeliverable.length ? h("p", { class: "warn env-group-undeliverable" }, visibleText(`Also matched, but left out: aqmas checkout --file cannot deliver ${g.undeliverable.join(", ")} (values that need process delivery, or --quote the host did not ask for). Approving gives the host the others only.`)) : null,
      g.listed ? null : h("p", { class: "hint muted env-group-unlisted" }, "The host has not been told which sets matched (this organisation does not let hosts list): it learns only what you approve."),
    ],
    facts: [
      sel.paths.length ? [h("dt", null, "Paths"), h("dd", { class: "mono" }, visibleText(sel.paths.join(", ")))] : null,
      sel.globs.length ? [h("dt", null, "Globs"), h("dd", { class: "mono" }, visibleText(sel.globs.join(", ")))] : null,
      sel.regex ? [h("dt", null, "Regex"), h("dd", { class: "mono" }, visibleText(sel.regex))] : null,
      [h("dt", null, "Asks for"), h("dd", null, g.ttl_seconds === -1 ? "until revoked (indefinite)" : `${g.ttl_seconds} seconds`)],
    ],
    more: [
      nothing
        ? null
        : h(
            "ul",
            { class: "env-group-members" },
            g.members.map((b, i) =>
              h(
                "li",
                { "data-set": b.set },
                h("label", { class: "check", for: ticks[i]!.id }, ticks[i]!, " ", h("bdi", { class: "mono" }, visibleText(b.path)), visibleText(` · revision ${b.revision}`)),
                h("p", { class: "mono muted" }, visibleText(b.names.join(", "))),
                blockedNames(b.names).length ? h("p", { class: "warn" }, visibleText(`Not delivered (blocked): ${blockedNames(b.names).join(", ")}.`)) : null,
                fileLines(files[`${g.id}/${b.set}`], g.mode),
              ),
            ),
          ),
    ],
    reason: reasonBox(g.reason),
    controls: nothing ? [] : [...c.els, clashNow],
    actions: [step("Deny…", "deny", "Deny", "Denied.", () => envGroupReview(api, v, g, "deny", [], 0, location.hostname), true), nothing ? null : approve ? approve.button : step("Approve…", "approve", "Approve", "Applied.", () => envGroupReview(api, v, g, "approve", chosen(), c.ttl(), location.hostname, c.standing()))],
    after: [status, ...(approve?.after ?? [])],
  });
}

export function envPanel(
  api: Api,
  auth: Authenticator,
  v: SealView,
  state: EnvState,
  cat: Catalogue | null | undefined,
  refresh: () => void,
) {
  const box = h("div", { class: "env-cards" }),
    review = h("div", { role: "status" });
  const button = (s: string, f: () => Promise<void>) =>
    h(
      "button",
      {
        class: "btn",
        type: "button",
        on: {
          click: async (ev) => {
            const el = ev.currentTarget as HTMLButtonElement;
            el.disabled = true;
            try {
              await f();
            } catch (e) {
              replace(review, visibleText((e as Error).message));
            } finally {
              el.disabled = false;
            }
          },
        },
      },
      s,
    );
  for (const org of cat?.organisations ?? [])
    for (const service of org.services)
      for (const set of service.sets.filter((s) => s.kind === "env-set" && !s.archived)) {
        const path = [org.slug, service.slug, set.slug].join("/");
        const g = h("article", { class: "card" }, h("h3", null, visibleText(path + ` · revision ${set.revision}`)));
        for (const host of org.hosts.filter((h) => h.active && h.class === "owner-device"))
          for (const op of ["import", "put", "unset"])
            g.append(
              button(`Ticket for ${op} from ${host.name}`, async () => {
                const res = await api.envPost!<{ ticket: string }>("ticket", { path, operation: op, enrollment: host.enrollment });
                replace(review, "Enter this one-use ticket at the trusted CLI prompt (expires in 5 minutes): ", h("code", null, res.ticket));
              }),
            );
        box.append(g);
      }
  // Waiting ones first (an approved release stays listed, to revoke, until it ends), as on the
  // signature and GitHub cards. The Approvals page orders envItems itself.
  // What hosts ask for, one list newest first whatever its kind; then the owner's own edits
  // staged from the CLI (latest expiry first), then the rules.
  const items = envItems(api, auth, v, state, refresh);
  const drafts = new Set(state.drafts.map((d) => d.id)), rules = new Set((state.standing ?? []).map((r) => `rule-${r.id}`));
  const asked = items.filter((x) => !drafts.has(x.id) && !rules.has(x.id));
  const rank = (x: QueueItem) => (x.waiting ? 0 : 1);
  const expiry = new Map(state.drafts.map((d) => [d.id, d.expires_at]));
  for (const x of asked.sort((a, b) => rank(a) - rank(b) || newestFirst(a, b))) box.append(x.card());
  for (const x of items.filter((x) => drafts.has(x.id)).sort((a, b) => expiry.get(b.id)! - expiry.get(a.id)!)) box.append(x.card());
  for (const x of items.filter((x) => rules.has(x.id)).sort(newestFirst)) box.append(x.card());
  box.append(review);
  return box;
}

/** Env releases hosts asked for (single and multi-set), values hosts propose, the owner's own
 * edits staged from the CLI and the "don't ask again" rules, as Approvals page items (a rule's
 * ID is its release's, so its item is `rule-` and that ID). A staged
 * edit waits for its commit; it is dated from when it was staged (5 minutes before it ends: its
 * ID is random, not a ULID). */
/** A staged edit lives this long (the broker's envsets.go). */
const DRAFT_LIFE_MS = 5 * 60_000;

export function envItems(api: Api, auth: Authenticator, v: SealView, state: EnvState, refresh: () => void): QueueItem[] {
  const caps = state.standing_caps ?? {};
  const files = state.file_delivery ?? {};
  const rule = (st: Standing) => {
    const status = h("div", { role: "status" });
    const step = reviewStep(auth, status, refresh);
    const g = h(
      "article",
      { class: "card env-rule" },
      h("h3", null, visibleText(`${st.path} · ${st.host} · don't ask again`)),
      h("p", { class: "muted" }, visibleText(`${modeWords(st.mode, st.host, releasedNames(st))}${st.only ? " " + onlyWords(st) : ""} Approved without asking until ${new Date(st.expires_at).toLocaleString("en-GB")}; used ${st.uses} time${st.uses === 1 ? "" : "s"} so far.`)),
      h("div", { class: "actions" }, step("Revoke…", "deny", "Revoke", "Applied.", () => envStandingRevoke(api, v, st, location.hostname))),
      status,
    );
    g.setAttribute("data-rule", st.id);
    return g;
  };
  return [
    ...(state.groups ?? []).map((g) => ({ id: g.id, at: askedAt(g.id), waiting: g.status === "pending", data: g, card: () => groupCard(api, auth, v, g, caps, refresh, files) })),
    ...(state.proposals ?? []).map((p) => ({ id: p.id, at: askedAt(p.id), waiting: p.status === "pending", data: p, card: () => proposalCard(api, auth, v, p, refresh, files[p.id]) })),
    ...state.releases.map((item) => ({ id: item.id, at: askedAt(item.id), waiting: item.status === "pending", data: item, card: () => releaseCard(api, auth, v, item, caps[item.set] ?? 0, refresh, files[item.id]) })),
    ...state.drafts.map((item) => ({ id: item.id, at: askedAt(item.id, item.expires_at - DRAFT_LIFE_MS), waiting: true, data: item, card: () => draftCard(api, auth, v, item, refresh, files[item.id]) })),
    ...(state.standing ?? []).map((st) => ({ id: `rule-${st.id}`, at: askedAt(st.id, st.created_at), waiting: false, data: st, card: () => rule(st) })),
  ];
}
