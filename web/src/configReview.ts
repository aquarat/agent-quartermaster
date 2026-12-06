// Settings → Configuration (docs/ORGANISATIONS.md "Configuration changes", docs/API.md
// "Configuration change review"). A cut-over broker whose configuration file no longer matches
// the pinned fingerprint holds back what changed; this card shows the exact difference and
// re-pins with one passkey tap over exactly that difference and both fingerprints (on a sealed
// broker the tap opens the SSH CA for an instant: it signs the history row). Never a window,
// batch or "don't ask again": its own endpoint, one tap.
import type { Api } from "./api";
import { h, replace } from "./dom";
import { explainError } from "./flows";
import { absoluteTime, isPlainName, visibleText } from "./format";
import { checkTap, type Review } from "./review";
import type { Authenticator } from "./webauthn";

export interface FieldChange {
  key: string;
  /** JSON text of the value in the fingerprinted form; "" = not set. */
  old: string;
  new: string;
}
export interface ConfigReview {
  pinned_sha256: string;
  config_sha256: string;
  pinned_verified: boolean;
  complete: boolean;
  targets: { name: string; change: "added" | "removed" | "changed"; fields: FieldChange[] }[];
  sections: { section: string; fields: FieldChange[] }[];
  effects: { path: string; effect: "add" | "archive" | "revise" }[];
  held: { targets: string[]; all_targets: boolean; cloudflare: boolean; ttl: boolean };
  /** The SSH sets the re-pin removes from every command template (signed; absent when none):
   * archived targets and targets whose own definition changed, never for [ttl] alone. */
  command_templates?: string[];
}
/** GET /api/ui/config/review. */
export interface ConfigView {
  pinned_sha256: string;
  repins: number;
  last_repin_at: string | null;
  restart_required: boolean;
  review: ConfigReview | null;
}

export interface ConfigReviewDeps {
  api: Api;
  auth: Authenticator;
  /** The sealed broker's installation and epoch (absent on an unsealed broker). */
  seal?: { installation: string; epoch: string } | null;
  refresh(): void;
  /** The relying party id (default location.hostname). */
  rp?: string;
}

/** The canonical the page expects for this review, before issued_at and nonce. */
export function expectedRepin(r: ConfigReview, seal?: { installation: string; epoch: string } | null): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: "config", action: "repin", id: r.config_sha256, review: JSON.stringify(r) };
  if (seal) Object.assign(m, { installation: seal.installation, epoch: seal.epoch });
  return m;
}

const SECTION_TITLES: Record<string, string> = {
  ttl: "[ttl]",
  cloudflare: "[cloudflare]",
  cloudflare_scopes: "Cloudflare scopes (effective)",
};
const CHANGE_WORDS = { added: "Added", removed: "Removed", changed: "Changed" } as const;
const EFFECT_WORDS = {
  add: "added (a set of that name removed earlier comes back with the default policy: its old auto-approval and duration settings are not restored)",
  archive: "archived",
  revise: "new revision",
} as const;
/** Keys whose values name something an agent or a server sees: look-alike letters matter. */
const NAME_KEYS = new Set(["address", "aliases", "principal", "forgejo_user", "users"]);

const value = (key: string, v: string) => {
  if (v === "") return h("span", { class: "muted" }, "(not set)");
  const shown = h("code", null, visibleText(v));
  return key === "max_ttl_seconds" && v === "0" ? h("span", null, shown, " ", h("span", { class: "muted" }, "(the global maximum)")) : shown;
};

/** The strings inside a JSON value ("\"a\"", "[\"a\",\"b\"]"). */
function strings(v: string): string[] {
  if (!v) return [];
  try {
    const x: unknown = JSON.parse(v);
    return (Array.isArray(x) ? x : [x]).filter((s): s is string => typeof s === "string");
  } catch {
    return [v];
  }
}

/** Warnings for one target's change: look-alike names, a host key that is not pinned. */
function targetWarnings(name: string, change: string, fields: FieldChange[]): string[] {
  const out: string[] = [];
  if (!isPlainName(name)) out.push(`The target name ${visibleText(name)} contains unusual characters: check it letter by letter.`);
  for (const f of fields) {
    if (!NAME_KEYS.has(f.key)) continue;
    for (const s of strings(f.new)) {
      // A principal is user@name: check both halves.
      if (!s.split("@").every(isPlainName)) out.push(`The new ${f.key} ${visibleText(s)} contains unusual characters: check it letter by letter.`);
    }
  }
  const key = fields.find((f) => f.key === "host_key");
  if (change === "added" ? !key || key.new === "" : !!key && key.new === "") {
    out.push("host_key is not set: the host key is not pinned, so the first key the server presents will be trusted.");
  }
  if (unbinds(fields)) {
    out.push("source_address = false: certificates for this target will work from any address, up to 1 h. Whoever obtains a copy of one can use it from anywhere until it expires. Every certificate needs its own tap.");
  }
  if (fields.some((f) => f.key === "exec_helper_user_owned" && f.new === "true")) {
    out.push("exec_helper_user_owned = true: the exec helper is a file the login account can replace, so a command approved for this target (or anything else running as that account) could change what later exec certificates run.");
  }
  return out;
}

/** The change turns source-address binding off for this target. */
const unbinds = (fields: FieldChange[]) => fields.some((f) => f.key === "source_address" && f.new === "false");

function fieldTable(fields: FieldChange[], explicit: FieldChange[] = [], note: (f: FieldChange) => string | null = () => null, cols: [string, string] = ["Pinned", "In the file now"]): HTMLElement {
  return h(
    "table",
    { class: "config-diff" },
    h("thead", null, h("tr", null, h("th", null, "Key"), h("th", null, cols[0]), h("th", null, cols[1]))),
    h(
      "tbody",
      null,
      [...fields, ...explicit].map((f) => {
        const n = note(f);
        return h("tr", { "data-key": f.key }, h("td", null, h("code", null, visibleText(f.key))), h("td", null, value(f.key, f.old)), h("td", null, value(f.key, f.new), n && h("span", { class: "muted implied" }, " ", n)));
      }),
    ),
  );
}

function heldLine(r: ConfigReview): string {
  const parts: string[] = [];
  if (r.held.all_targets) parts.push("every SSH target");
  else if (r.held.targets.length) parts.push(`SSH target${r.held.targets.length === 1 ? "" : "s"} ${r.held.targets.join(", ")}`);
  if (r.held.cloudflare) parts.push("Cloudflare");
  const lines: string[] = [];
  if (parts.length) lines.push(`Held back until you approve: ${parts.join(" and ")}. Agents asking for them are told that you must review a configuration change; you can still deny and revoke SSH access to them. Everything else is served as usual.`);
  if (r.held.ttl) lines.push("[ttl] changed: the pinned values stay in use everywhere (grant limits, expiries, the bastion's caps) until you approve and aqmasd restarts.");
  return lines.length ? lines.join(" ") : "Nothing is held back.";
}

/** One line about the pin and its reviewed history. */
export function configPinSummary(v: ConfigView): HTMLElement {
  const last = v.last_repin_at ? `, last ${absoluteTime(v.last_repin_at)}` : "";
  return h(
    "p",
    { class: "config-pin" },
    "Pinned configuration ",
    h("code", { class: "fp" }, v.pinned_sha256),
    `: ${v.repins === 0 ? "as at the switch to organisations" : `re-pinned ${v.repins} time${v.repins === 1 ? "" : "s"}${last}`}.`,
    v.restart_required ? h("strong", null, " Restart aqmasd to apply the last approved change.") : null,
  );
}

/** One review's target changes and what approving does, as the review card shows them (an SSH
 * target added or removed on the page signs the same review). */
export function reviewTargets(r: ConfigReview): HTMLElement[] {
  const out: HTMLElement[] = r.targets.map((t) => {
    const warnings = targetWarnings(t.name, t.change, t.fields);
    return h(
      "section",
      { class: `config-target ${t.change}`, "data-target": t.name },
      h("h4", null, `${CHANGE_WORDS[t.change]} SSH target `, h("bdi", null, visibleText(t.name))),
      warnings.map((w) => h("p", { class: "warn" }, w)),
      fieldTable(t.fields, [], () => null, ["Now", "After approving"]),
    );
  });
  if (r.effects.length > 0)
    out.push(
      h(
        "section",
        { class: "config-effects" },
        h("h4", null, "What approving does"),
        h("ul", null, r.effects.map((e) => h("li", { "data-effect": e.effect }, h("code", null, visibleText(e.path)), ": ", EFFECT_WORDS[e.effect] ?? visibleText(e.effect)))),
      ),
    );
  return out;
}

/** The review card. */
export function configReviewCard(r: ConfigReview, deps: ConfigReviewDeps): HTMLElement {
  const status = h("div", { role: "status" });
  const go = h("button", { type: "button", class: "btn approve" }, "Approve this configuration…");
  go.onclick = async () => {
    go.disabled = true;
    replace(status);
    try {
      const b = await deps.api.configPost!<Review>("challenge", { pinned_sha256: r.pinned_sha256, config_sha256: r.config_sha256 });
      // The text the passkey signs must be exactly the difference shown on this card; on a
      // sealed broker the tap opens the SSH CA, which signs the history row.
      const tap = await checkTap(b, expectedRepin(r, deps.seal), deps.rp ?? location.hostname, { allowOpen: !!deps.seal });
      const out = await deps.api.configPost!<{ ok: boolean; restart_required?: boolean }>("finish", { challenge_id: b.challenge_id, ...(await tap.sign(deps.auth)) });
      replace(status, h("p", null, out.restart_required ? "Approved. Restart aqmasd to apply it." : "Approved: the new configuration is pinned and served."));
      deps.refresh();
    } catch (e) {
      replace(status, h("p", { class: "error" }, visibleText(explainError(e))));
    } finally {
      go.disabled = false;
    }
  };
  return h(
    "article",
    { class: "card config-review", "data-config": r.config_sha256 },
    h("h3", null, "Configuration changed"),
    h("p", null, "aqmasd's configuration file differs from the configuration you pinned. Check every difference below; approving pins the file as it is now."),
    h("p", { class: "held" }, heldLine(r)),
    !r.pinned_verified &&
      h("p", { class: "warn" }, "The pinned configuration could not be read back exactly (a different aqmas version encodes it differently): everything it covers is held back, and approving starts every SSH target and Cloudflare on a new revision."),
    !r.complete && h("p", { class: "warn" }, "This difference cannot be shown completely, so it cannot be approved. Restore the reviewed configuration file and restart aqmasd."),
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Pinned fingerprint"),
      h("dd", null, h("code", { class: "fp" }, r.pinned_sha256)),
      h("dt", null, "New fingerprint"),
      h("dd", null, h("code", { class: "fp" }, r.config_sha256)),
    ),
    r.targets.map((t) => {
      const warnings = targetWarnings(t.name, t.change, t.fields);
      // An added target without a host key: shown as a row, not left out.
      const explicit = t.change === "added" && !t.fields.some((f) => f.key === "host_key") ? [{ key: "host_key", old: "", new: "" }] : [];
      return h(
        "section",
        { class: `config-target ${t.change}`, "data-target": t.name },
        h("h4", null, `${CHANGE_WORDS[t.change]} SSH target `, h("bdi", null, visibleText(t.name))),
        warnings.map((w) => h("p", { class: "warn" }, w)),
        // The one-hour cap source_address = false implies when max_ttl_seconds is not set.
        fieldTable(t.fields, explicit, (f) => (f.key === "max_ttl_seconds" && f.new === "3600" && unbinds(t.fields) ? "(implied by source_address = false unless set in the file)" : null)),
      );
    }),
    r.sections.map((s) => h("section", { class: "config-section", "data-section": s.section }, h("h4", null, SECTION_TITLES[s.section] ?? visibleText(s.section)), fieldTable(s.fields))),
    r.effects.length > 0 &&
      h(
        "section",
        { class: "config-effects" },
        h("h4", null, "What approving does"),
        h("p", { class: "muted" }, "Approvals, auto-approvals (\"don't ask again\" rules and command templates) and grants made for these end; agents ask again."),
        h("ul", null, r.effects.map((e) => h("li", { "data-effect": e.effect }, h("code", null, visibleText(e.path)), ": ", EFFECT_WORDS[e.effect] ?? visibleText(e.effect)))),
        r.command_templates?.length
          ? h(
              "div",
              { class: "config-templates" },
              h("p", { class: "warn" }, "Removed from every command template that names them (a template left without a target is deleted; add them back with a signed template change if they still apply):"),
              h("ul", null, r.command_templates.map((p) => h("li", null, h("code", null, visibleText(p))))),
            )
          : null,
      ),
    h(
      "p",
      { class: "muted" },
      "Not what you intended? Restore /etc/aqmas/config.toml to the reviewed version and restart aqmasd: the broker never edits its own configuration. A change of the CA or of the approval address cannot be approved here; aqmasd refuses to start with one.",
    ),
    r.complete && h("div", { class: "actions" }, go),
    status,
  );
}
