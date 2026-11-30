// Settings → Configuration changed (docs/ORGANISATIONS.md "Configuration changes",
// docs/API.md "Configuration change review"). A cut-over broker whose configuration file no
// longer matches the pinned fingerprint holds back what changed; this card shows the exact
// difference and re-pins with one passkey tap over exactly that difference and both
// fingerprints. Never a window, batch or "don't ask again": its own endpoint, one tap.
import type { Api } from "./api";
import { h, replace } from "./dom";
import { explainError } from "./flows";
import { visibleText } from "./format";
import { checkReview, type Review } from "./review";
import { type Authenticator, encodeAssertion } from "./webauthn";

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
  targets: { name: string; change: "added" | "removed" | "changed"; fields: FieldChange[] }[];
  sections: { section: string; fields: FieldChange[] }[];
  effects: { path: string; effect: "add" | "archive" | "revise" }[];
  held: { targets: string[]; all_targets: boolean; cloudflare: boolean };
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
  add: "added (or restored)",
  archive: "archived",
  revise: "new revision",
} as const;

const value = (v: string) => (v === "" ? h("span", { class: "muted" }, "(not set)") : h("code", null, visibleText(v)));

function fieldTable(fields: FieldChange[]): HTMLElement {
  return h(
    "table",
    { class: "config-diff" },
    h("thead", null, h("tr", null, h("th", null, "Key"), h("th", null, "Pinned"), h("th", null, "In the file now"))),
    h(
      "tbody",
      null,
      fields.map((f) => h("tr", { "data-key": f.key }, h("td", null, h("code", null, visibleText(f.key))), h("td", null, value(f.old)), h("td", null, value(f.new)))),
    ),
  );
}

function heldLine(r: ConfigReview): string {
  const parts: string[] = [];
  if (r.held.all_targets) parts.push("every SSH target");
  else if (r.held.targets.length) parts.push(`SSH target${r.held.targets.length === 1 ? "" : "s"} ${r.held.targets.join(", ")}`);
  if (r.held.cloudflare) parts.push("Cloudflare");
  return parts.length ? `Held back until you approve: ${parts.join(" and ")}. Agents asking for them are told that you must review a configuration change. Everything else is served as usual.` : "Nothing is held back.";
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
      // The text the passkey signs must be exactly the difference shown on this card.
      const opts = await checkReview(b, expectedRepin(r, deps.seal), deps.rp ?? location.hostname);
      const out = await deps.api.configPost!<{ ok: boolean; restart_required?: boolean }>("finish", { challenge_id: b.challenge_id, assertion: encodeAssertion(await deps.auth.get(opts)) });
      replace(status, h("p", null, out.restart_required ? "Approved. Restart aqmasd to serve Cloudflare with the new configuration." : "Approved: the new configuration is pinned and served."));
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
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Pinned fingerprint"),
      h("dd", null, h("code", { class: "fp" }, r.pinned_sha256)),
      h("dt", null, "New fingerprint"),
      h("dd", null, h("code", { class: "fp" }, r.config_sha256)),
    ),
    r.targets.map((t) =>
      h("section", { class: `config-target ${t.change}`, "data-target": t.name }, h("h4", null, `${CHANGE_WORDS[t.change]} SSH target `, h("bdi", null, visibleText(t.name))), fieldTable(t.fields)),
    ),
    r.sections.map((s) => h("section", { class: "config-section", "data-section": s.section }, h("h4", null, SECTION_TITLES[s.section] ?? visibleText(s.section)), fieldTable(s.fields))),
    r.effects.length > 0 &&
      h(
        "section",
        { class: "config-effects" },
        h("h4", null, "What approving does"),
        h("p", { class: "muted" }, "Approvals, auto-approvals and grants made for these end; agents ask again."),
        h("ul", null, r.effects.map((e) => h("li", { "data-effect": e.effect }, h("code", null, visibleText(e.path)), ": ", EFFECT_WORDS[e.effect] ?? visibleText(e.effect)))),
      ),
    h(
      "p",
      { class: "muted" },
      "Not what you intended? Restore /etc/aqmas/config.toml to the reviewed version and restart aqmasd: the broker never edits its own configuration. A change of the CA or of the approval address cannot be approved here; aqmasd refuses to start with one.",
    ),
    h("div", { class: "actions" }, go),
    status,
  );
}
