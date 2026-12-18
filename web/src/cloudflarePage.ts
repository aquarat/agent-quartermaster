// Cloudflare on the page (decision 261203-141315-01, docs/CLOUDFLARE.md §8.1): the guided
// setup of the personal item (#/vault/new-cloudflare-personal; other items are cfItemsPage.ts),
// the item view of personal/dns-cdn/proxy with its token's facts, Look up, Configure, Replace and Remove, and
// the configuration editor. Every check of a text is in cfweb.ts; this file only draws. The
// pasted token lives in a password input and is cleared as soon as it is sealed.
import { type Child, append, h, replace } from "./dom";
import { absoluteTime, ago, visibleText as vt } from "./format";
import {
  type CFAction,
  type CFApplied,
  type CFDenyLists,
  type CFListEntry,
  type CFDiscovery,
  type CFNamed,
  type CFObjects,
  type CFScopeDefault,
  type CFWebConfig,
  type CFWebView,
  DANGEROUS_WORDS,
  LEAVE_OUT,
  PERMISSIONS,
  type Pasted,
  cfChange,
  cfCheck,
  emptyConfig,
  expiryNote,
  normalConfig,
  tokenTemplateURL,
} from "./cfweb";
import type { SealView } from "./sealPanel";
import { btn, ceremony, type VaultHost } from "./vaultPage";

const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));
const PERSONAL = "The personal Cloudflare item belongs to the personal organisation: hosts admitted to it may ask for its scopes without naming an item. Other Cloudflare tokens are items of their own, in any organisation (Vault → Add item → Cloudflare API token).";

function link(text: Child, href: string): HTMLAnchorElement {
  const a = h("a", { class: "btn small gh-link" }, text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noreferrer noopener";
  return a;
}
function inPage(text: string, href: string): HTMLAnchorElement {
  const a = h("a", null, text);
  a.href = href;
  return a;
}
const lines = (el: HTMLTextAreaElement) => el.value.split("\n").map((x) => x.trim()).filter(Boolean);
const area = (id: string, values: readonly string[], placeholder: string) => {
  const t = h("textarea", { class: "text mono", id, spellcheck: "false", placeholder });
  t.rows = 3;
  t.value = values.join("\n");
  return t;
};
const field = (label: string, el: HTMLElement, hint?: string) => h("div", { class: "field" }, h("label", { for: el.id }, label), el, hint ? h("p", { class: "hint muted" }, hint) : null);
/** The question at the upgrade (Forgejo #25): a broker upgraded from a release with a built-in
 * deny-list keeps it as a preset until the owner keeps it (deny_preset "on") or turns it off.
 * choose is undefined where the page cannot change the configuration (the file's). */
export function presetNotice(lists: CFDenyLists | undefined, c: CFWebConfig | null, choose?: (v: "on" | "off") => void): HTMLElement | null {
  if (!lists?.legacy_preset || !c || c.deny_preset) return null;
  return h(
    "div",
    { class: "card warn cf-preset-notice", role: "note" },
    h("p", null, h("strong", null, "aqmas no longer refuses Cloudflare calls on a list of its own. "), "Agents may ask for any call and you decide on the card; only the calls you list are refused outright. This item still refuses the former built-in list below, kept as a preset because this broker was upgraded: keep it, or turn it off. Either way, calls that create or return a credential (API tokens, tunnel tokens, R2 keys, ...) can only be granted on a card of their own, never under cf.admin."),
    listBox("The former built-in list", lists.preset, true),
    choose
      ? h("div", { class: "actions start" }, btn("Keep it as the preset…", "approve small", () => choose("on")), btn("Turn it off…", "deny small", () => choose("off")))
      : h("p", { class: "hint" }, "This configuration is in the configuration file: add deny_preset = \"on\" (keep) or \"off\" to [cloudflare] and review the change in Settings → Configuration."),
  );
}
/** A built-in list (the preset, the exact-call-only calls) as a closed list of entries. */
export const listBox = (title: string, xs: CFListEntry[] | undefined, open = false): HTMLElement | null => {
  if (!xs?.length) return null;
  const d = h("details", { class: "cf-list" }, h("summary", null, `${title} (${xs.length})`), h("ul", { class: "mono small" }, xs.map((x) => h("li", null, vt(x.entry), h("span", { class: "muted" }, " · ", vt(x.reason))))));
  d.open = open;
  return d;
};

// ---- the token: what to make on Cloudflare ----

function tokenHowTo(): HTMLElement {
  const date = new Date().toISOString().slice(0, 10);
  const name = `aqmas proxy parent, ${date}`;
  return h(
    "div",
    { class: "cf-howto" },
    h(
      "ol",
      { class: "gh-howto" },
      h("li", null, link("Open Cloudflare: new user API token ↗", tokenTemplateURL("user", name)), " (recommended) or ", link("an account-owned token ↗", tokenTemplateURL("account", name)), ". Cloudflare's form opens with the permissions it knows by short name ticked; tick the rest from the list below."),
      h("li", null, "Resources: the account aqmas works in, and its zones: “All zones from an account” → that account. aqmas offers every zone the token reaches, ticked; you can untick any."),
      h("li", null, h("strong", null, "Client IP address filtering:"), " add the bastion's public egress address. aqmas cannot see the token's filter or its own public address, so this is yours to set; it means a copy of the token is useless anywhere else."),
      h("li", null, "TTL: none, or a year (aqmas reminds you ten days before a reported expiry)."),
      h("li", null, "“Create token”, copy it, paste it below. Cloudflare shows it only once."),
    ),
    permissionsBox(),
  );
}

/** The permissions the proxy parent needs (ticked in Cloudflare's link or by hand), and what to
 * leave out. */
export function permissionsBox(open = true): HTMLElement {
  return h(
    "div",
    { class: "cf-perms-box" },
    h("details", { class: "cf-perms", open }, h("summary", null, "The permissions (docs/CLOUDFLARE.md §8)"), h("table", { class: "cf-perm-table" }, h("thead", null, h("tr", null, h("th", null, "Level"), h("th", null, "Permission"), h("th", null, "For"), h("th", null, "In the link"))), h("tbody", null, PERMISSIONS.map((p) => h("tr", null, h("td", null, p.level), h("td", null, p.name), h("td", { class: "muted" }, p.why), h("td", null, p.key ? "ticked" : h("strong", null, "tick by hand"))))))),
    h("p", { class: "hint" }, h("strong", null, "Leave out: "), LEAVE_OUT.join(", "), ". Cloudflare renames permissions now and then: if a name differs, take the closest one."),
  );
}

// ---- the configuration editor ----

interface ObjectsBox {
  el: HTMLElement;
  /** The ticked rows: what agents may name. */
  read(): CFNamed[];
  /** Rows for what Cloudflare lists and the configuration does not name, and a mark on what
   * it names that Cloudflare no longer lists. */
  offer(listed: CFNamed[], gone: CFNamed[], how: OfferHow): void;
}
/** How a discovery's new objects arrive in the editor: at a setup ticked (everything the
 * token reaches is the default), after a Look up unticked and marked new (a zone the token
 * gained is never added by itself), or ticked and marked new ("Add them…"). */
export type OfferHow = "setup" | "offer" | "add";
const NEW_MARK = "new: Cloudflare lists it";
const GONE_MARK = "Cloudflare no longer lists it";

function objectsBox(id: string, what: string, initial: CFNamed[]): ObjectsBox {
  const body = h("tbody");
  const rows: { on: HTMLInputElement; name: HTMLInputElement; oid: HTMLInputElement; mark: HTMLElement; tr: HTMLElement }[] = [];
  const count = h("span", { class: "muted cf-count", role: "status" });
  const recount = () => (count.textContent = rows.length ? `${rows.filter((r) => r.on.checked).length} of ${rows.length} ticked` : "none");
  const add = (n: string, i: string, on = true, note = "") => {
    if (i && rows.some((r) => r.oid.value.trim() === i)) return;
    const box = h("input", { type: "checkbox", "aria-label": `Agents may name this ${what}` });
    box.checked = on;
    box.addEventListener("change", recount);
    const name = h("input", { type: "text", class: "text mono", maxlength: "253", spellcheck: "false", "aria-label": `${what} name` });
    const oid = h("input", { type: "text", class: "text mono", maxlength: "64", spellcheck: "false", "aria-label": `${what} ID` });
    name.value = n;
    oid.value = i;
    const row = { on: box, name, oid, mark: h("td", { class: "muted cf-obj-mark" }, note), tr: h("tr") };
    append(row.tr, [h("td", null, box), h("td", null, name), h("td", null, oid), row.mark, h("td", null, btn("Remove", "small", () => (row.tr.remove(), rows.splice(rows.indexOf(row), 1), recount())))]);
    rows.push(row);
    body.append(row.tr);
  };
  for (const o of initial) add(o.name, o.id);
  recount();
  const tickAll = (on: boolean) => () => {
    for (const r of rows) r.on.checked = on;
    recount();
  };
  const el = h(
    "div",
    { class: "field cf-objects", id },
    h("p", { class: "cf-objects-head" }, h("strong", null, `${what[0]!.toUpperCase()}${what.slice(1)}s agents may name`), " ", count),
    h("table", { class: "cf-object-table" }, h("thead", null, h("tr", null, h("th", null, "Named"), h("th", null, "Name agents use"), h("th", null, "Cloudflare ID"), h("th"), h("th"))), body),
    h("div", { class: "actions start" }, btn(`Add a ${what} by ID`, "small", () => (add("", ""), recount())), btn("Tick all", "small", tickAll(true)), btn("Untick all", "small", tickAll(false))),
  );
  return {
    el,
    read: () => rows.filter((r) => r.on.checked).map((r) => ({ name: r.name.value.trim(), id: r.oid.value.trim() })),
    offer(listed, gone, how) {
      for (const o of listed) add(o.name, o.id, how !== "offer", how === "setup" ? "" : NEW_MARK);
      for (const g of gone) for (const r of rows) if (r.oid.value.trim() === g.id) r.mark.textContent = GONE_MARK;
      recount();
    },
  };
}

export interface ConfigEditor {
  el: HTMLElement;
  read(): CFWebConfig;
  /** What a discovery or Look up found: its new objects as rows (how: OfferHow), what is gone marked. */
  discovered(d: CFDiscovery, how: OfferHow): void;
}

/** Everything of the configuration but the account (that comes with the token). */
export function configEditor(account: string, initial: CFWebConfig | null, scopes: CFScopeDefault[], approvalHost: string, opts: { railsLocked?: Child; railsNote?: Child; lists?: CFDenyLists } = {}): ConfigEditor {
  const c = initial ?? { ...emptyConfig(account), protected_access_hostnames: approvalHost ? [approvalHost] : [] };
  const el = h("div", { class: "cf-editor" });
  const zones = objectsBox("cf-zones", "zone", c.zones);
  const tunnels = objectsBox("cf-tunnels", "tunnel", c.tunnels);
  const d1 = objectsBox("cf-d1", "D1 database", c.d1_databases);
  const partial = h("div", { class: "cf-partial" });
  const bindings = area("cf-bindings", c.worker_bindings.map((b) => `${b.script ? "worker " + b.script : "pages " + b.pages_project}: ${b.allow.join(" ")}`), "worker hello: d1:app-db r2:assets\npages site: d1:app-db");
  const pah = area("cf-pah", c.protected_access_hostnames, "id.example.com");
  const pdn = area("cf-pdn", c.protected_dns_names, "id.example.com");
  const origin = h("input", { type: "text", class: "text mono", id: "cf-origin", placeholder: "https://192.0.2.10:443", spellcheck: "false" });
  origin.value = c.traefik_origin;
  const plain = area("cf-plain", c.traefik_plain_origins, "http://192.0.2.10");
  const email = area("cf-email", c.email_forward_allow, "owner@example.net");
  // The account's guard rails, when another item's (or the personal item's) decide them.
  if (opts.railsLocked) for (const el of [pah, pdn, origin, plain, email]) el.readOnly = true;
  // Scope limits: narrowing only; the defaults are shown beside each.
  const scopeRows = scopes.map((s) => {
    const o = c.scopes[s.name];
    const dis = h("input", { type: "checkbox", "aria-label": `Turn ${s.name} off` });
    dis.checked = !!o?.disabled;
    const noAuto = h("input", { type: "checkbox", "aria-label": `No auto-approval for ${s.name}` });
    noAuto.checked = !!o?.no_auto_approve;
    noAuto.disabled = !s.auto_approve;
    const noStand = h("input", { type: "checkbox", "aria-label": `No "approve similar" for ${s.name}` });
    noStand.checked = !!o?.no_standing;
    noStand.disabled = !s.standing_allowed;
    const max = h("input", { type: "number", class: "text narrow", "aria-label": `Longest grant of ${s.name} in minutes` });
    max.min = "0";
    max.max = String(s.max_ttl_seconds / 60);
    max.value = o?.max_ttl_seconds ? String(o.max_ttl_seconds / 60) : "";
    const deny = h("input", { type: "text", class: "text mono", "aria-label": `Extra deny entries of ${s.name}`, placeholder: "METHOD /path, …", spellcheck: "false" });
    deny.value = (o?.extra_deny ?? []).join(", ");
    const tr = h("tr", null, h("td", { class: "mono" }, s.name), h("td", null, dis), h("td", null, noAuto), h("td", null, noStand), h("td", null, max, h("span", { class: "muted" }, ` ≤ ${s.max_ttl_seconds / 60}`)), h("td", null, deny));
    return {
      tr,
      read: () => ({ name: s.name, o: { disabled: dis.checked, max_ttl_seconds: (Number(max.value) || 0) * 60, default_ttl_seconds: o?.default_ttl_seconds ?? 0, no_auto_approve: noAuto.checked, no_standing: noStand.checked, extra_deny: deny.value.split(",").map((x) => x.trim()).filter(Boolean) } }),
    };
  });
  // The owner's deny-list (Forgejo #25): empty unless set here; the former built-in list is a
  // preset; the exact-call-only list says what only a card for that exact call can grant.
  const deny = area("cf-deny", c.deny ?? [], "POST /zones/{zone}/rulesets");
  const preset = h("select", { id: "cf-deny-preset" });
  const legacy = !!opts.lists?.legacy_preset;
  for (const [value, label] of [
    ["", legacy ? "Not set: on, kept from before 0.25.0 until you choose" : "Not set: off"],
    ["on", "On: refuse the preset's calls too"],
    ["off", "Off"],
  ] as const) {
    const o = h("option", null, label);
    o.value = value;
    preset.append(o);
  }
  preset.value = c.deny_preset ?? "";
  const exact = area("cf-exact", c.exact_call_only ?? [], "POST /zones/{zone}/logpush");
  const noBuiltin = h("input", { type: "checkbox", id: "cf-no-builtin-exact" });
  noBuiltin.checked = !!c.no_builtin_exact_call_only;
  // Guard rails (the owner's answers on #25): off for cf.admin unless kept; every one
  // requestable on a card of its own unless listed.
  const adminRails = h("input", { type: "checkbox", id: "cf-admin-guard-rails" });
  adminRails.checked = !!c.admin_guard_rails;
  const shapes = h("input", { type: "checkbox", id: "cf-exact-shapes" });
  shapes.checked = !!c.exact_call_only_shapes;
  const notRequestable = area("cf-guards-not-requestable", c.guards_not_requestable ?? [], "ruleset-protected-hostname   (or * for all)");
  append(el, [
    h("h5", null, "What agents may name"),
    h("p", { class: "hint muted" }, "Everything the token reaches is offered, ticked: the token is the list of what agents may ask for. Agents use these names in parameters such as zone=, tunnel= and db=; an unticked one can only be reached with cf.admin. Untick a tunnel agents should not edit routinely. A zone the token gains later is not added by itself: Look up shows it, and you add it here (one tap)."),
    partial,
    zones.el,
    tunnels.el,
    d1.el,
    h("h5", null, "Guard rails"),
    opts.railsLocked ? h("div", { class: "cf-rails-locked" }, opts.railsLocked) : null,
    opts.railsNote ? h("div", { class: "cf-rails-note" }, opts.railsNote) : null,
    field("Protected Access hostnames (one per line)", pah, "Never get an Access app, a Workers route, a custom domain or a changed tunnel rule, not even with cf.admin. Put the identity provider's hostname here, at least."),
    field("Protected DNS names (one per line)", pdn, "Records of these names cannot be written by cf.dns.edit."),
    field("Reverse-proxy origin (tunnel rules to it need originServerName)", origin),
    field("Plain origins of that proxy, refused as tunnel services (one per line)", plain),
    field("Addresses email routing may forward to (one per line)", email),
    h("h5", null, "Data bindings of Workers and Pages projects"),
    field("One line per Worker or Pages project: “worker NAME: kind:value …” or “pages NAME: …”", bindings, "Kinds: d1 (a configured D1 name), r2, kv (namespace ID), service, queue, durable_object, hyperdrive, vectorize, analytics_engine, secrets_store, dispatch_namespace, mtls, workflow, pipeline, send_email. Without a line, deploys that bind data are refused."),
    h("h5", null, "Deny-list"),
    h("p", { class: "hint muted" }, "Agents may ask for any call: one no scope covers is asked for as itself (cf.call), on a red card naming it. Only what you list here is refused outright, under every grant, cf.admin included, and the refusal names the entry. One “METHOD /path” per line (* for any method, {x} for any segment); an entry covers its path and everything below it."),
    field("Refused outright (one per line)", deny),
    field("The preset (aqmas's former built-in deny-list)", preset, legacy ? "This broker was upgraded from a release that had the list built in, so it stays on until you choose." : undefined),
    listBox("The preset's entries", opts.lists?.preset),
    field("Only on a card of their own (one per line)", exact, "Calls only a grant for that exact call (cf.call) may make: never cf.admin, a scope, an automatic or a “don't ask again” approval. The built-in list below (calls that create or return a credential, and GraphQL queries) applies too, unless you leave it out; so do the writes the guard rails do not check, if you keep those for a card of their own (Guard rails, below). One exception: cf.read reads a Turnstile widget, which the built-in list has for its secret key, with that key hidden (unless the preset is on or you list it)."),
    h("label", null, noBuiltin, " Leave out the built-in list of calls that need a card of their own"),
    listBox("Built-in: only on a card of their own", opts.lists?.exact_call_only?.filter((x) => x.kind !== "unguarded")),
    listBox("Built-in: writes the guard rails do not check (on a card of their own only when kept below)", opts.lists?.exact_call_only?.filter((x) => x.kind === "unguarded")),
    h("h5", null, "Guard rails"),
    h("p", { class: "hint muted" }, "Under cf.admin the guard rails do not apply unless you keep them. Any guard rail can be passed for one exact call on a red card of its own (at most 15 minutes) unless you list it here."),
    h("label", null, adminRails, " Keep the guard rails for cf.admin (overridable ones with its override header, as before)"),
    h("label", null, shapes, " Writes in a shape the guard rails do not check (DNS batch, page rules, custom hostnames, ...) only on a card of their own, not under cf.admin"),
    field("Guard rails no card may pass (one per line, * for all)", notRequestable),
    listBox("Guard rails", opts.lists?.guards),
    h("h5", null, "Scope limits (narrowing only)"),
    h("table", { class: "cf-scope-table" }, h("thead", null, h("tr", null, h("th", null, "Scope"), h("th", null, "Off"), h("th", null, "No auto"), h("th", null, "No “approve similar”"), h("th", null, "Longest grant (min)"), h("th", null, "Extra deny"))), h("tbody", null, scopeRows.map((r) => r.tr))),
  ]);
  const readBindings = () =>
    lines(bindings).map((l) => {
      const m = /^(worker|pages)\s+([^:\s]+)\s*:\s*(.*)$/.exec(l);
      if (!m) throw Error(`The binding line “${l}”: write “worker NAME: kind:value …” or “pages NAME: …”`);
      const allow = m[3]!.split(/[\s,]+/).filter(Boolean);
      return m[1] === "worker" ? { script: m[2]!, pages_project: "", allow } : { script: "", pages_project: m[2]!, allow };
    });
  return {
    el,
    read(): CFWebConfig {
      const sc: CFWebConfig["scopes"] = {};
      for (const r of scopeRows) {
        const { name, o } = r.read();
        sc[name] = o;
      }
      return normalConfig({
        account_id: account,
        zones: zones.read(),
        tunnels: tunnels.read(),
        d1_databases: d1.read(),
        worker_bindings: readBindings(),
        protected_access_hostnames: lines(pah),
        protected_dns_names: lines(pdn),
        traefik_origin: origin.value,
        traefik_plain_origins: lines(plain),
        email_forward_allow: lines(email),
        scopes: sc,
        deny: lines(deny),
        deny_preset: preset.value,
        exact_call_only: lines(exact),
        no_builtin_exact_call_only: noBuiltin.checked,
        admin_guard_rails: adminRails.checked,
        exact_call_only_shapes: shapes.checked,
        guards_not_requestable: lines(notRequestable),
      });
    },
    discovered(d: CFDiscovery, how: OfferHow) {
      const none = { zones: [], tunnels: [], d1_databases: [] };
      const fresh = d.new ?? none,
        gone = d.gone ?? none;
      zones.offer(fresh.zones, gone.zones, how);
      tunnels.offer(fresh.tunnels, gone.tunnels, how);
      d1.offer(fresh.d1_databases, gone.d1_databases, how);
      replace(partial, partialNote(d));
    },
  };
}

const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const PARTIAL_WORDS: Record<string, string> = { zones: "zones", tunnels: "tunnels", d1_databases: "D1 databases" };

/** The lists Cloudflare did not answer in full: nothing in them is offered as gone. */
export function partialNote(d: CFDiscovery): HTMLElement | null {
  const p = d.partial ?? [];
  if (!p.length) return null;
  return h("p", { class: "warn" }, `Cloudflare did not list the ${p.map((x) => PARTIAL_WORDS[x] ?? x).join(", ")} in full (see what the token can read below): what it did list is offered; add the rest by ID.`);
}

/** What a Look up found beside what the configuration names: what is new (not reachable by
 * agents until added with a tap), what is gone, and the "Add them…" step when the page may
 * change the configuration. */
export function lookupNote(d: CFDiscovery, add?: () => void): HTMLElement {
  const none: CFObjects = { zones: [], tunnels: [], d1_databases: [] };
  const fresh = d.new ?? none,
    gone = d.gone ?? none;
  const names = (o: CFObjects) => {
    const parts: [string, CFNamed[]][] = [
      ["zone", o.zones],
      ["tunnel", o.tunnels],
      ["D1 database", o.d1_databases],
    ];
    return parts.filter(([, xs]) => xs.length).map(([what, xs]) => [plural(xs.length, what), ": ", xs.map((x, i) => [i ? ", " : "", h("bdi", { class: "mono" }, vt(x.name))])]);
  };
  const n = (o: CFObjects) => o.zones.length + o.tunnels.length + o.d1_databases.length;
  return h(
    "div",
    { class: "cf-lookup" },
    h("p", { class: "muted" }, `Cloudflare lists ${plural(d.zones.length, "zone")}, ${plural(d.tunnels.length, "tunnel")}, ${plural(d.d1_databases.length, "D1 database")}.`),
    n(fresh)
      ? h(
          "div",
          { class: "cf-new warn" },
          h("p", null, h("strong", null, "Not named here: "), names(fresh).map((x, i) => [i ? "; " : "", x]), ". Agents cannot name them until you add them (one tap, which ends this configuration's grants as every change does). Any you left out on purpose show here too: Add them… ticks them all, so untick those."),
          add ? h("div", { class: "actions start" }, btn("Add them…", "approve small", add)) : null,
        )
      : null,
    n(gone) ? h("p", { class: "warn cf-gone" }, h("strong", null, "No longer listed by Cloudflare: "), names(gone).map((x, i) => [i ? "; " : "", x]), ". Calls to them fail; remove them with Configure… if they are gone for good.") : null,
    !n(fresh) && !n(gone) && !(d.partial ?? []).length ? h("p", { class: "ok" },"Everything Cloudflare lists is named here, and nothing more.") : null,
    partialNote(d),
  );
}

export function probesList(d: CFDiscovery): HTMLElement {
  return h(
    "ul",
    { class: "findings cf-probes" },
    d.probes.map((p) => h("li", { class: p.ok ? "ok" : p.status === 0 ? "muted" : "warn" }, p.ok ? "✓ " : p.status === 0 ? "– " : "✗ ", vt(p.title), p.ok ? null : p.status === 0 ? " (not tried)" : [`: Cloudflare answered ${p.status}`, p.scopes.length ? `, so ${p.scopes.join(", ")} will fail` : ""])),
    d.notes.map((n) => h("li", { class: "muted" }, vt(n))),
  );
}

/** Review then tap: what the text says (old → new through the review card) and what ends. */
function changeCeremony(host: VaultHost, seal: SealView, view: CFWebView, slot: HTMLElement, label: string, action: CFAction, build: () => Parameters<typeof cfChange>[3], pasted: Pasted | undefined, done: (out: CFApplied) => void, frozen?: HTMLElement): void {
  ceremony<CFApplied>(
    slot,
    host.auth,
    label,
    action === "remove" ? "deny" : "approve",
    async () => {
      const r = await cfChange(host.api, seal, view, build(), pasted, location.hostname);
      return { detail: r.detail, opens: r.opens, tap: r.tap };
    },
    (detail) => [h("p", { class: "cf-ends" }, h("strong", null, vt(detail)))],
    done,
    undefined,
    frozen,
  );
}

// ---- the guided setup ----

const STEPS = ["What it is", "The token", "What Cloudflare says", "What agents may name", "Review"];

export function newCloudflare(host: VaultHost, seal: SealView, forget: (f: () => void) => void, done: () => void): HTMLElement {
  const root = h("div", { class: "card cf-wizard gh-wizard" });
  replace(root, h("p", { class: "muted", role: "status" }, "Asking aqmas…"));
  host.api.cloudflare!().then(
    (view) => drawSetup(root, host, seal, view, forget, done),
    (e) => replace(root, h("p", { class: "error", role: "alert" }, message(e))),
  );
  return root;
}

function drawSetup(root: HTMLElement, host: VaultHost, seal: SealView, view: CFWebView, forget: (f: () => void) => void, done: () => void): void {
  if (!view.available) return replace(root, h("h3", null, "Cloudflare"), h("p", null, vt(view.reason ?? "Not available on this broker.")));
  if (view.mode !== "off") return replace(root, h("h3", null, "The personal item is set up"), h("p", null, view.mode === "file" ? "Its configuration is set in the broker's configuration file." : "It was set up on this page."), h("p", null, inPage("Open the personal item", "#/vault/" + view.set_id), " · ", inPage("Add another Cloudflare API token", "#/vault/new-cloudflare")));
  if (view.review_waiting) return replace(root, h("h3", null, "Cloudflare"), h("p", { class: "warn" }, "A configuration change is waiting in Settings → Configuration: review it first."));
  const token = h("input", { type: "password", class: "text mono", id: "cf-token", autocomplete: "off", spellcheck: "false", placeholder: "paste the token" });
  const clear = () => (token.value = "");
  forget(clear);
  const progress = h("ol", { class: "add-steps gh-progress", "aria-label": "Steps" });
  const sections: HTMLElement[] = [];
  const go = (i: number) => {
    sections.forEach((s, j) => (s.hidden = j !== i));
    replace(progress, STEPS.map((t, j) => h("li", { class: j === i ? "now" : j < i ? "done" : "", "aria-current": j === i ? "step" : undefined }, t)));
  };
  const step = (n: number, head: string, ...children: Child[]) => h("section", { class: "gh-step", "data-step": String(n) }, h("h4", { tabindex: "-1" }, `${n + 1}. ${head}`), children);
  const actions = (...b: Child[]) => h("div", { class: "actions start" }, b);
  let pasted: Pasted | undefined;
  let account = "";
  let editor: ConfigEditor | undefined;
  const acks = new Map<string, HTMLInputElement>();

  sections.push(
    step(
      0,
      "What you are setting up",
      h("p", null, "aqmas keeps one Cloudflare API token (the proxy parent) in a sealed bucket. Hosts never see it: agents call Cloudflare through aqmas's proxy under scopes you approve, and aqmas checks every call against the grant and its guard rails, adds the token itself and snapshots what it writes."),
      h("p", { class: "cf-personal" }, PERSONAL),
      h("p", null, "You make the token on Cloudflare, paste it here, read what Cloudflare says about it, choose the account and what agents may name, and approve with your passkey. Nothing is stored before that tap."),
      actions(btn("Start", "approve", () => go(1))),
    ),
  );
  const checked = h("div", { class: "cf-checked", role: "status" });
  const check = btn("Check with Cloudflare", "approve", async () => {
    const t = token.value;
    clear();
    check.disabled = true;
    replace(checked, h("p", { class: "muted" }, "Asking Cloudflare through aqmas…"));
    go(2);
    try {
      pasted = await cfCheck(host.api, seal, view.set_id, t);
      drawChecked();
    } catch (e) {
      pasted = undefined;
      replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing was stored. Paste the token again."));
    } finally {
      check.disabled = false;
    }
  });
  sections.push(step(1, "Make the token on Cloudflare", tokenHowTo(), field("Token (paste it here)", token, "It stays in this field until you press Check; then it is encrypted in this tab for aqmas and the field is cleared."), actions(btn("Back", "", () => go(0)), check)));

  const acctBox = h("div", { class: "cf-accounts" });
  const next2 = btn("Look in this account", "approve", () => void discover());
  sections.push(step(2, "What Cloudflare says", checked, acctBox, actions(btn("Paste another token", "", () => go(1)), next2)));
  const drawChecked = () => {
    const c = pasted!.check;
    acks.clear();
    replace(
      checked,
      h("dl", { class: "facts" }, h("dt", null, "Token"), h("dd", { class: "mono" }, vt(c.token_id), " · digest ", vt(c.digest)), h("dt", null, "Kind"), h("dd", null, c.kind === "user" ? "user token" : "account-owned token"), h("dt", null, "Status"), h("dd", null, vt(c.status)), h("dt", null, "Expires"), h("dd", null, c.expires_on ? vt(c.expires_on) : "never")),
      c.warnings.length ? h("ul", { class: "findings" }, c.warnings.map((w) => h("li", { class: "warn" }, vt(w)))) : null,
      c.dangerous.map((d) => {
        const box = h("input", { type: "checkbox", id: "cf-ack-" + d });
        acks.set(d, box);
        box.addEventListener("change", () => (next2.disabled = [...acks.values()].some((b) => !b.checked)));
        return h("p", { class: "bad" }, h("label", { for: box.id }, box, " ", DANGEROUS_WORDS[d] ?? d, " I understand and want to go on anyway."));
      }),
    );
    next2.disabled = c.dangerous.length > 0;
    const radios = c.accounts.map((a, i) => {
      const r = h("input", { type: "radio", name: "cf-account", id: "cf-acct-" + a.id, value: a.id });
      r.checked = i === 0;
      return h("label", { for: r.id, class: "type-card" }, r, " ", h("strong", null, vt(a.name)), " ", h("span", { class: "mono muted" }, a.id));
    });
    replace(acctBox, h("p", null, c.accounts.length > 1 ? "The account aqmas works in:" : "The account:"), radios);
  };
  const found = h("div", { class: "cf-found" });
  const editorSlot = h("div");
  const discover = async () => {
    account = acctBox.querySelector<HTMLInputElement>("input[name=cf-account]:checked")?.value ?? "";
    if (!pasted || !account) return;
    next2.disabled = true;
    replace(found, h("p", { class: "muted" }, "Looking in the account…"));
    go(3);
    try {
      const d = await host.api.cloudflarePost!<CFDiscovery>("discover", { attempt_id: pasted.attempt_id, account_id: account });
      editor = configEditor(account, null, view.scopes, new URL(location.href).hostname, { lists: view.lists });
      editor.discovered(d, "setup");
      replace(found, h("h5", null, "What the token can read"), probesList(d));
      replace(editorSlot, editor.el);
    } catch (e) {
      replace(found, h("p", { class: "error", role: "alert" }, message(e)));
    } finally {
      next2.disabled = false;
    }
  };
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const review = btn("Review…", "approve", () => {
    error.textContent = "";
    let cfg: CFWebConfig;
    try {
      cfg = editor!.read();
    } catch (e) {
      error.textContent = (e as Error).message;
      return;
    }
    const p = pasted!;
    changeCeremony(host, seal, view, slot, "Set up with passkey", "setup", () => ({ action: "setup", pinned_sha256: view.pinned_sha256, token_revision: view.token_revision, attempt_id: p.attempt_id, account_id: account, config: cfg, acknowledged: [...acks.keys()].sort() }), p, () => {
      pasted = undefined;
      host.changed();
      done();
    }, root);
  });
  sections.push(step(3, "What agents may name, guard rails, limits", found, editorSlot, error, h("p", { class: "hint muted" }, "Approve within five minutes of the check: after that aqmas has forgotten the sealed token, and you paste it again. The tap also opens the SSH CA for an instant: it signs the configuration's history."), actions(btn("Back", "", () => go(2)), review), slot));
  replace(root, h("h3", null, "Set up Cloudflare"), progress, sections);
  go(0);
}

// ---- the item view ----

export function cloudflareView(host: VaultHost, seal: SealView, forget: (f: () => void) => void): HTMLElement {
  const root = h("div", { class: "card cf-item" });
  const load = () => {
    replace(root, h("p", { class: "muted", role: "status" }, "Asking aqmas…"));
    host.api.cloudflare!().then(
      (v) => drawItem(root, host, seal, v, forget, load),
      (e) => replace(root, h("p", { class: "error", role: "alert" }, message(e))),
    );
  };
  load();
  return root;
}

export function configSummary(c: CFWebConfig): HTMLElement {
  const list = (xs: string[]) => (xs.length ? xs.join(", ") : "none");
  const scopeLines = Object.entries(c.scopes).map(([n, o]) => `${n}: ${[o.disabled && "off", o.no_auto_approve && "no auto", o.no_standing && "no approve-similar", o.max_ttl_seconds && `≤ ${o.max_ttl_seconds / 60} min`, o.extra_deny.length && `deny ${o.extra_deny.join(", ")}`].filter(Boolean).join(", ")}`);
  return h(
    "dl",
    { class: "facts cf-config" },
    h("dt", null, "Account"),
    h("dd", { class: "mono" }, c.account_id),
    h("dt", null, "Zones"),
    h("dd", null, vt(list(c.zones.map((z) => z.name)))),
    h("dt", null, "Tunnels"),
    h("dd", null, vt(list(c.tunnels.map((z) => z.name)))),
    h("dt", null, "D1 databases"),
    h("dd", null, vt(list(c.d1_databases.map((z) => z.name)))),
    h("dt", null, "Protected hostnames"),
    h("dd", null, vt(list([...c.protected_access_hostnames, ...c.protected_dns_names]))),
    h("dt", null, "Bindings"),
    h("dd", null, vt(list(c.worker_bindings.map((b) => `${b.script || b.pages_project}: ${b.allow.join(" ") || "none"}`)))),
    h("dt", null, "Scope limits"),
    h("dd", null, vt(list(scopeLines))),
    h("dt", null, "Deny-list"),
    h("dd", null, vt(list(c.deny ?? [])), c.deny_preset ? ` · preset ${c.deny_preset}` : " · preset not set"),
    h("dt", null, "Own card only"),
    h("dd", null, vt(list(c.exact_call_only ?? [])), c.no_builtin_exact_call_only ? " · built-in list left out" : " · and the built-in list", c.exact_call_only_shapes ? " · and the unguarded shapes" : ""),
    h("dt", null, "Guard rails"),
    h("dd", null, c.admin_guard_rails ? "kept for cf.admin" : "off for cf.admin", " · not requestable: ", vt(list(c.guards_not_requestable ?? []))),
  );
}

function drawItem(root: HTMLElement, host: VaultHost, seal: SealView, v: CFWebView, forget: (f: () => void) => void, reload: () => void): void {
  if (!v.available) return replace(root, h("h4", null, "Cloudflare"), h("p", null, vt(v.reason ?? "")));
  const slot = h("div", { class: "vault-slot" });
  const result = h("div", { role: "status" });
  const t = v.token;
  const expiry = t ? expiryNote(t.expires_on) : null;
  const tokenFacts = t
    ? t.known
      ? h("dl", { class: "facts" }, h("dt", null, "Token"), h("dd", { class: "mono" }, vt(t.token_id), " · digest ", vt(t.digest)), h("dt", null, "Status"), h("dd", null, vt(t.status || "?")), h("dt", null, "Expires"), h("dd", null, t.expires_on ? vt(t.expires_on) : "never"), h("dt", null, "Checked"), h("dd", null, t.checked_at ? h("time", { title: absoluteTime(t.checked_at) }, ago(t.checked_at)) : "never"))
      : h("p", { class: "muted" }, "Sealed at seal-import: no details yet. Look up in Cloudflare fills them.")
    : h("p", { class: "warn" }, "No token is stored.");
  const lookup = btn("Look up in Cloudflare (one tap)", "small", () =>
    changeCeremony(host, seal, v, slot, "Look up with passkey", "lookup", () => ({ action: "lookup", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision, account_id: v.config!.account_id }), undefined, (out) => {
      if (out.lookup) {
        found = out.lookup;
        replace(result, lookupNote(out.lookup, v.mode === "web" && !v.rollback ? () => openConfigure("add") : undefined), probesList(out.lookup));
        editor?.discovered(out.lookup, "offer");
      }
    }),
  );
  lookup.disabled = !t;
  let found: CFDiscovery | undefined;
  let editor: ConfigEditor | undefined;
  const openConfigure = (how: OfferHow) => {
    editor = configEditor(v.config!.account_id, v.config, v.scopes, "", { lists: v.lists });
    if (found) editor.discovered(found, how);
    const error = h("p", { class: "error", role: "alert" });
    replace(
      slot,
      h("div", { class: "cf-configure" }, editor.el, error, h("div", { class: "actions start" }, btn("Cancel", "", () => replace(slot)), btn("Review…", "approve", () => {
        let cfg: CFWebConfig;
        try {
          cfg = editor!.read();
        } catch (e) {
          error.textContent = (e as Error).message;
          return;
        }
        const inner = h("div");
        slot.append(inner);
        changeCeremony(host, seal, v, inner, "Change with passkey", "configure", () => ({ action: "configure", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision, config: cfg }), undefined, () => (host.changed(), reload()));
      }))),
    );
  };
  const configure = btn("Configure…", "approve small", () => openConfigure("offer"));
  const replaceBtn = btn("Replace the token…", "small", () => replace(slot, replaceFlow(host, seal, v, forget, reload)));
  replaceBtn.disabled = !t;
  const remove = btn("Remove Cloudflare…", "deny small", () => changeCeremony(host, seal, v, slot, "Remove with passkey", "remove", () => ({ action: "remove", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision }), undefined, () => (host.changed(), reload())));
  const file = v.mode === "file";
  configure.hidden = remove.hidden = v.mode !== "web" || !!v.rollback;
  const choosePreset =
    v.mode === "web" && !v.rollback && v.config
      ? (val: "on" | "off") => {
          const cfg = normalConfig({ ...v.config!, deny_preset: val });
          changeCeremony(host, seal, v, slot, val === "on" ? "Keep the preset with passkey" : "Turn the preset off with passkey", "configure", () => ({ action: "configure", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision, config: cfg }), undefined, () => (host.changed(), reload()));
        }
      : undefined;
  // While a rollback holds Cloudflare the only change is the confirmation (then Configure).
  replaceBtn.hidden = !!v.rollback;
  replace(
    root,
    h("h4", null, "Cloudflare"),
    h("p", { class: "cf-personal muted" }, PERSONAL),
    v.mode === "off" ? h("p", null, "Not set up. ", inPage("Set up Cloudflare…", "#/vault/new-cloudflare")) : null,
    file ? h("p", { class: "warn" }, "This broker's Cloudflare configuration is set in its configuration file ([cloudflare] in /etc/aqmas/config.toml) and is shown here read-only: edit the file and review the change in Settings → Configuration. The token can still be replaced here.") : null,
    v.restart_required ? h("p", { class: "warn" }, "An approved change takes effect when aqmasd restarts: Settings → Setup → Restart aqmasd.") : null,
    v.review_waiting ? h("p", { class: "warn" }, "A configuration change waits in Settings → Configuration: changes here wait for it.") : null,
    v.rollback ? rollbackBox(host, seal, v, slot, reload) : null,
    expiry ? h("p", { class: "warn" }, expiry) : null,
    presetNotice(v.lists, v.config, choosePreset),
    v.warnings.map((w) => h("p", { class: "hint warn" }, vt(w))),
    tokenFacts,
    v.config ? configSummary(v.config) : null,
    v.mode !== "off" ? h("div", { class: "actions start" }, lookup, configure, replaceBtn, remove) : null,
    result,
    slot,
  );
}

/** The pin was found older than the one the broker applied last: Cloudflare is held until the
 * owner confirms what is there now, or re-applies the configuration (Configure). */
function rollbackBox(host: VaultHost, seal: SealView, v: CFWebView, slot: HTMLElement, reload: () => void): HTMLElement {
  const rb = v.rollback!;
  return h(
    "div",
    { class: "card bad cf-rollback", role: "alert" },
    h("p", null, h("strong", null, "Cloudflare is held: "), "the configuration in the broker's database is older than the one it applied last (", vt(rb.reason), "). That happens after restoring a database backup; otherwise someone changed the database."),
    h("p", null, "Check the configuration below and confirm it as it is: every Cloudflare grant, rule, pending request and open window ends. Then change it with Configure… if it is not what it should be. The confirmation does not wait for a change in Settings → Configuration."),
    h("div", { class: "actions start" }, btn("Confirm this configuration…", "approve small", () => changeCeremony(host, seal, v, slot, "Confirm with passkey", "confirm", () => ({ action: "confirm", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision }), undefined, () => (host.changed(), reload())))),
  );
}

function replaceFlow(host: VaultHost, seal: SealView, v: CFWebView, forget: (f: () => void) => void, reload: () => void): HTMLElement {
  const token = h("input", { type: "password", class: "text mono", id: "cf-token-new", autocomplete: "off", spellcheck: "false", placeholder: "paste the new token" });
  forget(() => (token.value = ""));
  const out = h("div", { role: "status" });
  const slot = h("div", { class: "vault-slot" });
  const el = h("div", { class: "cf-replace" }, h("p", null, "Make a new token on Cloudflare with the same permissions (", h("strong", null, "Create Token"), ", not “Roll”, which changes the old token's value at once), paste it, check it, approve. With the same account nothing ends; the old token can be deleted on Cloudflare afterwards."), tokenHowTo(), field("New token", token), out, slot);
  const check = btn("Check with Cloudflare", "approve", async () => {
    const t = token.value;
    token.value = "";
    replace(out, h("p", { class: "muted" }, "Asking Cloudflare through aqmas…"));
    try {
      const p = await cfCheck(host.api, seal, v.set_id, t);
      const acks = [...p.check.dangerous].sort();
      const acct = v.config?.account_id ?? "";
      if (!p.check.accounts.some((a) => a.id === acct)) throw Error(v.mode === "file" ? "The new token does not reach the account in the configuration file" : "The new token does not reach the configured account (another account: remove Cloudflare and set it up again)");
      const boxes = acks.map((d) => h("label", { class: "bad" }, h("input", { type: "checkbox", class: "cf-ack" }), " ", DANGEROUS_WORDS[d] ?? d, " I understand."));
      const go = btn("Review…", "approve", () => {
        if (boxes.some((b) => !b.querySelector("input")!.checked)) return;
        changeCeremony(host, seal, v, slot, "Replace with passkey", "token-replace", () => ({ action: "token-replace", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision, attempt_id: p.attempt_id, account_id: acct, acknowledged: acks }), p, () => (host.changed(), reload()));
      });
      replace(out, h("p", null, "Token ", h("span", { class: "mono" }, vt(p.check.token_id)), " (digest ", vt(p.check.digest), "), ", vt(p.check.status), p.check.expires_on ? `, expires ${p.check.expires_on}` : ", no expiry", "."), p.check.warnings.map((w) => h("p", { class: "warn" }, vt(w))), boxes, h("div", { class: "actions start" }, go));
    } catch (e) {
      replace(out, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing changed."));
    }
  });
  el.insertBefore(h("div", { class: "actions start" }, check), out);
  return el;
}

/** A one-line pointer for the Vault's empty pane and Help. */
export function cloudflareSetupPointer(): HTMLElement {
  return h("p", { class: "hint muted" }, "Cloudflare API tokens are added on the page too: ", inPage("Vault → Add item → Cloudflare API token", "#/vault/new-cloudflare"), ".");
}
