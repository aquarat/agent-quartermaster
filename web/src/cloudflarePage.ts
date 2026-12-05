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
  type CFDiscovery,
  type CFNamed,
  type CFScopeDefault,
  type CFWebConfig,
  type CFWebView,
  DANGEROUS_WORDS,
  LEAVE_OUT,
  PERMISSIONS,
  type Pasted,
  cfChange,
  cfCheck,
  configName,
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
      h("li", null, "Resources: the account aqmas works in, and the zones agents may use (or all zones of that account)."),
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
  read(): CFNamed[];
}
function objectsBox(id: string, what: string, initial: CFNamed[], found: CFNamed[] | undefined): ObjectsBox {
  const body = h("tbody");
  const rows: { name: HTMLInputElement; oid: HTMLInputElement; tr: HTMLElement }[] = [];
  const add = (n: string, i: string) => {
    const name = h("input", { type: "text", class: "text mono", maxlength: "253", spellcheck: "false", "aria-label": `${what} name` });
    const oid = h("input", { type: "text", class: "text mono", maxlength: "64", spellcheck: "false", "aria-label": `${what} ID` });
    name.value = n;
    oid.value = i;
    const row = { name, oid, tr: h("tr") };
    append(row.tr, [h("td", null, name), h("td", null, oid), h("td", null, btn("Remove", "small", () => (row.tr.remove(), rows.splice(rows.indexOf(row), 1))))]);
    rows.push(row);
    body.append(row.tr);
  };
  for (const o of initial) add(o.name, o.id);
  const pick = h("select", { class: "text", id: id + "-pick", "aria-label": `Add a ${what} Cloudflare lists` });
  const fill = () => {
    replace(pick, h("option", { value: "" }, found ? `Add one Cloudflare lists (${found.length})…` : "Look up in Cloudflare to pick from a list"), (found ?? []).filter((f) => !rows.some((r) => r.oid.value === f.id)).map((f) => h("option", { value: f.id }, vt(`${f.name} (${f.id})`))));
    pick.disabled = !found?.length;
  };
  pick.addEventListener("change", () => {
    const f = found?.find((x) => x.id === pick.value);
    if (f) add(configName(f.name), f.id);
    fill();
  });
  fill();
  const el = h("div", { class: "field cf-objects", id }, h("label", { for: pick.id }, `${what[0]!.toUpperCase()}${what.slice(1)}s agents may name`), h("table", { class: "cf-object-table" }, h("thead", null, h("tr", null, h("th", null, "Name agents use"), h("th", null, "Cloudflare ID"), h("th"))), body), h("div", { class: "actions start" }, pick, btn(`Add a ${what} by ID`, "small", () => add("", ""))));
  return { el, read: () => rows.map((r) => ({ name: r.name.value.trim(), id: r.oid.value.trim() })) };
}

export interface ConfigEditor {
  el: HTMLElement;
  read(): CFWebConfig;
  /** New lists from a Look up. */
  discovered(d: CFDiscovery): void;
}

/** Everything of the configuration but the account (that comes with the token). */
export function configEditor(account: string, initial: CFWebConfig | null, scopes: CFScopeDefault[], approvalHost: string, opts: { railsLocked?: Child; railsNote?: Child } = {}): ConfigEditor {
  const c = initial ?? { ...emptyConfig(account), protected_access_hostnames: approvalHost ? [approvalHost] : [] };
  const el = h("div", { class: "cf-editor" });
  let found: CFDiscovery | undefined;
  let zones: ObjectsBox, tunnels: ObjectsBox, d1: ObjectsBox;
  const objectsSlot = h("div");
  const drawObjects = (from: { zones: CFNamed[]; tunnels: CFNamed[]; d1: CFNamed[] }) => {
    zones = objectsBox("cf-zones", "zone", from.zones, found?.zones);
    tunnels = objectsBox("cf-tunnels", "tunnel", from.tunnels, found?.tunnels);
    d1 = objectsBox("cf-d1", "D1 database", from.d1, found?.d1_databases);
    replace(objectsSlot, zones.el, tunnels.el, d1.el);
  };
  drawObjects({ zones: c.zones, tunnels: c.tunnels, d1: c.d1_databases });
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
  append(el, [
    h("h5", null, "What agents may name"),
    h("p", { class: "hint muted" }, "Parameters such as zone=, tunnel= and db= use these names; anything else can only be reached with cf.admin. Leave a tunnel out if agents should not edit it routinely."),
    objectsSlot,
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
      });
    },
    discovered(d: CFDiscovery) {
      const keep = { zones: zones.read(), tunnels: tunnels.read(), d1: d1.read() };
      found = d;
      drawObjects(keep);
    },
  };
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
      editor = configEditor(account, null, view.scopes, new URL(location.href).hostname);
      editor.discovered(d);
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
        replace(result, h("p", { class: "muted" }, `Cloudflare lists ${out.lookup.zones.length} zones, ${out.lookup.tunnels.length} tunnels, ${out.lookup.d1_databases.length} D1 databases.`), probesList(out.lookup));
        editor?.discovered(out.lookup);
      }
    }),
  );
  lookup.disabled = !t;
  let found: CFDiscovery | undefined;
  let editor: ConfigEditor | undefined;
  const configure = btn("Configure…", "approve small", () => {
    editor = configEditor(v.config!.account_id, v.config, v.scopes, "");
    if (found) editor.discovered(found);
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
  });
  const replaceBtn = btn("Replace the token…", "small", () => replace(slot, replaceFlow(host, seal, v, forget, reload)));
  replaceBtn.disabled = !t;
  const remove = btn("Remove Cloudflare…", "deny small", () => changeCeremony(host, seal, v, slot, "Remove with passkey", "remove", () => ({ action: "remove", pinned_sha256: v.pinned_sha256, token_revision: v.token_revision }), undefined, () => (host.changed(), reload())));
  const file = v.mode === "file";
  configure.hidden = remove.hidden = v.mode !== "web" || !!v.rollback;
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
