// Cloudflare items in any organisation, on the page (decision 261205-093808-01 items 1-9 and
// 13, docs/API.md 5.9): Vault → Add item → Cloudflare API token (a place, a name, the token,
// what Cloudflare says, what agents may name, the account's shared guard rails, what needs no
// tap, one tap), and the page of each item (its token, configuration, the account's other items
// and its shared guard rails, holds and Confirm, Configure, Look up, Replace, Remove). The
// personal item personal/dns-cdn/proxy keeps its own page (cloudflarePage.ts).
//
// Every text a tap signs is checked byte for byte by cfitems.ts (itemChange, expectedItemText)
// before the passkey prompt; this file only draws. Names from the server or from Cloudflare go
// in as text nodes through visibleText, isolated with <bdi>. The pasted token lives in a
// password input and is cleared as soon as it is sealed.
import { type Child, h, replace } from "./dom";
import { absoluteTime, ago, visibleText as vt } from "./format";
import { type CFDiscovery, type CFWebConfig, type CFWebView, DANGEROUS_WORDS, emptyConfig, expiryNote, normalConfig } from "./cfweb";
import {
  type CFItemApplied,
  type CFItemChange,
  type CFItemPreview,
  type CFItemView,
  type CFItemsView,
  type ItemExpect,
  type ItemPasted,
  accountRails,
  cfItemCheck,
  configChanges,
  confirmableIn,
  itemChange,
  itemEndsWords,
  itemTokenURL,
  knownAccounts,
  orgTitleOf,
  railsOf,
  withRails,
} from "./cfitems";
import { type ConfigEditor, type OfferHow, configEditor, configSummary, lookupNote, permissionsBox, presetNotice, probesList } from "./cloudflarePage";
import { vaultHash } from "./nav";
import type { SealView } from "./sealPanel";
import { newSetId } from "./vault";
import { SLUG_RE, TITLE_RE, btn, ceremony, slugify, type VaultHost } from "./vaultPage";

const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));
/** The scopes an item may approve without a tap (design item 4), ticked by default. */
const AUTO_SCOPES: { name: string; words: string }[] = [
  { name: "cf.read", words: "read the account's configuration (no secrets, tokens or logs with personal data)" },
  { name: "cf.cache.purge", words: "purge cached files of the zones agents may name" },
];
const HELD_WORDS: Record<string, string> = {
  anchor: "Its configuration history in the database is behind the record kept outside it: a database backup was restored, or someone changed the database. Check the configuration below and confirm it as it is.",
  rails: "Its guard rails are no longer its account's (the personal item's changed). Confirming gives it the account's guard rails.",
  token: "Its token now reaches another Cloudflare account. Make a token limited to this item's account and Replace it.",
  chain: "Its configuration history does not verify, so aqmas cannot tell what you approved. Remove the item and make it again.",
};

const mono = (s: string) => h("span", { class: "mono" }, vt(s));
/** Text isolated where no element may go (an <option> holds text only): FSI … PDI, the
 * characters <bdi> stands for, around the visible text. */
const isolate = (s: string) => "\u2068" + vt(s) + "\u2069";
const path = (s: string) => h("bdi", { class: "mono cf-path" }, vt(s));
const field = (label: string, el: HTMLElement, hint?: Child) => h("div", { class: "field" }, h("label", { for: el.id }, label), el, hint ? h("p", { class: "hint muted" }, hint) : null);
const fact = (dt: string, ...dd: Child[]) => [h("dt", null, dt), h("dd", null, dd)];
function outLink(text: string, href: string): HTMLAnchorElement {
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
/** Paths with their organisations named (the account's other items). */
function itemList(view: CFItemsView, paths: string[], cls = "cf-also"): HTMLElement {
  return h("ul", { class: cls }, paths.map((p) => h("li", null, path(p), " ", h("span", { class: "muted" }, "in "), h("bdi", null, vt(orgTitleOf(view, p))))));
}
function load(host: VaultHost): Promise<[CFItemsView, CFWebView | null]> {
  if (!host.api.cloudflareItems) return Promise.reject(Error("This server does not offer Cloudflare items"));
  return Promise.all([host.api.cloudflareItems(), host.api.cloudflare ? host.api.cloudflare().catch(() => null) : Promise.resolve(null)]);
}

// ---- review then tap ----

interface ReviewContext {
  view: CFItemsView;
  item?: CFItemView;
  pasted?: ItemPasted;
  /** The personal item's view: its guard rails are its account's. */
  personal?: CFWebView | null;
  /** setup: the path and existing service the owner chose (the text is built from them). */
  expect?: ItemExpect;
}

/** What the card above the tap shows: the text's contents in words (the preview the text was
 * checked against), old → new, the items a change also writes, and what ends. */
function reviewParts(p: CFItemPreview, rc: ReviewContext): Child[] {
  const ends = itemEndsWords(p);
  const out: Child[] = [];
  const acct = rc.pasted?.check.accounts[0];
  const tokenLine = rc.pasted ? [mono(rc.pasted.check.token_id), " · digest ", mono(rc.pasted.check.digest), rc.pasted.check.expires_on ? ` · expires ${vt(rc.pasted.check.expires_on)}` : " · no expiry"] : null;
  switch (p.action) {
    case "setup":
      out.push(
        h(
          "dl",
          { class: "facts cf-review" },
          fact("Item", path(p.path)),
          fact("Title", h("bdi", null, vt(p.title))),
          p.new_service ? fact("New service", h("bdi", null, vt(p.service_title)), " (made by this tap)") : null,
          fact("Account", acct ? [h("bdi", null, vt(acct.name)), " ", mono(acct.id)] : "?"),
          fact("Token", tokenLine),
          fact("Without a tap", p.auto.length ? p.auto.map((s, i) => [i ? ", " : "", mono(s)]) : "nothing: every request asks you"),
          p.auto.length ? fact("Get them at once", p.hosts.length ? p.hosts.map((x, i) => [i ? ", " : "", h("bdi", { class: "host-name" }, vt(x))]) : "no host is admitted to this organisation yet") : null,
        ),
        p.shared_with.length ? h("div", { class: "cf-shared-note bad" }, h("p", null, h("strong", null, "This account is shared"), " with these items; its guard rails are theirs:"), itemList(rc.view, p.shared_with)) : null,
        p.new ? configSummary(p.new) : null,
      );
      break;
    case "configure": {
      const changes = configChanges(p.old, p.new);
      out.push(
        h("p", null, "Changes ", path(p.path), ":"),
        h("table", { class: "cf-diff" }, h("thead", null, h("tr", null, h("th", null, ""), h("th", null, "Now"), h("th", null, "After the tap"))), h("tbody", null, changes.map((c) => h("tr", null, h("th", null, c.label), h("td", { class: "old" }, vt(c.old || "none")), h("td", { class: "new" }, vt(c.next || "none")))))),
      );
      if (p.shared.length)
        out.push(
          h(
            "div",
            { class: "cf-shared-note bad", role: "note" },
            h("p", null, h("strong", null, "The guard rails are the account's: "), "these items get the new guard rails too, and their grants, rules, pending requests and open windows end:"),
            h("ul", { class: "cf-also" }, p.shared.map((r) => h("li", null, path(r.path), " ", h("span", { class: "muted" }, "in "), h("bdi", null, vt(orgTitleOf(rc.view, r.path)))))),
          ),
        );
      break;
    }
    case "token-replace":
      out.push(h("dl", { class: "facts cf-review" }, fact("Item", path(p.path)), fact("Old token", rc.item?.token ? [mono(rc.item.token.token_id), " · digest ", mono(rc.item.token.digest)] : "?"), fact("New token", tokenLine), fact("Account", acct ? [h("bdi", null, vt(acct.name)), " ", mono(acct.id)] : "?")));
      break;
    case "remove":
      out.push(h("p", { class: "warn" }, "Removes ", path(p.path), ": its token leaves aqmas's sealed store and its configuration ends. The token stays valid at Cloudflare until you delete it there."));
      break;
    case "lookup":
      out.push(h("p", null, "Opens ", path(p.path), "'s bucket for an instant and asks Cloudflare what its token can see. Nothing changes."));
      break;
    case "confirm":
      out.push(h("p", null, "Confirms, as they are now:"), h("ul", { class: "cf-also" }, p.items.map((r) => h("li", null, path(r.path), r.reason ? h("span", { class: "muted" }, " (held: ", h("bdi", null, vt(r.reason)), ")") : null, r.config_sha256 ? h("span", { class: "muted" }, " · takes the account's guard rails") : null))));
      break;
  }
  if (p.warnings.length) out.push(h("ul", { class: "findings" }, p.warnings.map((w) => h("li", { class: "warn" }, vt(w)))));
  if (ends) out.push(h("p", { class: "cf-ends" }, h("strong", null, vt(ends))));
  return out;
}

function itemCeremony(host: VaultHost, seal: SealView, slot: HTMLElement, label: string, cls: string, rc: ReviewContext, build: () => CFItemChange, done: (out: CFItemApplied) => void, frozen?: HTMLElement): void {
  let preview: CFItemPreview | undefined;
  ceremony<CFItemApplied>(
    slot,
    host.auth,
    label,
    cls,
    async () => {
      const r = await itemChange(host.api, seal, rc.item, build(), rc.pasted, location.hostname, { view: rc.view, personal: rc.personal?.config ?? null, ...rc.expect });
      preview = r.preview;
      return { detail: itemEndsWords(r.preview), opens: r.opens, tap: r.tap };
    },
    () => (preview ? reviewParts(preview, rc) : []),
    done,
    undefined,
    frozen,
  );
}

// ---- Add item → Cloudflare API token ----

export interface CFItemPlace {
  org: { id: string; slug: string; title: string };
  /** An existing application service, or a new one the setup tap makes. */
  service: { slug: string; title: string; isNew: boolean; id?: string };
  /** The hosts admitted to the organisation now: the scopes without a tap reach them at once. */
  admitted: string[];
}

const STEPS = ["What it is", "The token", "What Cloudflare says", "What agents may name", "No tap, and review"];

/** The guided setup of a new item. `place` is read at each step (the Add item form holds the
 * organisation and service); it returns words when the place is not ready. */
export function newCloudflareItem(host: VaultHost, seal: SealView, place: () => CFItemPlace | string, forget: (f: () => void) => void, created: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
  const root = h("div", { class: "card cf-wizard gh-wizard cf-item-new" });
  replace(root, h("p", { class: "muted", role: "status" }, "Asking aqmas…"));
  load(host).then(
    ([view, personal]) => drawSetup(root, host, seal, view, personal, place, forget, created, frozen),
    (e) => replace(root, h("p", { class: "error", role: "alert" }, message(e))),
  );
  return root;
}

function drawSetup(root: HTMLElement, host: VaultHost, seal: SealView, view: CFItemsView, personal: CFWebView | null, place: () => CFItemPlace | string, forget: (f: () => void) => void, created: (setId: string) => void, frozen?: HTMLElement): void {
  if (!view.available) return replace(root, h("h4", null, "Cloudflare API token"), h("p", null, vt(view.reason ?? "Not available on this broker.")));
  const setId = newSetId();
  const title = h("input", { type: "text", class: "text", id: "cf-item-title", maxlength: "64", placeholder: "Cloudflare", autocomplete: "off" });
  const slug = h("input", { type: "text", class: "text mono", id: "cf-item-slug", maxlength: "63", placeholder: "cloudflare", autocomplete: "off", spellcheck: "false" });
  title.addEventListener("input", () => {
    if (!slug.dataset["typed"]) slug.value = slugify(title.value);
    showPath();
  });
  slug.addEventListener("input", () => {
    slug.dataset["typed"] = slug.value ? "1" : "";
    showPath();
  });
  const token = h("input", { type: "password", class: "text mono", id: "cf-item-token", autocomplete: "off", spellcheck: "false", placeholder: "paste the token" });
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
  let pasted: ItemPasted | undefined;
  let editor: ConfigEditor | undefined;
  const acks = new Map<string, HTMLInputElement>();

  // 1. What it is, where it goes, its name.
  const pathLine = h("p", { class: "hint muted cf-item-path" });
  const showPath = () => {
    const pl = place();
    const where = typeof pl === "string" ? "…/…" : `${pl.org.slug}/${pl.service.slug}`;
    replace(pathLine, "Agents name it ", mono(`${where}/${slug.value || "…"}`), " in every request (", mono(`aqmas cf request ${where}/${slug.value || "…"} cf.read …`), "). The name cannot be changed later.");
  };
  const err0 = h("p", { class: "error", role: "alert" });
  /** The place and name as they are now, or words saying what is missing. */
  // Words for what is missing; names in them are isolated (<bdi>).
  const where = (): { pl: CFItemPlace; slug: string; title: string } | { msg: Child[] } => {
    const pl = place();
    if (typeof pl === "string") return { msg: [h("bdi", null, vt(pl))] };
    const org = view.organisations.find((o) => o.id === pl.org.id);
    const name = h("bdi", null, vt(pl.org.title));
    if (!org) return { msg: ["That organisation cannot hold a Cloudflare item."] };
    if (org.scope === "missing") return { msg: [name, " has no encryption key yet: create it first (Add item makes it)."] };
    if (org.scope === "untested") return { msg: [name, "'s encryption key has not been tested yet: test it under Security → Buckets first."] };
    if (pl.service.slug === "dns-cdn" && (pl.org.slug === "personal" || view.personal_path.startsWith(pl.org.slug + "/dns-cdn/"))) return { msg: ["personal/dns-cdn is the personal Cloudflare item's service: choose another service."] };
    const t = title.value.trim(), s = slug.value;
    if (!TITLE_RE.test(t) || !SLUG_RE.test(s)) return { msg: ["The item: a name (letters, digits, spaces, dot, dash, underscore) and a slug (lower-case letters, digits and dashes)."] };
    if (view.items.some((x) => x.path === `${pl.org.slug}/${pl.service.slug}/${s}`)) return { msg: [path(`${pl.org.slug}/${pl.service.slug}/${s}`), " exists already: choose another name."] };
    return { pl, slug: s, title: t };
  };
  showPath();
  sections.push(
    step(
      0,
      "What you are adding",
      h("p", null, "A Cloudflare API token, kept like a secret on a path in ", h("strong", null, "this organisation"), ", but never handed out: agents call Cloudflare through aqmas's proxy under scopes you approve, and aqmas checks every call against the grant and the account's guard rails, adds the token itself and snapshots what it writes."),
      h("p", null, "One item is one token and one Cloudflare account. An organisation may hold several; hosts admitted to it may ask for them by path."),
      h("div", { class: "field-pair" }, field("Item name", title), field("Slug", slug)),
      pathLine,
      err0,
      actions(
        btn("Start", "approve", () => {
          const w = where();
          replace(err0, "msg" in w ? w.msg : null);
          if (!("msg" in w)) go(1);
        }),
      ),
    ),
  );

  // 2. The token: account-owned recommended; the links name the chosen account.
  const known = knownAccounts(view);
  const acctPick = h("select", { class: "text", id: "cf-item-acct" }, h("option", { value: "" }, "Another account (or not sure)"), known.map((a) => h("option", { value: a.id }, isolate(a.name || "Account"), ` (${a.id.slice(0, 8)}…), used by `, a.paths.map((x, i) => [i ? ", " : "", isolate(x)]))));
  const acctId = h("input", { type: "text", class: "text mono", id: "cf-item-acct-id", maxlength: "32", spellcheck: "false", autocomplete: "off", placeholder: "account ID (32 hex), from the dashboard's address" });
  const links = h("div", { class: "cf-links" });
  const date = new Date().toISOString().slice(0, 10);
  const drawLinks = () => {
    const a = acctPick.value || acctId.value.trim().toLowerCase();
    const ok = /^[0-9a-f]{32}$/.test(a);
    acctId.hidden = !!acctPick.value;
    const name = `aqmas ${slug.value || "cloudflare"}, ${date}`;
    replace(
      links,
      h(
        "ol",
        { class: "gh-howto" },
        h("li", null, h("strong", null, "Recommended: "), outLink("an account-owned token ↗", itemTokenURL("account", name, ok ? a : "")), " (Manage Account → API Tokens). Cloudflare binds it to one account by construction."),
        h("li", null, "Or ", outLink("a user token ↗", itemTokenURL("user", name, ok ? a : "")), ok ? ["; the link names account ", mono(a), "."] : null, " Limit its account resources to the one account and its zone resources to “All zones from an account” → that account: aqmas refuses a token that reaches a second account."),
        h("li", null, h("strong", null, "Client IP address filtering:"), " add the bastion's public egress address. aqmas cannot see the token's filter; it means a copy of the token is useless anywhere else."),
        h("li", null, "TTL: none, or a year (aqmas reminds you ten days before a reported expiry)."),
        h("li", null, "“Create token”, copy it, paste it below. Cloudflare shows it only once."),
      ),
    );
  };
  acctPick.addEventListener("change", drawLinks);
  acctId.addEventListener("input", drawLinks);
  slug.addEventListener("input", drawLinks);
  drawLinks();
  const checked = h("div", { class: "cf-checked", role: "status" });
  const acctBox = h("div", { class: "cf-accounts" });
  const check = btn("Check with Cloudflare", "approve", async () => {
    const t = token.value;
    clear();
    check.disabled = true;
    replace(checked, h("p", { class: "muted" }, "Asking Cloudflare through aqmas…"));
    replace(acctBox);
    go(2);
    try {
      pasted = await cfItemCheck(host.api, seal, setId, t);
      drawChecked();
    } catch (e) {
      pasted = undefined;
      next2.disabled = true;
      replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing was stored. Paste the token again."));
    } finally {
      check.disabled = false;
    }
  });
  sections.push(
    step(
      1,
      "Make the token on Cloudflare",
      field("Which account (fills in Cloudflare's links)", acctPick),
      acctId,
      links,
      permissionsBox(),
      field("Token (paste it here)", token, "It stays in this field until you press Check; then it is encrypted in this tab for aqmas and the field is cleared."),
      actions(btn("Back", "", () => go(0)), check),
    ),
  );

  // 3. What Cloudflare says: the token, the one account, whether the account is shared.
  const next2 = btn("Look in this account", "approve", () => void discover());
  next2.disabled = true;
  sections.push(step(2, "What Cloudflare says", checked, acctBox, actions(btn("Paste another token", "", () => go(1)), next2)));
  const drawChecked = () => {
    const c = pasted!.check;
    const a = c.accounts[0]!;
    acks.clear();
    replace(
      checked,
      h("dl", { class: "facts" }, fact("Token", mono(c.token_id), " · digest ", mono(c.digest)), fact("Kind", c.kind === "user" ? "user token" : "account-owned token"), fact("Status", vt(c.status)), fact("Expires", c.expires_on ? vt(c.expires_on) : "never")),
      c.warnings.length ? h("ul", { class: "findings" }, c.warnings.map((w) => h("li", { class: "warn" }, vt(w)))) : null,
      c.dangerous.map((d) => {
        const box = h("input", { type: "checkbox", id: "cf-item-ack-" + d });
        acks.set(d, box);
        box.addEventListener("change", () => (next2.disabled = [...acks.values()].some((b) => !b.checked)));
        return h("p", { class: "bad" }, h("label", { for: box.id }, box, " ", DANGEROUS_WORDS[d] ?? vt(d), " I understand and want to go on anyway."));
      }),
    );
    next2.disabled = c.dangerous.length > 0;
    const rails = accountRails(view, personal, a.id);
    const on = known.find((k) => k.id === a.id);
    replace(
      acctBox,
      h("p", null, "The account: ", h("strong", null, h("bdi", null, vt(a.name))), " ", mono(a.id), c.kind === "user" ? " (Cloudflare shows this user token reaching only this account)." : "."),
      on
        ? h(
            "div",
            { class: "cf-shared-note bad", role: "note" },
            h("p", null, h("strong", null, "This account is already used by:")),
            itemList(view, on.paths),
            h("p", null, "Its guard rails are one setting of the account, shared by every item on it in whatever organisation: the next step shows them read-only. Changing them later, from any of these items, ends the grants of all of them."),
            rails?.personal ? h("p", null, "They are the personal item's: change them on its page.") : null,
          )
        : h("p", { class: "muted" }, "No other item uses this account: you set its guard rails in the next step."),
    );
  };

  // 4. Discovery and the configuration (the guard rails read-only when the account has items).
  const found = h("div", { class: "cf-found" });
  const editorSlot = h("div");
  let account = "";
  const discover = async () => {
    if (!pasted) return;
    account = pasted.check.accounts[0]!.id;
    next2.disabled = true;
    replace(found, h("p", { class: "muted" }, "Looking in the account…"));
    replace(editorSlot);
    go(3);
    try {
      const d = await host.api.cloudflareItemsPost!<CFDiscovery>("discover", { set_id: setId, attempt_id: pasted.attempt_id, account_id: account });
      const rails = accountRails(view, personal, account);
      editor = rails
        ? configEditor(account, withRails(emptyConfig(account), rails.rails), view.scopes, "", { lists: view.lists, railsLocked: [h("p", { class: "bad" }, "Shared with ", rails.from.map((p, i) => [i ? ", " : "", path(p)]), ": read-only here."), h("p", { class: "hint muted" }, rails.personal ? "They are the personal item's guard rails; change them on its page." : "Change them with Configure… on one of those items; that ends the grants of every item on the account.")] })
        : configEditor(account, null, view.scopes, new URL(location.href).hostname, { lists: view.lists });
      editor.discovered(d, "setup");
      replace(found, h("h5", null, "What the token can read"), probesList(d));
      replace(editorSlot, editor.el);
    } catch (e) {
      replace(found, h("p", { class: "error", role: "alert" }, message(e)));
    } finally {
      next2.disabled = [...acks.values()].some((b) => !b.checked);
    }
  };
  sections.push(step(3, "What agents may name, guard rails, limits", found, editorSlot, actions(btn("Back", "", () => go(2)), btn("Next", "approve", () => go(4)))));

  // 5. What needs no tap (cf.read and cf.cache.purge, ticked), and the review.
  const autos = AUTO_SCOPES.map((s) => {
    const box = h("input", { type: "checkbox", id: "cf-item-auto-" + s.name.replace(/\./g, "-") });
    box.checked = true;
    box.value = s.name;
    return { box, el: h("label", { class: "check", for: box.id }, box, " ", mono(s.name), ": ", s.words) };
  });
  const hostsLine = h("p", { class: "hint" });
  const drawHosts = () => {
    const pl = place();
    const admitted = typeof pl === "string" ? [] : pl.admitted;
    const any = autos.some((a) => a.box.checked);
    replace(hostsLine, !any ? "Every request asks you." : admitted.length ? ["Hosts admitted to this organisation now, which get these at once: ", admitted.map((x, i) => [i ? ", " : "", h("bdi", { class: "host-name" }, vt(x))]), "."] : "No host is admitted to this organisation yet.");
  };
  for (const a of autos) a.box.addEventListener("change", drawHosts);
  drawHosts();
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const review = btn("Review…", "approve", () => {
    error.textContent = "";
    const w = where();
    if ("msg" in w) {
      replace(error, w.msg);
      return;
    }
    let cfg: CFWebConfig;
    try {
      cfg = editor!.read();
    } catch (e) {
      error.textContent = (e as Error).message;
      return;
    }
    const p = pasted;
    if (!p) {
      error.textContent = "Check the token first.";
      return;
    }
    const ch: CFItemChange = {
      action: "setup",
      set_id: setId,
      chain_sha256: "",
      token_revision: 0,
      attempt_id: p.attempt_id,
      account_id: account,
      config: cfg,
      acknowledged: [...acks.keys()].sort(),
      org_id: w.pl.org.id,
      service: w.pl.service.slug,
      service_title: w.pl.service.isNew ? w.pl.service.title.trim() : undefined,
      name: w.slug,
      title: w.title,
      auto: autos.filter((a) => a.box.checked).map((a) => a.box.value).sort(),
    };
    itemCeremony(host, seal, slot, "Create with passkey", "approve", { view, personal, pasted: p, expect: { path: `${w.pl.org.slug}/${w.pl.service.slug}/${w.slug}`, serviceId: w.pl.service.id } }, () => ch, () => {
      pasted = undefined;
      host.changed();
      created(setId);
    }, frozen ?? root);
  });
  sections.push(
    step(
      4,
      "Approved without a tap",
      h("p", null, "Requests for these scopes on this item are approved at once (within the organisation's durations), so agents can look before they ask for a change. Untick what should ask you each time."),
      h("div", { class: "cf-autos" }, autos.map((a) => a.el)),
      hostsLine,
      error,
      h("p", { class: "hint muted" }, "Approve within five minutes of the check: after that aqmas has forgotten the sealed token, and you paste it again. The tap also opens the SSH CA for an instant: it signs the item's configuration history."),
      actions(btn("Back", "", () => go(3)), review),
      slot,
    ),
  );
  replace(root, h("h4", null, "Cloudflare API token"), progress, sections);
  go(0);
}

// ---- the item's page ----

/** The page of one item (not the personal one): `setId` is its set. */
export function cfItemPage(host: VaultHost, seal: SealView, setId: string, forget: (f: () => void) => void): HTMLElement {
  const root = h("div", { class: "card cf-item cf-item-page" });
  const reload = () => {
    replace(root, h("p", { class: "muted", role: "status" }, "Asking aqmas…"));
    load(host).then(
      ([view, personal]) => drawItem(root, host, seal, view, personal, setId, forget, reload),
      (e) => replace(root, h("p", { class: "error", role: "alert" }, message(e))),
    );
  };
  reload();
  return root;
}

function railsList(c: CFWebConfig): HTMLElement {
  const r = railsOf(c);
  const list = (xs: string[]) => (xs.length ? xs.map((x, i) => [i ? ", " : "", h("bdi", { class: "mono" }, vt(x))]) : h("span", { class: "muted" }, "none"));
  return h("dl", { class: "facts cf-rails" }, fact("Protected Access hostnames", list(r.protected_access_hostnames)), fact("Protected DNS names", list(r.protected_dns_names)), fact("Reverse-proxy origin", r.traefik_origin ? h("bdi", { class: "mono" }, vt(r.traefik_origin)) : h("span", { class: "muted" }, "none")), fact("Plain origins", list(r.traefik_plain_origins)), fact("Email may be forwarded to", list(r.email_forward_allow)));
}

function drawItem(root: HTMLElement, host: VaultHost, seal: SealView, view: CFItemsView, personal: CFWebView | null, setId: string, forget: (f: () => void) => void, reload: () => void): void {
  if (!view.available) return replace(root, h("h4", null, "Cloudflare"), h("p", null, vt(view.reason ?? "")));
  const x = view.items.find((i) => i.set_id === setId);
  if (!x) return replace(root, h("h4", null, "Cloudflare"), h("p", { class: "muted" }, "This item is not on the broker (any more)."));
  const slot = h("div", { class: "vault-slot" });
  const result = h("div", { role: "status" });
  const rc: ReviewContext = { view, item: x, personal };
  const done = () => (host.changed(), reload());
  const t = x.token;
  const expiry = t ? expiryNote(t.expires_on) : null;
  const shared = x.shared_with.length > 0;
  const n = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;
  const held = x.held !== "" || x.held_kind !== "";
  // Only holds the broker accepts a confirmation for (a chain that does not verify, a token
  // hold or rails the account's items disagree about need another change).
  const confirmable = (i: CFItemView) => confirmableIn(view, i);
  const heldAll = view.items.filter(confirmable);

  // Holds: why, and the one change that ends it.
  const heldBox = held
    ? h(
        "div",
        { class: "card bad cf-held", role: "alert" },
        h("p", null, h("strong", null, "Held: "), "requests for this item and its proxy calls are refused until this is resolved."),
        h("p", null, vt(x.held_kind === "rails" && !confirmable(x) ? "Its guard rails differ from those of the other items on its account. Make them the same with Configure… on one of the items (that ends the grants of every item on the account)." : (HELD_WORDS[x.held_kind] ?? ""))),
        x.held_kind === "chain" || (x.held_kind !== "" && x.held_kind !== "token" && !x.config) ? h("p", { class: "bad" }, "This hold cannot be confirmed: remove the item and make it again.") : null,
        x.held ? h("p", { class: "muted" }, "aqmas says: ", h("bdi", null, vt(x.held))) : null,
        h(
          "div",
          { class: "actions start" },
          confirmable(x) ? btn("Confirm…", "approve small", () => itemCeremony(host, seal, slot, "Confirm with passkey", "approve", rc, () => ({ action: "confirm", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision }), done)) : null,
          confirmable(x) && heldAll.length > 1
            ? btn(`Confirm all ${heldAll.length} held items…`, "small", () => itemCeremony(host, seal, slot, "Confirm all with passkey", "approve", { view, personal }, () => ({ action: "confirm", set_id: "", chain_sha256: "", token_revision: 0, set_ids: heldAll.map((i) => i.set_id).sort() }), done))
            : null,
        ),
        confirmable(x) ? h("p", { class: "hint muted" }, "Confirming ends this item's grants, rules, pending requests and open windows: they may have been approved under a configuration you did not see.") : null,
      )
    : null;

  const tokenFacts = t
    ? [fact("Token", mono(t.token_id), " · digest ", mono(t.digest)), fact("Kind", t.kind === "user" ? "user token" : t.kind === "account" ? "account-owned token" : vt(t.kind || "?")), fact("Status", vt(t.status || "?")), fact("Expires", t.expires_on ? vt(t.expires_on) : "never"), fact("Checked", t.checked_at ? h("time", { title: absoluteTime(t.checked_at) }, ago(t.checked_at)) : "never")]
    : fact("Token", h("span", { class: "warn" }, "none stored"));
  const facts = h(
    "dl",
    { class: "facts cf-item-facts" },
    fact("Account", h("bdi", null, vt(x.account_name || "?")), " ", mono(x.account_id)),
    tokenFacts,
    fact("Bucket", x.bucket_open ? "open now" : "closed"),
    fact("Without a tap", x.auto.length ? x.auto.map((s, i) => [i ? ", " : "", mono(s)]) : "nothing: every request asks you"),
    fact("Now", `${n(x.counts.grants, "grant")}, ${n(x.counts.standing, "rule")}, ${n(x.counts.requests, "pending request")}, ${n(x.counts.windows, "open window")}`),
    fact("History", `${x.chain_n} signed change${x.chain_n === 1 ? "" : "s"}`, x.chain_sha256 ? [" · ", h("span", { class: "mono muted" }, vt(x.chain_sha256.slice(0, 16)), "…")] : null),
  );

  // The account's other items and its shared guard rails.
  const also = h(
    "article",
    { class: `card cf-account${shared ? " shared" : ""}` },
    h("h5", null, "The account"),
    shared
      ? [h("p", { class: "bad" }, h("strong", null, "Shared: "), "account ", mono(x.account_id), " (", h("bdi", null, vt(x.account_name || "?")), ") is also used by:"), itemList(view, x.shared_with)]
      : h("p", { class: "muted" }, "No other item uses this Cloudflare account."),
    h("h5", null, "Its guard rails"),
    x.config ? railsList(x.config) : h("p", { class: "muted" }, "Not known."),
    x.rails_from
      ? h("p", { class: "hint" }, "These are the personal item's guard rails (", path(x.rails_from), "): read-only here; change them on ", inPage("its page", personalLink(personal)), ".")
      : shared
        ? h("p", { class: "hint" }, "One setting of the account, shared by every item on it. Changing them here changes them for each item above and ends all of their grants, rules, pending requests and open windows.")
        : h("p", { class: "hint muted" }, "They belong to the account: an item added on it later shares them."),
  );

  const lookup = btn("Look up (one tap)", "small", () =>
    itemCeremony(host, seal, slot, "Look up with passkey", "approve", rc, () => ({ action: "lookup", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision, account_id: x.account_id }), (out) => {
      if (!out.lookup) return;
      found = out.lookup;
      replace(result, lookupNote(out.lookup, configure.hidden ? undefined : () => openConfigure("add")), probesList(out.lookup));
      editor?.discovered(out.lookup, "offer");
    }),
  );
  let found: CFDiscovery | undefined;
  let editor: ConfigEditor | undefined;
  // On the personal item's account the rails are its, read-only here, whatever this item's
  // chain holds.
  const initialConfig = () => (x.rails_from && x.config && personal?.config && personal.config.account_id === x.config.account_id ? withRails(x.config, railsOf(personal.config)) : x.config);
  const openConfigure = (how: OfferHow) => {
    const others = x.shared_with.filter((p) => p !== x.rails_from);
    const initial = initialConfig();
    editor = configEditor(x.account_id, initial, view.scopes, "", { lists: view.lists, ...(x.rails_from ? { railsLocked: [h("p", null, "The personal item's (", path(x.rails_from), "): read-only here.")] } : others.length ? { railsNote: h("div", { class: "cf-shared-note bad", role: "note" }, h("p", null, h("strong", null, "Shared by every item on this account. "), "If you change them, these items get the same guard rails and their grants, rules, pending requests and open windows end too:"), itemList(view, others)) } : {}) });
    if (found) editor.discovered(found, how);
    const error = h("p", { class: "error", role: "alert" });
    const form = h("div", { class: "cf-configure" });
    const inner = h("div");
    form.append(
      editor.el,
      error,
      h(
        "div",
        { class: "actions start" },
        btn("Cancel", "", () => replace(slot)),
        btn("Review…", "approve", () => {
          let cfg: CFWebConfig;
          try {
            cfg = editor!.read();
          } catch (e) {
            error.textContent = (e as Error).message;
            return;
          }
          error.textContent = "";
          itemCeremony(host, seal, inner, "Change with passkey", "approve", rc, () => ({ action: "configure", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision, config: cfg }), done, form);
        }),
      ),
      inner,
    );
    replace(slot, form);
  };
  const configure = btn("Configure…", "approve small", () => openConfigure("offer"));
  const replaceBtn = btn("Replace the token…", "small", () => replace(slot, replaceFlow(host, seal, view, x, forget, done)));
  const remove = btn("Remove…", "deny small", () => itemCeremony(host, seal, slot, "Remove with passkey", "deny", rc, () => ({ action: "remove", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision }), () => (host.changed(), (location.hash = vaultHash()))));
  // What the broker accepts while held (cfItemDerive): Configure only for a rails hold, Replace
  // not for an anchor or chain hold, Look up not while the chain does not verify.
  // A rails hold on the personal item's account is ended by Confirm (it takes the personal
  // item's rails); the broker refuses a Configure that changes them there.
  configure.hidden = !x.config || ["anchor", "chain", "token"].includes(x.held_kind) || (x.held_kind === "rails" && !!x.rails_from);
  replaceBtn.hidden = x.held_kind === "anchor" || x.held_kind === "chain";
  lookup.hidden = x.held_kind === "chain" || !t;
  const choosePreset = configure.hidden
    ? undefined
    : (val: "on" | "off") => {
        const cfg = normalConfig({ ...initialConfig()!, deny_preset: val });
        itemCeremony(host, seal, slot, val === "on" ? "Keep the preset with passkey" : "Turn the preset off with passkey", "approve", rc, () => ({ action: "configure", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision, config: cfg }), done);
      };
  const use = `aqmas cf request ${x.path} cf.read --why "…"`;

  replace(
    root,
    h("h4", null, h("bdi", null, vt(x.title)), " ", h("span", { class: "muted" }, "· Cloudflare API token")),
    h("p", { class: "muted" }, path(x.path), " in ", h("bdi", null, vt(orgTitleOf(view, x.path))), ". Never handed out: agents use it through aqmas's proxy, as ", mono(use), "."),
    heldBox,
    expiry ? h("p", { class: "warn" }, expiry) : null,
    presetNotice(view.lists, x.config, choosePreset),
    x.warnings.map((w) => h("p", { class: "hint warn" }, vt(w))),
    facts,
    h("div", { class: "actions start cf-item-actions" }, lookup, configure, replaceBtn, remove),
    result,
    slot,
    also,
    x.config ? h("article", { class: "card cf-config-card" }, h("h5", null, "Configuration"), configSummary(x.config)) : null,
    // Its Description card is drawn below the page with the other extras (vaultView.extras).
  );
}

function personalLink(personal: CFWebView | null): string {
  return vaultHash(personal?.set_id);
}

/** Replace the token: a new token of the item's own account (another account is another item). */
function replaceFlow(host: VaultHost, seal: SealView, view: CFItemsView, x: CFItemView, forget: (f: () => void) => void, done: () => void): HTMLElement {
  const token = h("input", { type: "password", class: "text mono", id: "cf-item-token-new", autocomplete: "off", spellcheck: "false", placeholder: "paste the new token" });
  forget(() => (token.value = ""));
  const out = h("div", { role: "status" });
  const slot = h("div", { class: "vault-slot" });
  const date = new Date().toISOString().slice(0, 10);
  const name = `aqmas ${x.name}, ${date}`;
  const el = h(
    "div",
    { class: "cf-replace" },
    h("p", null, "Make a new token for account ", h("bdi", null, vt(x.account_name || "?")), " ", mono(x.account_id), " with the same permissions (", h("strong", null, "Create Token"), ", not “Roll”, which changes the old token's value at once), paste it, check it, approve. Nothing ends; delete the old token on Cloudflare afterwards. A token of another account is refused: that is another item."),
    h("p", null, outLink("An account-owned token ↗", itemTokenURL("account", name, x.account_id)), " ", outLink("A user token ↗", itemTokenURL("user", name, x.account_id))),
    permissionsBox(false),
    field("New token", token),
    out,
    slot,
  );
  const check = btn("Check with Cloudflare", "approve", async () => {
    const t = token.value;
    token.value = "";
    replace(out, h("p", { class: "muted" }, "Asking Cloudflare through aqmas…"));
    try {
      const p = await cfItemCheck(host.api, seal, x.set_id, t);
      const acct = p.check.accounts[0]!;
      if (acct.id !== x.account_id) throw Error(`The new token is for account ${acct.id}, not this item's ${x.account_id}: a Replace keeps the account (for another account, add another item)`);
      const acks = [...p.check.dangerous].sort();
      const boxes = acks.map((d) => h("label", { class: "bad" }, h("input", { type: "checkbox", class: "cf-ack" }), " ", DANGEROUS_WORDS[d] ?? vt(d), " I understand."));
      const need = h("p", { class: "error", role: "alert" });
      const go = btn("Review…", "approve", () => {
        need.textContent = "";
        if (boxes.some((b) => !b.querySelector("input")!.checked)) {
          need.textContent = "Tick each red finding above first: the token can do more than a proxy parent should, and you go on only knowingly.";
          return;
        }
        itemCeremony(host, seal, slot, "Replace with passkey", "approve", { view, item: x, pasted: p }, () => ({ action: "token-replace", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision, attempt_id: p.attempt_id, account_id: x.account_id, acknowledged: acks }), done, el);
      });
      replace(out, h("p", null, "Token ", mono(p.check.token_id), " (digest ", mono(p.check.digest), "), ", vt(p.check.status), p.check.expires_on ? `, expires ${vt(p.check.expires_on)}` : ", no expiry", "."), p.check.warnings.map((w) => h("p", { class: "warn" }, vt(w))), boxes, need, h("div", { class: "actions start" }, go));
    } catch (e) {
      replace(out, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing changed."));
    }
  });
  el.insertBefore(h("div", { class: "actions start" }, check), out);
  return el;
}
