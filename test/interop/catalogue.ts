// Real owner-side catalogue ceremonies, using exactly the browser's verifier.
import { NEW_ORG_POLICY, admissionProposal, planString, policyWire, type Catalogue } from "../../web/src/catalogue";
import { createProposal, denyProposal, settingsProposal, situation, type OrgRequest } from "../../web/src/orgRequests";
import type { Api } from "../../web/src/api";
import type { Authenticator } from "../../web/src/webauthn";
import { completeAction, prepareAction, type ActionChoice, type ActionTarget } from "../../web/src/flows";
import { startCapability } from "../../web/src/capabilities";

const node = (n: { id: string; slug: string; title: string; revision: number }) => ({
  id: n.id,
  slug: n.slug,
  title: n.title,
  revision: n.revision,
});
const fresh = (slug: string) => ({ id: crypto.randomUUID().replaceAll("-", ""), slug, title: slug, revision: 0 });

export async function exerciseCatalogue(api: Api, auth: Authenticator, mode: string) {
  const read = async (): Promise<Catalogue> => {
    const c = await api.catalogue!();
    if (!c) throw Error("missing activated catalogue");
    return c;
  };
  const cat = await read(),
    owner_id = cat.owner_id;
  const prepare = (object: ActionTarget["object"], action: ActionChoice["action"], id: string, p: object) =>
    prepareAction(api, { object, id, facts: { plan: planString({ owner_id, ...p }) } }, { action });
  const apply = async (object: ActionTarget["object"], action: ActionChoice["action"], id: string, p: object) =>
    completeAction(api, auth, await prepare(object, action, id, p));
  const org = async (slug: string) => (await read()).organisations.find((o) => o.slug === slug)!;
  const admit = async (slug: string, active: boolean) => {
    const o = await org(slug),
      host = o.hosts[0]!;
    if (host.active === active) throw Error("unexpected prior admission");
    await apply("org_host", active ? "admit" : "remove", host.enrollment, {
      organisation: node(o),
      host,
      result_revision: host.generation + 1,
      auto_access: active ? o.auto_access : [],
      admitted_services: o.services,
    });
  };
  if (mode.startsWith("add-set:")) {
    // add-set:ORG/SERVICE/SLUG: one more empty env set, created through the web API.
    const [o, sv, slug] = mode.slice(8).split("/");
    const parent = await org(o!),
      service = parent.services.find((s) => s.slug === sv)!,
      set = fresh(slug!);
    await apply("credential_set", "create", set.id, {
      organisation: node(parent),
      service: node(service),
      set,
      kind: "env-set",
      result_revision: 0,
    });
    return;
  }
  if (mode.startsWith("admit-host:")) {
    // admit-host:ORG:NAME: what the page proposes right after it approved NAME's enrolment
    // ("Also admit to ORG"), built by the page's own function.
    const [o, name] = mode.slice(11).split(":");
    const now = await read(),
      parent = now.organisations.find((x) => x.slug === o)!,
      host = parent.hosts.find((h) => h.name === name);
    if (!host || host.active) throw Error("host is not listed as unadmitted");
    const p = admissionProposal(now, parent, host);
    await completeAction(api, auth, await prepareAction(api, p.target, p.choice));
    return;
  }
  if (mode.startsWith("org-request:")) {
    // org-request:SLUG:admit|create|deny: decides a host's organisation request with the
    // card's own functions (web/src/orgRequests.ts), from the catalogue as it is now.
    const [slug, what] = mode.slice(12).split(":");
    let r: OrgRequest | undefined;
    for (let i = 0; i < 200 && !r; i++) {
      r = (await api.orgRequests!()).requests.find((x) => x.slug === slug);
      if (!r) await Bun.sleep(100);
    }
    if (!r) throw Error("no organisation request for " + slug);
    const now = await read();
    const s = situation(r, now);
    let p;
    if (what === "admit") {
      if (s.kind !== "join" && s.kind !== "propose-existing") throw Error("the card offers no admission: " + s.kind);
      p = admissionProposal(now, s.org, s.host);
    } else if (what === "create") {
      if (s.kind !== "create" && s.kind !== "join-missing") throw Error("the card offers no creation: " + s.kind);
      p = createProposal(now, r, { id: crypto.randomUUID().replaceAll("-", ""), title: r.title || r.slug }, { ...NEW_ORG_POLICY });
    } else if (what === "create-keyed") {
      // On a sealed store: the scope key is staged for the signed-in passkey and created in
      // the same tap (orgscope.go); the Test is its own step (org-test:SLUG).
      if (s.kind !== "create" && s.kind !== "join-missing") throw Error("the card offers no creation: " + s.kind);
      const me = (await api.state()).passkeys!.find((k) => k.current)!;
      const orgId = crypto.randomUUID().replaceAll("-", "");
      const key = await api.orgScopeKey!(r.id, { credential_id: me.raw_id!, organisation_id: orgId });
      p = createProposal(now, r, { id: orgId, title: r.title || r.slug }, { ...NEW_ORG_POLICY }, key);
    } else if (what === "deny") p = denyProposal(now, r);
    else throw Error("unknown decision " + what);
    const prepared = await prepareAction(api, p.target, p.choice);
    if (prepared.canonicalText.includes(r.reason)) throw Error("the host's reason is in the signed text");
    if (what === "create" && !prepared.description.warnings.join(" ").includes("no encryption key")) throw Error("the confirmation does not say the organisation has no key");
    await completeAction(api, auth, prepared);
    return;
  }
  if (mode.startsWith("org-test:")) {
    // org-test:SLUG: the one tap that tests an organisation's new key (the card's Test its key…).
    const o = await org(mode.slice(9));
    const v = await api.sealStatus!();
    const me = (await api.state()).passkeys!.find((k) => k.current)!;
    const rp = new URL(process.env["AQMAS_ORIGIN"]!).hostname;
    let step: { tap(a: Authenticator): Promise<unknown> } | void = await startCapability(api, v, { action: "test", capability: "unlock", nickname: me.nickname, credential_id: me.raw_id!, scopes: [o.id] }, rp);
    for (let n = 0; step; n++) {
      if (n > 2) throw Error("the test does not converge");
      step = (await step.tap(auth)) as typeof step;
    }
    return;
  }
  if (mode.startsWith("org-names:")) {
    // org-names:on|off: Settings → Organisations, "Hosts may see organisation names".
    const cur = (await api.orgRequests!()).settings!;
    const p = settingsProposal(await read(), cur, { ...cur, hosts_see_org_names: mode.slice(10) === "on" });
    const prepared = await prepareAction(api, p.target, p.choice);
    if (mode.endsWith(":on") && !prepared.description.warnings.join(" ").includes("Organisation names ON")) throw Error("the confirmation does not say what the switch reveals");
    await completeAction(api, auth, prepared);
    return;
  }
  if (mode.startsWith("policy:")) {
    // policy:ORG:discovery=on|off or policy:ORG:get=on|off: the switches of Settings → the
    // organisation's policy, in the same signed replacement as the durations.
    const [o, change] = mode.slice(7).split(":");
    const [what, value] = change!.split("=");
    const parent = await org(o!);
    const next = { ...parent.policy };
    if (what === "discovery") next.discovery = value === "on";
    else if (what === "get") next.deny_get = value !== "on";
    else throw Error("unknown policy switch");
    const p = await prepare("org_policy", "replace", parent.id, { organisation: node(parent), old_policy: policyWire(parent.policy), new_policy: policyWire(next), old_rules: parent.rules, new_rules: parent.rules, result_revision: parent.revision + 1 });
    const said = p.description.warnings.join(" ");
    if (what === "discovery" && !said.includes(value === "on" ? "Listing ON" : "Listing OFF")) throw Error("the confirmation does not say what listing changes: " + said);
    await completeAction(api, auth, p);
    return;
  }
  if (mode === "remove" || mode === "readmit") {
    await admit("personal", mode === "readmit");
    return;
  }
  if (mode === "relax") {
    const o = await org("personal");
    const next = {
      ...o.policy,
      default_seconds: 120,
      soft_cap_seconds: 300,
      indefinite: true,
      standing_indefinite: true,
    };
    const change = {
      organisation: node(o),
      old_policy: o.policy,
      new_policy: next,
      old_rules: o.rules,
      new_rules: o.rules.map((r) => ({
        ...r,
        relax_proxy_duration: r.scope === "cf.read" || r.scope === "cf.dns.edit",
      })),
      result_revision: o.revision + 1,
    };
    const stale = await prepare("org_policy", "replace", o.id, change);
    await apply("org_policy", "replace", o.id, change);
    try {
      await completeAction(api, auth, stale);
    } catch (e) {
      if ((e as { status: number }).status === 409) return;
      throw e;
    }
    throw Error("accepted stale signed policy");
  }
  for (const slug of ["client-a", "club"]) {
    const n = fresh(slug);
    await apply("organisation", "create", n.id, {
      organisation: n,
      new_policy: {
        default_seconds: 3600,
        soft_cap_seconds: 86400,
        indefinite: true,
        standing_default_seconds: 3600,
        standing_soft_cap_seconds: 86400,
        // A new organisation starts without auto-approval "until revoked" (the owner turns it
        // on in the policy; issue #23).
        standing_indefinite: false,
      },
      result_revision: 1,
    });
    let o = await org(slug);
    if (o.hosts.some((h) => h.active) || o.rules.length || o.auto_access.length)
      throw Error("new org inherited authority");
    const service = fresh("paas");
    await apply("service", "create", service.id, {
      organisation: node(o),
      service,
      kind: "application",
      result_revision: 1,
    });
    o = await org(slug);
    const svc = node(o.services[0]!),
      set = fresh("staging");
    await apply("credential_set", "create", set.id, {
      organisation: node(o),
      service: svc,
      set,
      kind: "env-set",
      result_revision: 0,
    });
  }
  await admit("client-a", true);
}
