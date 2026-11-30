// Owner side of TestUIFlowsVetting (vetting_test.go): drives a real aqmasd through the Shadow
// votes page's own code (web/src/vetting.ts + api.ts) with the software WebAuthn authenticator.
//
// Steps: register and sign in; read the view; narrow the installation scope without a passkey;
// widen it back with a signed "set"; set an OpenAI cap without a passkey and remove it with a
// signed "cap"; stop all vetting; turn it back on with a signed "set global". Prints
// "UI-VETTING OK" at the end.

const web = process.env.AQMAS_WEB_DIR!;
const base = process.env.AQMAS_BASE!;
const origin = process.env.AQMAS_ORIGIN!;
const code = process.env.AQMAS_CODE!;

const { createApi } = await import(`${web}/src/api.ts`);
const flows = await import(`${web}/src/flows.ts`);
const vet = await import(`${web}/src/vetting.ts`);
const { softAuthenticator: newAuthenticator } = await import("../../../test/interop/softauthn.ts");

let cookie = "";
const jar = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const h = new Headers(init?.headers);
  if (cookie) h.set("cookie", cookie);
  const res = await fetch(input, { ...init, headers: h });
  const sc = res.headers.get("set-cookie");
  if (sc) cookie = sc.split(";")[0]!;
  return res;
}) as typeof fetch;
const api = createApi({ base, fetch: jar });
const step = (s: string) => console.log("ui-vetting: " + s);
const must = (ok: unknown, what: string) => {
  if (!ok) throw new Error(what);
};

const owner = await newAuthenticator(origin);
await flows.completeRegistration(api, owner, await flows.prepareRegistrationWithCode(api, code));
await flows.completeLogin(api, owner, await flows.prepareLogin(api));
step("signed in");

let v = await api.vettingGet!<any>("");
must(v.configured && v.enabled, "vetting not configured or not on");
const inst = v.scopes[0];
must(inst.scope === "installation" && inst.default && inst.vetters.length === 3 && inst.withheld.length === 0, "default is not everything");

const narrow = { mode: "shadow", vetters: ["anthropic", "local"], withheld: ["reason"], retention_days: 90 };
must(!vet.widens(inst, narrow), "narrowing judged as widening");
v = await api.vettingPost!<any>("/narrow", { scope: inst.scope, ...narrow, expected_revision: inst.revision });
must(v.scopes[0].withheld.includes("reason"), "narrow not applied");
step("narrowed without a passkey");

const wide = { mode: "shadow", vetters: ["anthropic", "local", "openai"], withheld: [] as string[], retention_days: 365 };
must(vet.widens(v.scopes[0], wide), "widening not detected");
let refused = false;
try {
  await api.vettingPost!("/narrow", { scope: inst.scope, ...wide, expected_revision: v.scopes[0].revision });
} catch (e) {
  refused = vet.needsPasskey(e);
}
must(refused, "widening without a passkey was not refused");
const p = await vet.prepareVetting(api, vet.scopeAction(inst.scope, { label: v.scopes[0].label, ...wide }));
step("signing: " + p.description.headline);
v = await vet.completeVetting(api, owner, p);
must(v.scopes[0].vetters.length === 3 && v.scopes[0].withheld.length === 0 && v.scopes[0].retention_days === 365, "widen not applied");
step("widened with a passkey");

must(vet.capRoute(0, 20) === "narrow" && vet.capRoute(20, 0) === "signed", "cap routes");
v = await api.vettingPost!<any>("/cap", { provider: "openai", month_usd: 20 });
must(v.caps.openai === 20, "cap not set");
v = await vet.signVetting(api, owner, vet.capAction("openai", 0));
must(v.caps.openai === 0, "cap not removed");
step("cap set and removed");

v = await api.vettingPost!<any>("/off", {});
must(!v.enabled, "not off");
v = await vet.signVetting(api, owner, vet.turnOnAction());
must(v.enabled, "not on again");
step("off and on again");

console.log("UI-VETTING OK");
