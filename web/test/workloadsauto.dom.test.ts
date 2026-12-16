// Automatic approval of a launcher's grants (decision 261215-160000-01) and the second
// increment's panel changes, in happy-dom against the mock: the automatic-on record and its
// strict parsing; "Make automatic…" builds the subset from the ceiling, sends exactly it and
// signs only a canonical text naming exactly it; Turn off needs no passkey; automatic grants are
// marked; an organisation's approver sees no principals; a launcher's projects are checked
// against the Vault's project tags.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createHash } from "node:crypto";
import { createApi, type Api } from "../src/api";
import { encode } from "../src/b64url";
import { CanonicalError, describe as describeAction, parseCanonical } from "../src/canonical";
import { automaticParams, parseWorkloadParams, type WorkloadAutomatic, type WorkloadView } from "../src/workloadplan";
import { WorkloadsPanel } from "../src/workloads";
import { startMock } from "../mock/server";
import { fakeAuth, jarFetch } from "./helpers";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node", "localStorage"];

async function until(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const button = (el: ParentNode, act: string) => el.querySelector<HTMLButtonElement>(`button[data-act="${act}"]`);
const nonce = encode(new Uint8Array(32).fill(7));
const canonicalText = (action: string, id: string, params: string) =>
  JSON.stringify({ action, id, issued_at: "2026-12-15T10:00:00Z", nonce, object: "workload", params, v: 1 });

const subset: WorkloadAutomatic = {
  audiences: ["model-gateway"], duration_seconds: 28800, max_grants_per_hour: 60, max_ttl_seconds: 900, max_uses: 50,
  operations: ["chat"], organisations: ["client-a"], projects: ["tickets"], resources: ["model:small"],
};

describe("automatic-on record", () => {
  const m = startMock({ port: 0, distDir: null });
  afterAll(() => m.stop());
  const l = m.store.workloads.view.principals[0]!;

  test("encodes in Go's order with sorted lists, parses back and describes the subset", () => {
    const params = automaticParams(l, { ...subset, resources: ["model:small", "model:large"], audiences: ["model-gateway", "model-gateway"] });
    expect(params.startsWith('{"automatic":{"audiences":["model-gateway"],"duration_seconds":28800,"max_grants_per_hour":60,"max_ttl_seconds":900,"max_uses":50,"operations":["chat"],"organisations":["client-a"],"projects":["tickets"],"resources":["model:large","model:small"]},"enrollment":')).toBe(true);
    expect(params.endsWith(`"name":"harness","principal":"${l.id}"}`)).toBe(true);
    const d = describeAction(parseCanonical(canonicalText("automatic-on", l.id, params)));
    expect(d.headline).toBe("Approve, without asking you, grants of launcher harness on worker-1 inside this subset, for 8 hours.");
    const rows = Object.fromEntries(d.fields);
    expect(rows["Resources"]).toBe("model:large, model:small");
    expect(rows["Automatic grants an hour"]).toBe("at most 60");
    expect(rows["Most uses an automatic grant"]).toBe("50");
    const w = d.warnings.join(" ");
    expect(w).toContain("the launcher, not you, decides");
    expect(w).toContain("still needs your passkey");
    expect(w).toContain("turn it off at any time without a passkey");
  });

  test("anything but the one encoding of a record naming this launcher is refused", () => {
    const params = automaticParams(l, subset);
    const o = JSON.parse(params) as Record<string, unknown>;
    const bad: Record<string, string> = {
      reordered: JSON.stringify(Object.fromEntries(Object.entries(o).reverse())),
      "extra key": JSON.stringify({ ...o, reason: "x" }),
      "extra subset key": JSON.stringify({ ...o, automatic: { ...(o.automatic as object), standing: true } }),
      unsorted: params.replace('"resources":["model:small"]', '"resources":["model:small","model:large"]'),
      "empty list": params.replace('"projects":["tickets"]', '"projects":[]'),
      "zero uses": params.replace('"max_uses":50', '"max_uses":0'),
      whitespace: params.replace(',"host"', ', "host"'),
    };
    for (const [what, p] of Object.entries(bad)) {
      expect(() => parseWorkloadParams(p, "automatic-on", l.id), what).toThrow();
      expect(() => parseCanonical(canonicalText("automatic-on", l.id, p)), what).toThrow(CanonicalError);
    }
    const other = m.store.workloads.view.principals[1]!;
    expect(() => parseWorkloadParams(params, "automatic-on", other.id)).toThrow("another launcher");
    // An automatic record is no principal decision, and the reverse.
    expect(() => parseWorkloadParams(params, "principal-approve", l.id)).toThrow();
    expect(() => parseCanonical(canonicalText("automatic-off", l.id, params))).toThrow(CanonicalError);
  });
});

describe("Hosts → Workloads, second increment", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  let doc: Document;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    doc = win.document as unknown as Document;
    await f(m.url + "/mock/login", { redirect: "manual" });
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("Make automatic… sends the subset the form shows, signs it after review, and Turn off needs no passkey", async () => {
    const bodies: unknown[] = [];
    const spy = { ...api, workloadsPost: (path: "challenge" | "decide" | "revoke", body: unknown) => (bodies.push([path, body]), api.workloadsPost!(path, body)) } as Api;
    const auth = fakeAuth(m.url);
    const p = new WorkloadsPanel(spy, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    const launcher = m.store.workloads.view.principals[0]!;
    const li = p.el.querySelector<HTMLElement>(`.workload-principals li[data-id="${launcher.id}"]`)!;
    expect(li.textContent).toContain("Every grant needs your passkey");
    button(li, "make-automatic")!.click();
    const form = p.el.querySelector<HTMLElement>(".workload-automatic-form")!;
    expect(form).not.toBeNull();
    // Prefilled from the ceiling: every entry ticked, the limits within it.
    const boxes = [...form.querySelectorAll<HTMLInputElement>("input[type=checkbox]")];
    expect(boxes.map((b) => `${b.dataset.list}=${b.value}`).sort()).toEqual(["audiences=model-gateway", "operations=chat", "organisations=client-a", "projects=tickets", "resources=model:small"]);
    expect(boxes.every((b) => b.checked)).toBe(true);
    const field = (n: string) => form.querySelector<HTMLInputElement>(`input[name="${n}"]`)!;
    expect(field("max_ttl_minutes").value).toBe("60");
    expect(field("max_uses").value).toBe("100");
    expect(field("max_grants_per_hour").value).toBe("60");
    expect(field("duration_hours").value).toBe("8");
    // Beyond the ceiling or beyond 24 hours is refused before anything is asked.
    field("duration_hours").value = "25";
    button(form, "review-automatic")!.click();
    expect(p.el.querySelector(".workloads-status")!.textContent).toContain("24 hours");
    field("max_uses").value = "101";
    field("duration_hours").value = "2";
    button(form, "review-automatic")!.click();
    expect(p.el.querySelector(".workloads-status")!.textContent).toContain("1 to 100 uses");
    expect(bodies.length).toBe(0);
    field("max_uses").value = "20";
    field("max_ttl_minutes").value = "15";
    button(form, "review-automatic")!.click();
    await until(() => !!p.el.querySelector(".workload-review"));
    expect(bodies[0]).toEqual(["challenge", { action: "automatic-on", id: launcher.id, automatic: { ...subset, duration_seconds: 7200, max_ttl_seconds: 900, max_uses: 20 } }]);
    const review = p.el.querySelector(".workload-review")!;
    expect(review.querySelector("h3")!.textContent).toBe("Approve, without asking you, grants of launcher harness on worker-1 inside this subset, for 2 hours.");
    expect(review.textContent).toContain("the launcher, not you, decides");
    expect(auth.gets.length).toBe(0);
    button(p.el, "confirm")!.click();
    await until(() => !!p.el.querySelector(".workload-automatic.on"));
    expect(auth.gets.length).toBe(1);
    expect(m.store.applied.at(-1)!.action).toBe("automatic-on");
    const on = p.el.querySelector(".workload-automatic.on")!.textContent!;
    expect(on).toContain("chat on model:small at model-gateway in client-a / tickets");
    expect(on).toContain("0/60 in the last hour");
    // Turning it off only takes access away: the session, no passkey.
    button(p.el, "automatic-off")!.click();
    await until(() => !!p.el.querySelector(".workload-automatic.off"));
    expect(bodies.at(-1)).toEqual(["revoke", { what: "automatic", id: launcher.id }]);
    expect(auth.gets.length).toBe(1);
    expect(p.el.querySelector(".workloads-status")!.textContent).toContain("needs your passkey again");
  });

  test("a canonical text that makes more automatic than the form shows is not signed", async () => {
    const view = await api.workloads!();
    const l = view.principals[0]!;
    const wider = automaticParams(l, { ...subset, duration_seconds: 86400, max_ttl_seconds: 900, max_uses: 20 });
    const text = canonicalText("automatic-on", l.id, wider);
    const challenge = encode(createHash("sha256").update(text).digest());
    const sneaky = {
      workloads: () => api.workloads!(),
      workloadsPost: async (path: string, body: unknown) =>
        path === "challenge" ? { challenge_id: "c1", canonical: text, public_key: { publicKey: { challenge, timeout: 60000, userVerification: "required" } } } : api.workloadsPost!(path as "revoke", body),
    } as unknown as Api;
    const auth = fakeAuth(m.url);
    const p = new WorkloadsPanel(sneaky, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    button(p.el, "make-automatic")!.click();
    const form = p.el.querySelector<HTMLElement>(".workload-automatic-form")!;
    form.querySelector<HTMLInputElement>('input[name="max_ttl_minutes"]')!.value = "15";
    form.querySelector<HTMLInputElement>('input[name="max_uses"]')!.value = "20";
    button(form, "review-automatic")!.click();
    await until(() => p.el.querySelector(".workloads-status")!.textContent !== "");
    expect(p.el.querySelector(".workloads-status")!.textContent).toContain("Not signing");
    expect(p.el.querySelector(".workload-review")).toBeNull();
    expect(auth.gets.length).toBe(0);
  });

  test("automatic grants are marked; an approver sees no principals; projects are checked against the tags", async () => {
    const base = await api.workloads!();
    const g = { ...base.grants[0]!, status: "approved", not_after: Date.now() + 600_000, automatic: "01JAUTOAUTOAUTOAUTOAUTOAUT" };
    const pending = { ...base.principals[0]!, id: "01JPENDINGPENDINGPENDINGPE", status: "pending", automatic: undefined, ceiling: { ...base.principals[0]!.ceiling!, projects: ["billing", "tickets"] } };
    let view: WorkloadView = { ...base, grants: [g], principals: [...base.principals, pending], owner: true, projects: { "client-a": ["tickets"] } };
    const fixed = { workloads: async () => view, workloadsPost: api.workloadsPost } as unknown as Api;
    const p = new WorkloadsPanel(fixed, fakeAuth(m.url));
    doc.body.replaceChildren(p.el);
    await p.load();
    const live = p.el.querySelector(".workload-live")!;
    expect(live.querySelector(".badge.automatic")!.textContent).toBe("automatic");
    const card = p.el.querySelector<HTMLElement>(`.workload-principal.pending[data-id="${pending.id}"]`)!;
    expect(card.textContent).toContain("billing (not a tag yet), tickets (tagged)");
    expect(card.querySelector(".workload-untagged")!.textContent).toContain("Approval is refused until every project is a tag on a Vault item of client-a");
    // Once every project is tagged, no warning.
    view = { ...view, projects: { "client-a": ["billing", "tickets"] } };
    await p.load();
    expect(p.el.querySelector(".workload-untagged")).toBeNull();
    // An organisation's approver: the server sends no principals, and the page says why.
    view = { ...view, owner: false, principals: [] };
    await p.load();
    expect(p.el.querySelector(".workload-principals")).toBeNull();
    expect(p.el.querySelector(".workload-principal")).toBeNull();
    expect(p.el.querySelector(".workloads-approver")!.textContent).toContain("only their workload grants and workloads");
    expect(p.el.querySelector(".workload-live")).not.toBeNull();
  });
});
