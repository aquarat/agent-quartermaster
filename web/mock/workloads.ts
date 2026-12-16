// Hosts → Workloads in the mock (docs/WORKLOADS.md): one launcher and one resource service,
// a running workload and a grant request waiting for the owner. Automatic approval (decision
// 261215-160000-01): the owner signs a subset of the launcher's ceiling; turning it off needs
// the session only.
import { automaticParams, grantParams, normalAutomatic, principalParams, type WorkloadAutomatic, type WorkloadGrant, type WorkloadPrincipal, type WorkloadView } from "../src/workloadplan";
import { ulid } from "./ulid";

const fp = (s: string) => "SHA256:" + Buffer.from(s.padEnd(32, "0").slice(0, 32)).toString("base64").replace(/=+$/, "");

export class MockWorkloads {
  view: WorkloadView;

  constructor() {
    const now = Date.now();
    const launcher: WorkloadPrincipal = {
      id: ulid(), ref: "", role: "launcher", name: "harness", host: "worker-1", enrollment: ulid(), address: "192.0.2.21", key_fingerprint: fp("launcher"),
      ceiling: { audiences: ["model-gateway"], max_ttl_seconds: 3600, max_uses: 100, operations: ["chat"], organisations: ["client-a"], projects: ["tickets"], resources: ["model:small"] },
      audience: "", reason: "Simple Harness starts client jobs here", status: "active", created: now - 86_400_000, expires: now,
    };
    const resource: WorkloadPrincipal = {
      id: ulid(), ref: "", role: "resource", name: "model-gw", host: "gateway-1", enrollment: ulid(), address: "192.0.2.22", key_fingerprint: fp("resource"),
      ceiling: null, audience: "model-gateway", reason: "the model gateway checks each call", status: "active", created: now - 86_400_000, expires: now,
    };
    for (const p of [launcher, resource]) p.ref = p.id.slice(-6);
    const workload = ulid();
    const grant: WorkloadGrant = {
      id: ulid(), ref: "", workload, label: "ticket-summary #4821", launcher: launcher.name, launcher_id: launcher.id, launcher_key: launcher.key_fingerprint, host: launcher.host,
      enrollment: launcher.enrollment, address: launcher.address, org_id: "a".repeat(32), organisation: "client-a", project: "tickets", proof_key_fingerprint: fp("proof"),
      audience: "model-gateway", resource: "model:small", operation: "chat", ttl_seconds: 900, max_uses: 40, uses: 0, reason: "summarise the client's open tickets",
      status: "pending", created: now - 30_000, deadline: now + 570_000,
    };
    grant.ref = grant.id.slice(-6);
    this.view = {
      principals: [launcher, resource],
      grants: [grant],
      workloads: [{ id: workload, ref: workload.slice(-6), launcher: launcher.name, launcher_id: launcher.id, host: launcher.host, organisation: "client-a", project: "tickets", label: grant.label, proof_key_fingerprint: grant.proof_key_fingerprint, status: "active", created: now - 40_000 }],
      owner: true,
      projects: { "client-a": ["tickets"] },
    };
  }

  /** The subset a challenge for automatic-on carried, by launcher, until it is applied. */
  private chosen = new Map<string, WorkloadAutomatic>();

  /** The record a decision signs, or null for an unknown or decided item (or a bad subset). */
  params(action: string, id: string, automatic?: unknown): string | null {
    if (action === "automatic-on") {
      const p = this.view.principals.find((x) => x.id === id && x.status === "active" && x.role === "launcher");
      const a = automatic as WorkloadAutomatic | undefined;
      const c = p?.ceiling;
      if (!p || !c || !a || typeof a !== "object") return null;
      const inside = (l: unknown, ceil: string[]) => Array.isArray(l) && l.length > 0 && l.every((x) => ceil.includes(x));
      if (!inside(a.audiences, c.audiences) || !inside(a.operations, c.operations) || !inside(a.organisations, c.organisations) || !inside(a.projects, c.projects) || !inside(a.resources, c.resources)) return null;
      if (!(a.max_ttl_seconds >= 60 && a.max_ttl_seconds <= c.max_ttl_seconds && a.max_uses >= 1 && a.max_uses <= c.max_uses && a.max_grants_per_hour >= 1 && a.max_grants_per_hour <= 600 && a.duration_seconds >= 60 && a.duration_seconds <= 86400)) return null;
      const n = normalAutomatic(a);
      this.chosen.set(id, n);
      return automaticParams(p, n);
    }
    if (action.startsWith("principal-")) {
      const p = this.view.principals.find((x) => x.id === id && x.status === "pending");
      return p ? principalParams(p) : null;
    }
    const g = this.view.grants.find((x) => x.id === id && x.status === "pending");
    return g ? grantParams(g) : null;
  }

  apply(action: string, id: string): void {
    const approve = action.endsWith("-approve");
    if (action === "automatic-on") {
      const p = this.view.principals.find((x) => x.id === id)!;
      const now = Date.now();
      const subset = this.chosen.get(id)!;
      p.automatic = { id: ulid(), subset, since: now, until: now + subset.duration_seconds * 1000, grants_last_hour: 0 };
      return;
    }
    if (action.startsWith("principal-")) {
      const p = this.view.principals.find((x) => x.id === id)!;
      p.status = approve ? "active" : "denied";
      if (!approve) this.view.principals = this.view.principals.filter((x) => x !== p);
      return;
    }
    const g = this.view.grants.find((x) => x.id === id)!;
    if (approve) {
      g.status = "approved";
      g.not_after = Date.now() + g.ttl_seconds * 1000;
    } else this.view.grants = this.view.grants.filter((x) => x !== g);
  }

  revoke(what: unknown, id: unknown): boolean {
    const v = this.view;
    if (what === "automatic") {
      const p = v.principals.find((x) => x.id === id && x.automatic);
      if (!p) return false;
      delete p.automatic;
      return true;
    }
    if (what === "grant") {
      const n = v.grants.length;
      v.grants = v.grants.filter((g) => g.id !== id);
      return v.grants.length !== n;
    }
    if (what === "workload") {
      const n = v.workloads.length;
      v.workloads = v.workloads.filter((w) => w.id !== id);
      v.grants = v.grants.filter((g) => g.workload !== id);
      return v.workloads.length !== n;
    }
    if (what === "principal") {
      const n = v.principals.length;
      v.principals = v.principals.filter((p) => p.id !== id);
      v.workloads = v.workloads.filter((w) => w.launcher_id !== id);
      v.grants = v.grants.filter((g) => g.launcher_id !== id);
      return v.principals.length !== n;
    }
    return false;
  }
}
