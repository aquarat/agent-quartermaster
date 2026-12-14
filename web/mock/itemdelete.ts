// The mock's deletion requests (docs/API.md "Item deletion requests"), as aqmasd's
// itemdelete.go does them for a simpler state: a host asks to delete a whole item, and the vault
// actions item-delete-approve (the Vault's own delete: the bin) and item-delete-deny. The signed
// metadata is built here from the mock's own records, as reviewItemDelete builds it (not with
// the page's builders), so the page's canonical check is a real one.
import type { ItemDeletionOwner, ItemUse } from "../src/types";
import { BIN_SECONDS, type VaultSet } from "../src/vault";
import type { MockVault } from "./vault";
import { ulid } from "./ulid";

const ref = (id: string) => id.slice(-6).toUpperCase();
const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const fingerprintOf = (s: VaultSet) => (s.kind === "signer" || s.kind === "ssh-key" ? (s.fingerprint ?? "") : "");
const actsAs = (s: VaultSet) => (s.kind === "github" ? s.login : s.kind === "forgejo" ? `${s.forgejo!.login} at ${s.forgejo!.base_url}` : undefined);

export class MockItemDeletes {
  /** Every request (any status; `state` lists the pending ones). */
  requests: ItemDeletionOwner[] = [];

  constructor(private v: MockVault) {}

  private get fail() {
    return this.v.deps.fail;
  }

  /** A host asks to delete the item at `path` (as `aqmas item delete` does). */
  add(path: string, opts: { host?: string; reason?: string; uses?: ItemUse[]; recent?: { host: string; at: number }[]; pending?: number } = {}): string {
    const s = this.v.sets.find((x) => pathOf(x) === path);
    if (!s) throw new Error("no item " + path);
    const hst = this.v.hosts.find((x) => x.name === (opts.host ?? "build-1"))!;
    const id = ulid();
    const a = actsAs(s);
    this.requests.push({
      id, ref: ref(id), kind: "item-delete", status: "pending", path, set_id: s.set_id, item_kind: s.kind, title: s.set_title, revision: s.revision,
      host: hst.name, address: hst.address, enrollment: hst.enrollment, class: hst.class, admission_generation: hst.orgs.get(s.org_id)?.generation ?? 1,
      reason: opts.reason ?? "a duplicate of the item this host uses", created_at: Date.now(), expires_at: Date.now() + 600_000,
      ...(a ? { acts_as: a } : {}), ...(fingerprintOf(s) ? { fingerprint: fingerprintOf(s) } : {}),
      uses: opts.uses ?? [], pending: opts.pending ?? 0, recent: opts.recent ?? [], others_of_kind: 0,
    });
    return id;
  }

  /** The deletion part of the Vault state: what the card shows, the item as it is now. */
  state() {
    const now = Date.now();
    return {
      item_deletions: this.requests
        .filter((r) => r.status === "pending" && r.expires_at > now)
        .map((r) => {
          const s = this.v.sets.find((x) => x.set_id === r.set_id);
          const stale = !s ? "the item is gone" : s.revision !== r.revision || pathOf(s) !== r.path || s.kind !== r.item_kind ? "the item changed since the host asked" : undefined;
          return { ...r, others_of_kind: s ? this.v.sets.filter((x) => x.kind === s.kind && x.set_id !== s.set_id && x.org_id === s.org_id).length : 0, ...(stale ? { stale } : {}) };
        }),
    };
  }

  /** The signed metadata of item-delete-approve and item-delete-deny. */
  review(c: Record<string, unknown>): Record<string, unknown> {
    const fail = this.fail;
    const r = this.requests.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
    if (r.status !== "pending" || r.expires_at <= Date.now()) fail(409, "conflict", "decision no longer available");
    if (c.ttl_seconds !== undefined || c.revision !== undefined || c.standing_seconds !== undefined || c.repositories !== undefined) fail(400, "bad_request", "a deletion request is approved or denied as it is");
    const s = this.v.sets.find((x) => x.set_id === r.set_id);
    if (!s || s.revision !== r.revision || pathOf(s) !== r.path || s.kind !== r.item_kind) return fail(409, "conflict", "the item changed or is gone since the host asked: this request can no longer be decided");
    const m: Record<string, unknown> = {
      org_id: s.org_id, org_slug: s.org_slug, org_title: s.org_title, service_id: s.service_id, service_slug: s.service_slug, service_title: s.service_title, set_id: s.set_id, set_slug: s.set_slug, set_title: s.set_title, kind: s.kind, revision: s.revision,
      request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, admission_generation: r.admission_generation, path: r.path, fingerprint: fingerprintOf(s),
    };
    if (c.action === "item-delete-approve") m.bin_seconds = BIN_SECONDS;
    return m;
  }

  /** Applies a signed decision; `note` is the owner's reason for a denial. */
  apply(action: string, id: string, note: string | undefined): unknown {
    const r = this.requests.find((x) => x.id === id)!;
    if (action === "item-delete-deny") {
      Object.assign(r, { status: "denied", ...(note ? { owner_note: note } : {}) });
      this.v.deps.audit("vault_item_delete_deny", "request:" + r.id, `${r.path} host=${r.host}`);
      return { ok: true };
    }
    r.status = "deleted";
    const s = this.v.sets.find((x) => x.set_id === r.set_id)!;
    const out = this.v.bin(s, `request=${r.id} host=${r.host}`);
    // As the store's trigger: other requests about the item end.
    for (const x of this.requests) if (x.set_id === s.set_id && x.status === "pending") x.status = "expired";
    return { ...out, path: r.path };
  }
}
