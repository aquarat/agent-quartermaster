// Agents reading and changing aqmas in the mock (docs/TREE.md): nothing waits at first; a test
// adds read requests and write batches to view.pending.
import { readParams, writeParams, type TreeAction, type TreeRequest, type TreeView } from "../src/treeplan";

export class MockTree {
  view: TreeView = { pending: [], live: [], max_rule_seconds: 86400 };

  /** The record a decision signs, or null for an unknown or decided request. The read's
   * lengths are the owner's choice, checked as the broker does (treeDecision). */
  params(action: TreeAction, id: string, ttl: number, standing: number): string | null {
    const r = this.view.pending.find((x) => x.id === id && x.status === "pending");
    if (!r || (r.kind === "read") !== action.startsWith("read-")) return null;
    if (r.kind === "write") return ttl || standing ? null : writeParams(r);
    if (action === "read-deny") return readParams(r, r.ttl_seconds ?? 0, 0);
    const asked = r.ttl_seconds ?? 0;
    if (ttl <= 0 || ttl > asked || standing < 0 || standing > this.view.max_rule_seconds || (standing > 0 && standing < ttl)) return null;
    return readParams(r, ttl, standing);
  }

  /** Records a decision: a read approval becomes a live grant; anything else just goes. */
  apply(action: TreeAction, id: string, ttl: number, standing: number): void {
    const r = this.view.pending.find((x) => x.id === id)!;
    this.view.pending = this.view.pending.filter((x) => x !== r);
    if (action !== "read-approve") return;
    const now = Date.now();
    const live: TreeRequest = { ...r, status: "approved", decided: now, grant_seconds: ttl, until: now + ttl * 1000 };
    if (standing > 0) live.standing_until = now + standing * 1000;
    this.view.live.push(live);
  }

  revoke(id: string): boolean {
    const n = this.view.live.length;
    this.view.live = this.view.live.filter((x) => x.id !== id);
    return this.view.live.length < n;
  }
}
