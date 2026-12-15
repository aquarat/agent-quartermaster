// Kinds of card the Approvals page loads from a route of their own (issue #17: "approvals
// related to hosts should be presented on the main approvals page, like any other approval").
// Each kind says how to load its view, which of its records wait for the owner (and which are
// decided, if any), and what holds one of its cards while the owner is in the middle of it. The
// page puts them in the one list with every other kind (oldest first, card by card,
// docs/decisions/261210-121203-01-approvals-order.md), counts them on the tab, and the cards
// keep the passkey ceremony of their own route.
//
// A new kind is one entry in QUEUE_KINDS: nothing in app.ts changes.
import { ApiError, type Api } from "./api";
import type { QueueItem } from "./queue";
import type { UIState } from "./types";
import type { Authenticator } from "./webauthn";
import { treeQueue } from "./treeCards";
import { workloadQueue } from "./workloadCards";

/** What a card of an external kind may use. */
export interface KindDeps {
  api: Api;
  auth: Authenticator;
  /** Something changed (a decision went through): poll now. */
  changed: () => void;
  /** The session ended. */
  signedOut: () => void;
}

/** One kind of card on the Approvals page with a view of its own. */
export interface QueueKind<V = unknown> {
  /** The card's kind on the page (data-queue) and the prefix of its place in the list. */
  q: string;
  /** What holds a card of this kind as it is while its record is listed: a review open or
   * loading, a passkey tap under way. A decided card goes, busy or not. */
  busy: string;
  /** Loads the view, or undefined when this broker or this state has none (the page then
   * shows no card of the kind). A 404 counts as none. */
  load(api: Api, s: UIState): Promise<V> | undefined;
  /** Its cards: waiting ones, and decided ones that are still listed. */
  items(view: V, deps: KindDeps): QueueItem[];
  /** What every card of the kind is drawn from besides its own record (it is drawn again when
   * this changes). */
  context?(view: V): unknown;
}

/** Every external kind, in no particular order (the page orders cards by time). */
export const QUEUE_KINDS: QueueKind[] = [workloadQueue, treeQueue];

/** Loads every kind's view; a kind that fails with 404 has none. Other errors propagate, as
 * for the page's other sources. */
export async function loadKinds(api: Api, s: UIState, kinds: QueueKind[] = QUEUE_KINDS): Promise<Map<string, unknown>> {
  const out = new Map<string, unknown>();
  for (const k of kinds) {
    const p = k.load(api, s);
    if (!p) continue;
    const v = await p.catch((e: unknown) => {
      if (e instanceof ApiError && e.status === 404) return undefined;
      throw e;
    });
    if (v !== undefined) out.set(k.q, v);
  }
  return out;
}

/** Every card of every kind loaded, each with its kind. */
export function kindItems(views: Map<string, unknown>, deps: KindDeps, kinds: QueueKind[] = QUEUE_KINDS): (QueueItem & { q: string })[] {
  return kinds.flatMap((k) => (views.has(k.q) ? k.items(views.get(k.q), deps).map((x) => ({ ...x, q: k.q })) : []));
}

/** How many cards of these kinds wait for the owner (the tab's count). */
export function kindWaiting(views: Map<string, unknown>, deps: KindDeps, kinds: QueueKind[] = QUEUE_KINDS): number {
  return kindItems(views, deps, kinds).filter((x) => x.waiting).length;
}

/** The busy check of a kind, by its q. */
export function kindBusy(q: string, kinds: QueueKind[] = QUEUE_KINDS): string | undefined {
  return kinds.find((k) => k.q === q)?.busy;
}

/** What the cards of a kind are drawn from besides their own record. */
export function kindContext(views: Map<string, unknown>, kinds: QueueKind[] = QUEUE_KINDS): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of kinds) if (views.has(k.q) && k.context) out[k.q] = k.context(views.get(k.q));
  return out;
}
