// The Approvals page's order (docs/decisions/261210-121203-01-approvals-order.md): every card
// that waits for the owner, whatever its kind, in one list, oldest first (the most urgent: the
// first to expire); then everything already decided that is still listed (live grants, approved
// releases, rules), newest first.

/** One card on the Approvals page. */
export interface QueueItem {
  id: string;
  /** When it was asked for (ms since the epoch); NaN when unknown (sorted as newest). */
  at: number;
  /** Waits for the owner's decision. */
  waiting: boolean;
  /** What the card is drawn from (the Approvals page draws it again when this changes). */
  data: unknown;
  /** Draws the card (called only when the list is drawn). */
  card: () => HTMLElement;
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ULID = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i;

/** The millisecond timestamp of a ULID (the broker's request IDs), NaN for any other ID. */
export function ulidTime(id: string): number {
  if (!ULID.test(id)) return NaN;
  let t = 0;
  for (const c of id.slice(0, 10).toUpperCase()) t = t * 32 + CROCKFORD.indexOf(c);
  return t;
}

/** When an item was asked for: its ULID's time, else `fallback` (ms; NaN when unknown). */
export function askedAt(id: string, fallback = NaN): number {
  const t = ulidTime(id);
  return Number.isNaN(t) ? fallback : t;
}

/** An unknown time counts as now: after every known one. */
const key = (x: QueueItem) => (Number.isNaN(x.at) ? Infinity : x.at);
const byId = (a: QueueItem, b: QueueItem) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/** Waiting items oldest first; decided ones newest first. Ties go by ID, so the order is stable
 * from one poll to the next. */
export function arrange(items: QueueItem[]): { waiting: QueueItem[]; decided: QueueItem[] } {
  const waiting = items.filter((x) => x.waiting).sort((a, b) => key(a) - key(b) || byId(a, b));
  const decided = items.filter((x) => !x.waiting).sort((a, b) => key(b) - key(a) || byId(b, a));
  return { waiting, decided };
}
