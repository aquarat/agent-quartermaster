// Approvals ready to sign (docs/decisions/261210-140000-01-ready-to-sign.md): a card holds the
// broker's text for its approval, fetched before the owner clicks, so "Approve with passkey"
// starts the passkey prompt inside the click. The text is in an expandable section on the card,
// to read before clicking.
//
// A challenge lives 2 minutes and, on a sealed store, holds one of the broker's open attempts
// (at most 64 pending and 60 a minute, for everyone). So only some cards are kept ready: the
// first few waiting ones (the list is oldest first) and any on screen, and only while the page
// is visible. Each is fetched again shortly before it expires.
import { h, replace, type Child } from "./dom";
import { visibleText as vt } from "./format";

/** What a card needs of a prepared approval. */
export interface ReadyPrep {
  /** When the broker stops accepting it (ms). */
  validUntil: number;
}

/** How many cards are kept ready at once, beyond those on screen. */
export const READY_TOP = 4;
/** At most this many on screen (or pointed at) besides. */
export const READY_VISIBLE = 4;
/** Fetched again this long before it expires; never used with less than USE_MARGIN_MS left, so
 * the passkey prompt (a phone through a QR code can be slow) has time before the broker stops
 * accepting it. */
export const REFRESH_BEFORE_MS = 60_000;
export const USE_MARGIN_MS = 45_000;
/** After a failed fetch, wait this long before the next try (the broker may be at its limit). */
export const RETRY_MS = 30_000;
/** A changed choice is fetched once the owner has stopped changing it for this long. */
export const SETTLE_MS = 400;
/** A card the owner points at or moves focus into is kept ready this long. */
export const INTEREST_MS = 120_000;
/** A fetch that has not answered by then counts as failed (a stalled connection must not hold
 * a slot for good). */
export const FETCH_TIMEOUT_MS = 20_000;
/** At most this many fetches at a time (counting those whose result will be thrown away). */
const CONCURRENT = 2;

type State = "idle" | "fetching" | "tapping" | "failed" | "done";

export interface ReadyOptions<P extends ReadyPrep> {
  /** The button's words, such as "Approve with passkey". */
  label: string;
  cls?: string;
  /** Fetch and check the broker's text for the choice as it is now. */
  prepare: () => Promise<P>;
  /** What the expandable section shows of a prepared approval. */
  details: (p: P) => Child[];
  /** Warnings shown next to the button, not folded away (indefinite, auto-approval, ...). */
  alerts?: (p: P) => Child[];
  /** Start the passkey prompt for `p`; must call navigator.credentials.get before any await. */
  tap: (p: P) => void;
}

/** One card's ready approval: its button, its "what your passkey signs" section, its state. */
export class ReadyTap<P extends ReadyPrep> {
  readonly button: HTMLButtonElement;
  readonly details: HTMLDetailsElement;
  /** Warnings about what is prepared, next to the button. */
  readonly alerts = h("div", { class: "ready-alerts" });
  private body = h("div", { class: "signed-body" });
  private note = h("p", { class: "ready-note muted", role: "status" });
  private state: State = "idle";
  /** The text prepared last; kept while a fresh one is fetched, and while the card is not
   * wanted (it is still valid at the broker: fetching another would only add load). */
  private prepared: P | null = null;
  /** Bumped when the choice changes or a tap starts: a fetch from before is thrown away. */
  private gen = 0;
  /** No fetch before this (after a failure; just after a changed choice). */
  private notBefore = 0;
  /** The owner pointed at or moved focus into the card: kept ready until then. */
  interestUntil = 0;

  constructor(private o: ReadyOptions<P>) {
    this.button = h("button", { class: `btn approve ready-tap ${o.cls ?? ""}`.trim(), type: "button", disabled: true }, o.label);
    this.button.addEventListener("click", () => this.click());
    this.details = h("details", { class: "signed ready-signed" }, h("summary", null, "What your passkey signs"), this.body);
    this.draw();
    ready.add(this);
  }

  /** The card this belongs to (for its place on the page). */
  get el(): HTMLElement {
    return this.button;
  }

  /** The note under the button (a failed fetch says why). */
  get status(): HTMLElement {
    return this.note;
  }

  get active(): boolean {
    return this.state === "fetching" || this.state === "tapping";
  }

  /** Still on a page (a card taken off the page, or a page torn down, draws nothing). */
  private get alive(): boolean {
    return typeof document !== "undefined" && this.button.isConnected;
  }

  private usable(now = Date.now()): P | null {
    const p = this.prepared;
    return p && p.validUntil - now >= USE_MARGIN_MS ? p : null;
  }

  /** The owner changed a choice: what was prepared no longer matches. */
  invalidate(): void {
    if (this.state === "tapping" || this.state === "done") return;
    this.gen++;
    this.prepared = null;
    this.state = "idle";
    this.notBefore = Date.now() + SETTLE_MS;
    replace(this.note);
    this.draw();
    setTimeout(() => ready.kick(), SETTLE_MS + 10);
  }

  /** Used by the scheduler. */
  needs(now: number): boolean {
    if (this.state === "fetching" || this.state === "tapping" || this.state === "done") return false;
    if (now < this.notBefore) return false;
    return !this.prepared || this.prepared.validUntil - now < REFRESH_BEFORE_MS;
  }

  async fetch(): Promise<void> {
    const gen = this.gen;
    this.state = "fetching";
    this.draw();
    try {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const p = await Promise.race([
        this.o.prepare(),
        new Promise<never>((_, reject) => (timer = setTimeout(() => reject(Error("the broker did not answer in time")), FETCH_TIMEOUT_MS))),
      ]).finally(() => clearTimeout(timer));
      if (gen !== this.gen || !this.alive) return;
      this.prepared = p;
      this.state = "idle";
      replace(this.note);
    } catch (e) {
      if (gen !== this.gen || !this.alive) return;
      this.notBefore = Date.now() + RETRY_MS;
      // What was prepared before stays usable while it lasts; otherwise say why.
      this.state = this.usable() ? "idle" : "failed";
      if (this.state === "failed") {
        this.prepared = null;
        replace(this.note, vt(`Not ready: ${e instanceof Error ? e.message : String(e)}`));
      }
      throw e;
    } finally {
      if (gen === this.gen && this.alive) this.draw();
    }
  }

  private click(): void {
    if (this.state === "failed") {
      // "Try again": fetch now.
      this.notBefore = 0;
      this.state = "idle";
      replace(this.note);
      this.draw();
      ready.kick();
      return;
    }
    if (this.state === "tapping" || this.state === "done") return;
    const p = this.usable();
    if (!p) {
      // Too close to expiry (or nothing yet): fetch again; the button comes back in a moment.
      this.prepared = null;
      this.draw();
      ready.kick();
      return;
    }
    // A challenge is used once, whatever happens next; a fetch under way is for nothing now.
    this.gen++;
    this.prepared = null;
    this.state = "tapping";
    this.draw();
    this.card?.classList.add("is-tapping");
    try {
      this.o.tap(p);
    } catch (e) {
      this.settled(false);
      throw e;
    }
  }

  private get card(): HTMLElement | null {
    return this.button.closest<HTMLElement>("[data-queue], .card");
  }

  /** The tap is over. Went through: nothing more to prepare (the card leaves at the next
   * refresh). Failed or cancelled: prepared again if still wanted. */
  settled(ok = false): void {
    this.card?.classList.remove("is-tapping");
    // Went through: the owner's choice is used; nothing on the card is theirs to keep any more.
    if (ok) this.card?.removeAttribute("data-chosen");
    if (this.state === "tapping") this.state = ok ? "done" : "idle";
    this.draw();
    if (!ok) ready.kick();
  }

  /** Redraws when the prepared text stops being usable (the button must not offer it then). */
  private expiry: ReturnType<typeof setTimeout> | undefined;

  private draw(): void {
    clearTimeout(this.expiry);
    const left = this.usable() ? this.prepared!.validUntil - USE_MARGIN_MS - Date.now() : -1;
    if (left >= 0) this.expiry = setTimeout(() => this.alive && this.draw(), left + 50);
    const s = this.state, p = this.usable() ?? this.prepared;
    const can = s !== "tapping" && s !== "done" && !!this.usable();
    this.button.disabled = !can && s !== "failed";
    this.button.textContent = s === "tapping" ? "Waiting for your passkey…" : s === "done" ? "Done" : can ? this.o.label : s === "failed" ? "Try again" : "Preparing…";
    if (p && s !== "tapping" && s !== "done") {
      replace(this.body, ...this.o.details(p));
      replace(this.alerts, ...(this.o.alerts?.(p) ?? []));
    } else if (s !== "failed") {
      replace(this.body, h("p", { class: "muted" }, s === "tapping" || s === "done" ? "Used for this approval." : "Being prepared: the text appears here before you can approve."));
      replace(this.alerts);
    } else replace(this.alerts);
  }
}

/** What the scheduler needs of a card's ready tap. */
interface Schedulable {
  readonly el: HTMLElement;
  interestUntil: number;
  needs(now: number): boolean;
  fetch(): Promise<void>;
}

/** Decides which cards are kept ready. Driven by the page's one-second tick (and kicks). */
class Readiness {
  private all = new Set<Schedulable>();
  private kicked = false;
  /** Fetches under way, including those whose result will be thrown away. */
  private inflight = 0;
  /** The broker said it is at its limit: nothing is fetched before this. */
  private pausedUntil = 0;

  add(r: Schedulable): void {
    this.all.add(r);
    this.listen();
    this.kick();
  }

  /** The document the listeners are on (tests swap documents). */
  private listening: Document | null = null;

  /** Pointing at a card, or moving focus into it, makes it wanted (prepared within moments). */
  private listen(): void {
    if (typeof document === "undefined" || this.listening === document) return;
    this.listening = document;
    const interest = (ev: Event) => {
      const card = (ev.target as Element | null)?.closest?.("[data-queue], .card");
      if (!card) return;
      let hit = false;
      for (const r of this.all)
        if (card.contains(r.el)) {
          r.interestUntil = Date.now() + INTEREST_MS;
          hit = true;
        }
      if (hit) this.kick();
    };
    for (const type of ["pointerover", "focusin", "click"]) document.addEventListener(type, interest, { passive: true, capture: true });
    // Back to this window: prepare what it shows.
    if (typeof window !== "undefined") window.addEventListener("focus", () => this.kick());
  }

  /** Run soon (a choice changed, a card appeared, a tap ended). */
  kick(): void {
    if (this.kicked) return;
    this.kicked = true;
    queueMicrotask(() => {
      this.kicked = false;
      this.run();
    });
  }

  /** Which cards to keep ready, and fetch for those that need it. */
  run(now = Date.now()): void {
    if (typeof document === "undefined") return;
    // Forget cards no longer on the page (or on another document: a page torn down).
    for (const r of this.all) if (!r.el.isConnected || r.el.ownerDocument !== document) this.all.delete(r);
    const live = [...this.all];
    // Hidden, or another window has the focus: nothing is fetched (what is prepared is kept:
    // it is still valid at the broker). Only the page the owner is using prepares, so several
    // open tabs and devices do not add up against the broker's limits.
    const focused = typeof document.hasFocus !== "function" || document.hasFocus();
    if (document.visibilityState !== "visible" || !focused || now < this.pausedUntil) return;
    // In page order: the waiting list is oldest first, so the first few are the most urgent.
    live.sort((a, b) => (a.el.compareDocumentPosition(b.el) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
    const height = typeof window !== "undefined" ? window.innerHeight || 0 : 0;
    const onScreen = (r: Schedulable) => {
      const box = r.el.closest<HTMLElement>("[data-queue], .card") ?? r.el;
      const rect = box.getBoundingClientRect();
      return height > 0 && rect.bottom > 0 && rect.top < height && (rect.width > 0 || rect.height > 0);
    };
    const want = new Set(live.slice(0, READY_TOP));
    let extra = 0;
    for (const r of live) if (!want.has(r) && extra < READY_VISIBLE && (r.interestUntil > now || onScreen(r))) (want.add(r), extra++);
    for (const r of live) {
      if (this.inflight >= CONCURRENT) break;
      if (!want.has(r) || !r.needs(now)) continue;
      this.inflight++;
      r.fetch()
        .catch((e: unknown) => {
          // The broker's open-attempt limit (429 rate_limited): every card waits, not only this one.
          const x = e as { status?: unknown; code?: unknown; message?: unknown };
          if (x?.status === 429 || x?.code === "rate_limited" || /too many unfinished/i.test(String(x?.message ?? ""))) this.pausedUntil = Date.now() + RETRY_MS;
        })
        .finally(() => {
          this.inflight--;
          this.kick();
        });
    }
  }
}

export const ready = new Readiness();
