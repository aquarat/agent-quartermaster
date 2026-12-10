// Approvals ready to sign (docs/decisions/261210-140000-01-ready-to-sign.md): which cards are
// kept ready, refreshed before they expire, a choice changed meanwhile, the click.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node", "Event"];

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
}

describe("ready to sign", async () => {
  beforeAll(() => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    for (const k of GLOBALS) G[k] = saved[k];
  });
  const { ReadyTap, ready, READY_TOP, REFRESH_BEFORE_MS, USE_MARGIN_MS, SETTLE_MS } = await import("../src/ready");
  type Prep = { validUntil: number; n: number };
  let doc: Document;
  /** Every fetch a test started: the ones it left open are settled after it (in a page every
   * fetch settles; one left open would hold one of the scheduler's two slots). */
  const open: { resolve: (p: Prep) => void }[] = [];
  beforeEach(() => {
    doc = win.document as unknown as Document;
    doc.body.replaceChildren();
  });
  afterEach(async () => {
    doc.body.replaceChildren();
    for (const c of open.splice(0)) c.resolve({} as Prep);
    await settle();
  });

  /** A card with a ready tap whose fetches are counted and resolved by hand. */
  function card(life = 120_000) {
    const calls: { resolve: (p: Prep) => void; reject: (e: Error) => void }[] = [];
    const taps: Prep[] = [];
    let n = 0;
    const r = new ReadyTap<Prep>({
      label: "Approve with passkey",
      prepare: () =>
        new Promise<Prep>((resolve, reject) => {
          const c = { resolve: () => resolve({ validUntil: Date.now() + life, n: ++n }), reject };
          calls.push(c);
          open.push(c);
        }),
      details: (p) => [`text ${p.n}`],
      tap: (p) => void taps.push(p),
    });
    const el = doc.createElement("article");
    el.setAttribute("data-queue", "request");
    el.append(r.button, r.status, r.details);
    doc.body.append(el);
    return { r, el, calls, taps };
  }

  test(`only the first ${READY_TOP} cards are fetched (plus one the owner points at)`, async () => {
    const cards = Array.from({ length: READY_TOP + 3 }, () => card());
    ready.run();
    await settle();
    // At most two at a time.
    expect(cards.map((c) => c.calls.length)).toEqual([1, 1, 0, 0, 0, 0, 0]);
    for (const c of cards) c.calls[0]?.resolve({} as Prep);
    await settle();
    ready.run();
    await settle();
    for (const c of cards.slice(2, READY_TOP)) c.calls[0]?.resolve({} as Prep);
    await settle();
    expect(cards.map((c) => c.calls.length)).toEqual([1, 1, 1, 1, 0, 0, 0]);
    expect(cards[0]!.r.button.disabled).toBe(false);
    expect(cards[0]!.r.details.textContent).toContain("text 1");
    // Pointing at the last one makes it wanted.
    const last = cards.at(-1)!;
    last.el.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
    await settle();
    expect(last.calls.length).toBe(1);
    expect(last.r.button.textContent).toBe("Preparing…");
    expect(last.r.button.disabled).toBe(true);
  });

  test("fetched again before it expires; the button stays usable meanwhile", async () => {
    const c = card(REFRESH_BEFORE_MS + 1_000);
    ready.run();
    await settle();
    c.calls[0]!.resolve({} as Prep);
    await settle();
    expect(c.r.button.disabled).toBe(false);
    ready.run(Date.now());
    await settle();
    expect(c.calls.length).toBe(1);
    ready.run(Date.now() + 2_000); // inside the refresh window
    await settle();
    expect(c.calls.length).toBe(2);
    // The text prepared before is still valid: approving does not wait for the fresh one.
    expect(c.r.button.disabled).toBe(false);
    expect(c.r.button.textContent).toBe("Approve with passkey");
    c.r.button.click();
    expect(c.taps[0]!.n).toBe(1);
    // The fresh one arrives after the tap started: thrown away (the tap is under way).
    c.calls[1]!.resolve({} as Prep);
    await settle();
    expect(c.r.button.textContent).toBe("Waiting for your passkey…");
  });

  test("a click starts the tap at once with the prepared text, and uses it only once", async () => {
    const c = card();
    ready.run();
    await settle();
    c.calls[0]!.resolve({} as Prep);
    await settle();
    c.r.button.click();
    expect(c.taps.length).toBe(1);
    expect(c.taps[0]!.n).toBe(1);
    expect(c.el.classList.contains("is-tapping")).toBe(true);
    expect(c.r.button.textContent).toBe("Waiting for your passkey…");
    c.r.button.click();
    expect(c.taps.length).toBe(1);
    // Failed or cancelled: prepared again (a challenge is used once).
    c.r.settled(false);
    await settle();
    expect(c.el.classList.contains("is-tapping")).toBe(false);
    expect(c.calls.length).toBe(2);
    c.calls[1]!.resolve({} as Prep);
    await settle();
    // Went through: nothing more is prepared for it (it leaves the page at the next refresh).
    c.r.button.click();
    c.r.settled(true);
    await settle();
    expect(c.calls.length).toBe(2);
    expect(c.r.button.textContent).toBe("Done");
    expect(c.r.button.disabled).toBe(true);
  });

  test("never offered with too little time left for the passkey prompt", async () => {
    const c = card(USE_MARGIN_MS - 1_000);
    ready.run();
    await settle();
    c.calls[0]!.resolve({} as Prep);
    await settle();
    expect(c.r.button.disabled).toBe(true);
    c.r.button.click();
    expect(c.taps.length).toBe(0);
    expect(c.calls.length).toBe(2); // fetched again at once
  });

  test("a choice changed while fetching: the older text is thrown away", async () => {
    const c = card();
    ready.run();
    await settle();
    c.r.invalidate();
    c.r.invalidate(); // changed twice quickly: fetched once, after the owner stops
    await settle();
    expect(c.calls.length).toBe(1);
    await new Promise((r) => setTimeout(r, SETTLE_MS + 50));
    await settle();
    expect(c.calls.length).toBe(2);
    c.calls[0]!.resolve({} as Prep); // the old choice's text: n = 1
    await settle();
    expect(c.r.button.disabled).toBe(true);
    c.calls[1]!.resolve({} as Prep);
    await settle();
    expect(c.r.button.disabled).toBe(false);
    c.r.button.click();
    expect(c.taps[0]!.n).toBe(2);
  });

  test("a failed fetch says why and offers Try again", async () => {
    const c = card();
    ready.run();
    await settle();
    c.calls[0]!.reject(new Error("the broker is busy"));
    await settle();
    expect(c.r.status.textContent).toBe("Not ready: the broker is busy");
    expect(c.r.button.textContent).toBe("Try again");
    // Not fetched again by itself straight away.
    ready.run();
    await settle();
    expect(c.calls.length).toBe(1);
    c.r.button.click();
    await settle();
    expect(c.calls.length).toBe(2);
  });

  test("a hidden page keeps nothing ready", async () => {
    const c = card();
    Object.defineProperty(doc, "visibilityState", { value: "hidden", configurable: true });
    try {
      ready.run();
      await settle();
      expect(c.calls.length).toBe(0);
    } finally {
      Object.defineProperty(doc, "visibilityState", { value: "visible", configurable: true });
    }
  });
});
