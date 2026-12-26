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
  const { ReadyTap, ready, READY_TOP, REFRESH_BEFORE_MS, USE_MARGIN_MS, SETTLE_MS, PLACE_SETTLE_MS } = await import("../src/ready");
  type Prep = { validUntil: number; n: number };
  let doc: Document;
  /** Every fetch a test started: the ones it left open are settled after it (in a page every
   * fetch settles; one left open would hold one of the scheduler's two slots). */
  const open: { resolve: (p: Prep) => void }[] = [];
  beforeEach(() => {
    doc = win.document as unknown as Document;
    doc.body.replaceChildren();
    // The scheduler forgets where the mouse pointer was (as after a scroll).
    doc.dispatchEvent(new win.Event("wheel") as unknown as Event);
  });
  /** A click by mouse as a browser reports it (a key press, like click(), has detail 0). */
  const mouseClick = (el: HTMLElement) => void el.dispatchEvent(new win.PointerEvent("click", { bubbles: true, detail: 1, pointerType: "mouse" }) as unknown as Event);
  /** The mouse pointer seen on an element. */
  const mouseOn = (el: HTMLElement) => void el.dispatchEvent(new win.PointerEvent("pointermove", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
  afterEach(async () => {
    doc.body.replaceChildren();
    for (const c of open.splice(0)) c.resolve({} as Prep);
    await settle();
  });

  /** A card with a ready tap whose fetches are counted and resolved by hand. */
  function card(life = 120_000, id?: string) {
    const calls: { resolve: (p: Prep) => void; reject: (e: Error) => void }[] = [];
    const taps: Prep[] = [];
    let n = 0;
    const el = doc.createElement("article");
    el.setAttribute("data-queue", "request");
    if (id) el.setAttribute("data-id", id);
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

  /** Cards that are ready and have been in their place for a while. */
  async function settled(n: number, ids?: string[]) {
    const cards = Array.from({ length: n }, (_, i) => card(120_000, ids?.[i]));
    for (let i = 0; i < 4 && cards.some((c) => c.r.button.disabled); i++) {
      ready.run();
      await settle();
      for (const c of cards) c.calls.at(-1)?.resolve({} as Prep);
      await settle();
    }
    for (const c of cards) c.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    return cards;
  }

  test("a click by pointer does not count on a card that has just appeared or changed place, and says so", async () => {
    const c = card();
    ready.run();
    await settle();
    c.calls[0]!.resolve({} as Prep);
    await settle();
    // The card has only just appeared.
    expect(c.r.button.disabled).toBe(false);
    mouseClick(c.r.button);
    expect(c.taps.length).toBe(0);
    expect(c.r.status.textContent).toBe("Nothing was signed: this card appeared or moved just before the click. Check that it is the request you meant, then press the button again.");
    expect(c.r.button.textContent).toBe("Approve with passkey");
    expect(c.r.button.disabled).toBe(false);
    // In its place for long enough: the click counts, with the text prepared before.
    c.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    mouseClick(c.r.button);
    expect(c.taps.length).toBe(1);
    expect(c.taps[0]!.n).toBe(1);
    expect(c.r.status.textContent).toBe("");

    // A card above left: the page says which cards changed place.
    const [gone, d] = await settled(2);
    gone!.el.remove();
    ready.moved([d!.el]);
    mouseClick(d!.r.button);
    expect(d!.taps.length).toBe(0);
    expect(d!.r.status.textContent).toContain("appeared or moved just before the click");
    // A click whose press the page saw on the button is a click by pointer, whatever its detail.
    d!.r.button.dispatchEvent(new win.PointerEvent("pointerdown", { bubbles: true, pointerType: "touch" }) as unknown as Event);
    d!.r.button.click();
    expect(d!.taps.length).toBe(0);
  });

  test("a key press goes to the button that has focus, wherever its card has moved", async () => {
    const [gone, d] = await settled(2);
    gone!.el.remove();
    ready.moved([d!.el]);
    d!.r.button.click(); // detail 0, as Enter or Space on the focused button
    expect(d!.taps.length).toBe(1);
  });

  test("a card the list moved under a mouse pointer at rest takes no click, however long the pointer rests", async () => {
    const [a, b] = await settled(2);
    mouseOn(a!.r.button);
    // a leaves by itself (expired, withdrawn, decided elsewhere); b takes its place.
    a!.el.remove();
    ready.moved([b!.el]);
    b!.r.placedAt = Date.now() - 60_000; // a minute later
    mouseOn(b!.r.button); // the pointer trembles on the button
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(0);
    expect(b!.r.status.textContent).toBe("Nothing was signed: the list moved, and this is not the card the pointer was on. Check that it is the request you meant, then press the button again.");
    // Said once; the next click counts after a moment, not at once (a double click).
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(0);
    expect(b!.r.status.textContent).toContain("appeared or moved just before the click");
    b!.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(1);
  });

  test("a pointer that went to another card and came back is aimed again; a card that did not move stays aimed at", async () => {
    const [a, b, c] = await settled(3);
    mouseOn(a!.r.button);
    a!.el.remove();
    ready.moved([b!.el, c!.el]);
    for (const x of [b!, c!]) x.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    mouseOn(b!.el); // where the pointer found itself
    mouseOn(c!.el);
    mouseOn(b!.r.button);
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(1);

    // The pointer rests on the first card; one below it leaves: the first did not move.
    doc.body.replaceChildren();
    const [first, second, third] = await settled(3);
    mouseOn(first!.r.button);
    second!.el.remove();
    ready.moved([third!.el]);
    mouseClick(first!.r.button);
    expect(first!.taps.length).toBe(1);
  });

  test("after the owner's own decision the card that moves up takes a click once it has settled", async () => {
    const [a, b] = await settled(2);
    mouseOn(a!.r.button);
    mouseClick(a!.r.button);
    expect(a!.taps.length).toBe(1);
    a!.r.settled(true);
    expect(a!.el.hasAttribute("data-decided")).toBe(true);
    a!.el.remove();
    ready.moved([b!.el], true);
    // Not at once (a second click meant for the first card) ...
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(0);
    expect(b!.r.status.textContent).toContain("appeared or moved just before the click");
    // ... but without moving the pointer away first.
    b!.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    mouseClick(b!.r.button);
    expect(b!.taps.length).toBe(1);
  });

  test("several cards leaving one after another under a mouse pointer at rest still leave the third card unclickable", async () => {
    const pressAndClick = (el: HTMLElement) => {
      el.dispatchEvent(new win.PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      el.dispatchEvent(new win.PointerEvent("pointerup", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      mouseClick(el);
    };
    const [a, b, c] = await settled(3, ["req-a", "req-b", "req-c"]);
    mouseOn(a!.r.button);
    // First poll: a leaves; the browser reports pointerover on b, now under the resting cursor.
    a!.el.remove();
    ready.moved([b!.el, c!.el]);
    b!.r.button.dispatchEvent(new win.PointerEvent("pointerover", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    // Second poll: b leaves as well; c moves under the still-stationary cursor.
    b!.el.remove();
    ready.moved([c!.el]);
    c!.r.placedAt = Date.now() - 60_000;
    pressAndClick(c!.r.button);
    expect(c!.taps.length).toBe(0);
    expect(c!.r.status.textContent).toBe("Nothing was signed: the list moved, and this is not the card the pointer was on. Check that it is the request you meant, then press the button again.");
    // Once told and settled, the next click counts.
    c!.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    pressAndClick(c!.r.button);
    expect(c!.taps.length).toBe(1);
  });

  test("rebuilding the shifted card in place with the same data-id does not clear the stationary-pointer guard", async () => {
    const pressAndClick = (el: HTMLElement) => {
      el.dispatchEvent(new win.PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      el.dispatchEvent(new win.PointerEvent("pointerup", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      mouseClick(el);
    };
    const [a, b1] = await settled(2, ["req-a", "req-b"]);
    mouseOn(a!.r.button);
    a!.el.remove();
    ready.moved([b1!.el]);
    b1!.r.button.dispatchEvent(new win.PointerEvent("pointerover", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    // Next poll rebuilds req-b in place (new DOM element, same data-id).
    b1!.el.remove();
    const [b2] = await settled(1, ["req-b"]);
    ready.moved([b2!.el]);
    b2!.r.placedAt = Date.now() - 60_000;
    pressAndClick(b2!.r.button);
    expect(b2!.taps.length).toBe(0);
    expect(b2!.r.status.textContent).toBe("Nothing was signed: the list moved, and this is not the card the pointer was on. Check that it is the request you meant, then press the button again.");

    // Conversely, rebuilding the originally aimed-at card itself in place keeps it aimed once settled.
    doc.dispatchEvent(new win.Event("wheel") as unknown as Event);
    doc.body.replaceChildren();
    const [orig1] = await settled(1, ["req-same"]);
    mouseOn(orig1!.r.button);
    orig1!.el.remove();
    const [orig2] = await settled(1, ["req-same"]);
    ready.moved([orig2!.el]);
    orig2!.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    pressAndClick(orig2!.r.button);
    expect(orig2!.taps.length).toBe(1);
  });

  test("an owner-initiated move clears an earlier stationary-pointer hold", async () => {
    const pressAndClick = (el: HTMLElement) => {
      el.dispatchEvent(new win.PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      el.dispatchEvent(new win.PointerEvent("pointerup", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
      mouseClick(el);
    };
    const [a, b, c] = await settled(3, ["req-a", "req-b", "req-c"]);
    mouseOn(a!.r.button);
    // a leaves by itself: aimed holds on req-a while b sits under the cursor.
    a!.el.remove();
    ready.moved([b!.el, c!.el], false);
    b!.r.button.dispatchEvent(new win.PointerEvent("pointerover", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    // The owner then decides b (e.g. by keyboard or sheet): own = true clears aimed.
    b!.el.remove();
    ready.moved([c!.el], true);
    pressAndClick(c!.r.button);
    expect(c!.taps.length).toBe(0);
    expect(c!.r.status.textContent).toContain("appeared or moved just before the click");
    c!.r.placedAt = Date.now() - PLACE_SETTLE_MS;
    pressAndClick(c!.r.button);
    expect(c!.taps.length).toBe(1);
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
