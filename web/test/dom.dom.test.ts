// The DOM builder: every string it is given is drawn through visibleText, so a call site that
// forgets it still shows invisible, direction-changing and blank characters as markers. Text
// that must be exact goes in as asIs(); a textarea's text is its value.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node"];

describe("the DOM builder", async () => {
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
  const { h, replace, append, asIs } = await import("../src/dom");
  const rlo = "\u202e", zwsp = "\u200b", nbsp = "\u00a0";

  test("a string child is marked wherever it sits: alone, in a template, in an array, nested", () => {
    const host = `build${zwsp}-1`;
    const el = h("p", null, `Host ${host} asks`, [" for ", [`db${nbsp}1`]], h("span", null, `x${rlo}y`), 7);
    expect(el.textContent).toBe("Host build⟨U+200B⟩-1 asks for db⟨U+00A0⟩1x⟨U+202E⟩y7");
    expect(el.querySelector("span")!.textContent).toBe("x⟨U+202E⟩y");
    replace(el, `again ${host}`);
    expect(el.textContent).toBe("again build⟨U+200B⟩-1");
    append(el, [` and ${rlo}`]);
    expect(el.textContent).toBe("again build⟨U+200B⟩-1 and ⟨U+202E⟩");
    // Marked once, however often it went through visibleText before.
    expect(h("p", null, "a⟨U+202E⟩b").textContent).toBe("a⟨U+202E⟩b");
    // Still text: nothing is parsed.
    expect(h("p", null, "<b>x</b>").children.length).toBe(0);
  });

  test("asIs draws text exactly; a textarea's text is its value and is left alone", () => {
    const secret = `p${nbsp}ss${zwsp}w${rlo}rd`;
    expect(h("pre", null, asIs(secret)).textContent).toBe(secret);
    expect(h("textarea", null, secret).textContent).toBe(secret);
  });
});
