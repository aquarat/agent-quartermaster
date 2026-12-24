import { describe, expect, test } from "bun:test";
import { ago, countdown, duration, isPlainName, newestFirst, ttlChoices, visibleText } from "../src/format";

describe("format", () => {
  test("duration", () => {
    expect(duration(900)).toBe("15 min");
    expect(duration(1800)).toBe("30 min");
    expect(duration(3600)).toBe("1 hour");
    expect(duration(5400)).toBe("1 h 30 min");
    expect(duration(28800)).toBe("8 hours");
    expect(duration(45)).toBe("45 s");
  });

  test("countdown and ago", () => {
    const now = 1_000_000_000_000;
    expect(countdown(now + 245_000, now)).toBe("4:05");
    expect(countdown(now - 1, now)).toBe("expired");
    expect(countdown(now + 2 * 3600_000, now)).toBe("2 hours");
    expect(ago(now - 12_000, now)).toBe("12 s ago");
    expect(ago(now - 5 * 60_000, now)).toBe("5 min ago");
  });

  test("ttlChoices caps at ttl_max and defaults to the clamped request", () => {
    expect(ttlChoices(1800, 28800)).toEqual({ options: [900, 1800, 3600, 14400, 28800], def: 1800 });
    expect(ttlChoices(28800, 3600)).toEqual({ options: [900, 1800, 3600], def: 3600 });
    expect(ttlChoices(2700, 28800)).toEqual({ options: [900, 1800, 2700, 3600, 14400, 28800], def: 2700 });
    expect(ttlChoices(600, 600)).toEqual({ options: [600], def: 600 });
  });

  test("visibleText exposes bidi overrides, zero-width and control characters", () => {
    const rlo = String.fromCharCode(0x202e);
    const zwsp = String.fromCharCode(0x200b);
    const bom = String.fromCharCode(0xfeff);
    const out = visibleText(`a${rlo}b${zwsp}c${bom}d` + String.fromCharCode(7));
    expect(out).toBe("a⟨U+202E⟩b⟨U+200B⟩c⟨U+FEFF⟩d⟨U+0007⟩");
    expect(visibleText("line1\nline2\ttab")).toBe("line1\nline2\ttab");
    expect(visibleText("<img src=x onerror=alert(1)>")).toBe("<img src=x onerror=alert(1)>");
    expect(visibleText(undefined)).toBe("");
  });

  test("visibleText also covers astral tag characters, variation selectors and mark runs", () => {
    const tagA = String.fromCodePoint(0xe0041);
    const vs17 = String.fromCodePoint(0xe0100);
    expect(visibleText("x" + tagA + "y")).toBe("x⟨U+E0041⟩y");
    expect(visibleText("x" + vs17)).toBe("x⟨U+E0100⟩");
    const mark = String.fromCharCode(0x301);
    expect(visibleText("e" + mark.repeat(30))).toBe("e" + mark + mark + "⟨…⟩");
    expect(visibleText("café")).toBe("café");
  });

  test("visibleText marks every format character (general category Cf), as the broker's filters refuse them", () => {
    // Written out, not taken from the expression under test: soft hyphen, Arabic and Syriac
    // format marks, the Mongolian vowel separator, zero-width and bidi characters, the
    // invisible operators, the deprecated format characters, the BOM, the interlinear
    // annotation marks, Kaithi, Egyptian hieroglyph and shorthand format controls, the
    // musical format characters, the language tag and the tag characters.
    const cf: [number, number][] = [
      [0x00ad, 0x00ad], [0x0600, 0x0605], [0x061c, 0x061c], [0x06dd, 0x06dd], [0x070f, 0x070f], [0x0890, 0x0891], [0x08e2, 0x08e2], [0x180e, 0x180e],
      [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb],
      [0x110bd, 0x110bd], [0x110cd, 0x110cd], [0x13430, 0x13438], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f],
    ];
    let n = 0;
    for (const [from, to] of cf)
      for (let cp = from; cp <= to; cp++, n++) expect(visibleText(`a${String.fromCodePoint(cp)}b`)).toBe(`a⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩b`);
    expect(n).toBe(163);
  });

  test("visibleText marks what draws as blank but is not the space; space, tab and newline stay", () => {
    const blank = [0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000, 0x2800, 0x3164, 0xffa0, 0x115f, 0x1160, 0x1d159];
    for (const cp of blank) expect(visibleText(`a${String.fromCodePoint(cp)}b`)).toBe(`a⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩b`);
    expect(visibleText("two  spaces\tand a tab\nand a line")).toBe("two  spaces\tand a tab\nand a line");
    // Padding that would push the rest of a value out of sight is counted out in the open.
    expect(visibleText("ok" + "\u00a0".repeat(3) + "rm -rf")).toBe("ok⟨U+00A0⟩⟨U+00A0⟩⟨U+00A0⟩rm -rf");
    // Letters, digits, punctuation and symbols of any script are text, not marks.
    expect(visibleText("Grüße, 日本語 · “quoted” → 1 ≤ 2 ✓")).toBe("Grüße, 日本語 · “quoted” → 1 ≤ 2 ✓");
  });

  test("visibleText applied twice changes nothing (the DOM builder applies it to every string)", () => {
    const s = "a\u202eb\u00a0c\u200bd" + String.fromCodePoint(0xe0041) + "e" + "\u0301".repeat(9) + "\r\n\tend";
    expect(visibleText(visibleText(s))).toBe(visibleText(s));
    expect(visibleText(s)).toBe("a⟨U+202E⟩b⟨U+00A0⟩c⟨U+200B⟩d⟨U+E0041⟩e\u0301\u0301⟨…⟩⟨U+000D⟩\n\tend");
  });

  test("isPlainName", () => {
    expect(isPlainName("gw-host-2")).toBe(true);
    expect(isPlainName("alice")).toBe(true);
    expect(isPlainName("b" + String.fromCharCode(0x430) + "ckup")).toBe(false);
    expect(isPlainName("a b")).toBe(false);
    expect(isPlainName("")).toBe(false);
  });
  test("newestFirst: the broker's IDs are ULIDs, so the latest sorts first", () => {
    const ids = ["01PM0XY5WRH2AAAAAAAAAAAAAA", "01PM0XY5WSAAAAAAAAAAAAAAAA", "01PM0XY5WQZZZZZZZZZZZZZZZZ"];
    expect(ids.map((id) => ({ id })).sort(newestFirst).map((x) => x.id)).toEqual(["01PM0XY5WSAAAAAAAAAAAAAAAA", "01PM0XY5WRH2AAAAAAAAAAAAAA", "01PM0XY5WQZZZZZZZZZZZZZZZZ"]);
  });
});
