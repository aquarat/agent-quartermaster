// Plain text (docs/API.md "Plain text"): the broker's cases (test/vectors/plaintext.json, which
// the Go side checks in internal/plaintext) against what the page shows. The broker's list is
// what is refused at input; the page only shows, and may mark more than the broker refuses
// (blank characters that are not the space, for one). So this checks what must hold whatever
// else the page marks: no character of the broker's list is ever drawn as it is, each is marked
// the way the vector says, and the page's rendering is the broker's once the marks of
// characters outside the broker's list are set aside.
import { describe, expect, test } from "bun:test";
import vectors from "../../test/vectors/plaintext.json";
import { visibleText } from "../src/format";

interface Case {
  name: string;
  text: string;
  at: number;
  code: string;
  at_lines: number;
  code_lines: string;
  visible: string;
}
const cases = (vectors as unknown as { cases: Case[] }).cases;

// The broker's list (internal/plaintext, Hidden), written out here so that this test does not
// depend on the page's own list: the first test below holds it to the vectors.
const BROKER = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\u034F\u115F\u1160\u17B4\u17B5\u180B-\u180F\u3164\uFE00-\uFE0F\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;
const onList = (ch: string, lines: boolean) => BROKER.test(ch) && !(lines && (ch === "\n" || ch === "\t"));
const code = (ch: string) => `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;

/** The first character of s on the broker's list and its position, counted in characters from 1. */
function first(s: string, lines: boolean): [number, string] {
  let at = 0;
  for (const ch of s) {
    at++;
    if (onList(ch, lines)) return [at, code(ch)];
  }
  return [0, ""];
}

/** What the page shows, with the marks it made for characters outside the broker's list put
 * back as the characters: what is left is how the page shows the broker's list. */
function withoutOtherMarks(shown: string, text: string): string {
  return shown.replace(/⟨U\+([0-9A-F]{4,6})⟩/g, (mark, hex: string) => {
    const ch = String.fromCodePoint(parseInt(hex, 16));
    return !onList(ch, false) && text.includes(ch) ? ch : mark;
  });
}

describe("plain text: the shared vectors", () => {
  test("the list written here is the broker's: it refuses what the vectors say, where they say", () => {
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) {
      expect([c.name, ...first(c.text, false)]).toEqual([c.name, c.at, c.code]);
      expect([c.name, ...first(c.text, true)]).toEqual([c.name, c.at_lines, c.code_lines]);
    }
  });
  test("the page never draws a character of the broker's list as it is", () => {
    for (const c of cases) expect([c.name, ...first(visibleText(c.text), true)]).toEqual([c.name, 0, ""]);
  });
  test("each such character is marked as the vector says, whatever else the page marks", () => {
    for (const c of cases) expect([c.name, withoutOtherMarks(visibleText(c.text), c.text)]).toEqual([c.name, c.visible]);
  });
  test("showing what is shown changes nothing", () => {
    for (const c of cases) {
      const shown = visibleText(c.text);
      expect([c.name, visibleText(shown)]).toEqual([c.name, shown]);
    }
  });
});
