// Plain text (docs/API.md "Plain text"): what the page shows for text that holds a character
// the rule covers, against the broker's own cases (test/vectors/plaintext.json, which the Go
// side checks in internal/plaintext).
import { describe, expect, test } from "bun:test";
import vectors from "../../test/vectors/plaintext.json";
import { visibleText } from "../src/format";

interface Case {
  name: string;
  text: string;
  at: number;
  at_lines: number;
  visible: string;
}
const cases = (vectors as unknown as { cases: Case[] }).cases;

describe("plain text: the shared vectors", () => {
  test("visibleText shows every case as the broker does", () => {
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) expect([c.name, visibleText(c.text)]).toEqual([c.name, c.visible]);
  });
  test("text the broker accepts is shown as it is, mark runs aside", () => {
    for (const c of cases.filter((x) => x.at_lines === 0 && !x.visible.includes("⟨…⟩"))) expect([c.name, visibleText(c.text)]).toEqual([c.name, c.text]);
  });
  test("what is shown holds no character the rule covers", () => {
    for (const c of cases) expect([c.name, visibleText(c.visible)]).toEqual([c.name, c.visible]);
  });
});
