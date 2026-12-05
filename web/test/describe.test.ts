// Descriptions (docs/API.md "Descriptions on Vault items"): the page's checks and signed
// metadata against the broker's own (test/vectors/describe.json, written by the Go side).
import { describe as group, expect, test } from "bun:test";
import vectors from "../../test/vectors/describe.json";
import { type Description, type DescribeItem, describeMetadata, descriptionProblem, sameDescription, writtenBy } from "../src/describe";

interface MetaCase {
  name: string;
  action: "describe" | "describe-accept" | "describe-discard";
  target: DescribeItem;
  path: string;
  old: Description;
  old_revision: number;
  new?: Description;
  proposed?: Description;
  host?: string;
  enrollment?: string;
  address?: string;
  metadata: string;
}
const v = vectors as unknown as { valid: Description[]; invalid: { description: Description; problem: string }[]; metadata: MetaCase[] };

group("descriptions: the shared vectors", () => {
  test("every valid description passes", () => {
    expect(v.valid.length).toBeGreaterThan(0);
    for (const d of v.valid) expect(descriptionProblem(d)).toBeNull();
  });
  test("every invalid description gives the broker's own words", () => {
    expect(v.invalid.length).toBeGreaterThan(0);
    for (const c of v.invalid) expect([JSON.stringify(c.description), descriptionProblem(c.description)]).toEqual([JSON.stringify(c.description), c.problem]);
  });
  test("the signed metadata is byte for byte the broker's", () => {
    expect(new Set(v.metadata.map((m) => m.action))).toEqual(new Set(["describe", "describe-accept", "describe-discard"]));
    for (const m of v.metadata) expect([m.name, describeMetadata(m)]).toEqual([m.name, m.metadata]);
  });
  test("an accept records whether the owner edited it", () => {
    for (const m of v.metadata.filter((x) => x.action === "describe-accept")) {
      const edited = !sameDescription(m.new!, m.proposed!);
      expect(JSON.parse(m.metadata).edited).toBe(edited);
      expect(JSON.parse(m.metadata).result_revision).toBe(m.old_revision + 1);
    }
  });
});

group("descriptions: the page's own rules", () => {
  const d = (text: string, url = "", facts: Description["facts"] = []) => ({ text, url, facts });
  test("limits", () => {
    expect(descriptionProblem(d("x".repeat(1000)))).toBeNull();
    expect(descriptionProblem(d("x".repeat(1001)))).toBe("text: at most 1000 characters");
    // Code points, not UTF-16 units.
    expect(descriptionProblem(d("😀".repeat(1000)))).toBeNull();
    expect(descriptionProblem(d("", "", Array.from({ length: 13 }, (_, i) => ({ label: "L" + i, value: "v" }))))).toBe("facts: at most 12");
    expect(descriptionProblem(d("", "", [{ label: "a=b", value: "v" }]))).toContain("fact label");
    expect(descriptionProblem(d("", "", [{ label: "A", value: "v" }, { label: "A", value: "w" }]))).toBe("facts: each label at most once");
  });
  test("links as Go reads them", () => {
    expect(descriptionProblem(d("", "https://example.com/a?b=c"))).toBeNull();
    for (const bad of ["ftp://example.com/", "https://user@example.com/", "https://@example.com/", "http:///x", "https:example.com", "https://exa mple.com/", "javascript:alert(1)"]) expect(descriptionProblem(d("", bad))).toContain("link:");
  });
  test("bidi and control characters are refused, line breaks kept", () => {
    expect(descriptionProblem(d("a\nb"))).toBeNull();
    for (const bad of ["a‮b", "a⁦b", "a\rb", "a\tb", "a b"]) expect(descriptionProblem(d(bad))).toContain("text:");
  });
  test("who wrote it", () => {
    const at = new Date(new Date().getFullYear(), 11, 5, 12).getTime();
    expect(writtenBy({ host: "", edited: false, accepted_at: at })).toBe("you");
    expect(writtenBy({ host: "build-1", edited: false, accepted_at: at })).toBe("build-1, accepted by you on 5 Dec");
    expect(writtenBy({ host: "build-1", edited: true, accepted_at: at })).toBe("build-1, edited and accepted by you");
  });
});
