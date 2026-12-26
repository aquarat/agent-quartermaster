// The upgrade card's diff in happy-dom: files git treats as binary are named above the
// diff, and one that changed between text and binary is not left inside a collapsed block.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { updateCard, type BinaryChange, type UpdateView } from "../src/admin";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node"];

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

const sums = Object.fromEntries(["aqmasd-linux-arm64", "aqmas-linux-arm64", "aqmas-linux-amd64", "aqmas-darwin-arm64"].map((a, i) => [a, String(i).repeat(64)]));
const block = (path: string, body: string) => `diff --git a/${path} b/${path}\n--- a/${path}\n+++ b/${path}\n${body}\n`;
const view = (diff: string, binary?: BinaryChange[] | null): UpdateView => ({
  current: "1.4.0", commit: "a".repeat(40), status: "", error: "", sources: ["GitHub"],
  candidate: { version: "1.5.0", commit: "b".repeat(40), github: sums, sources: 1 },
  stat: " internal/maint/updater.sh | Bin 21 -> 38 bytes", diff, ...(binary === undefined ? {} : { binary }),
});
const summaries = (el: HTMLElement, sel: string) => [...el.querySelectorAll(sel)].map((d) => d.querySelector("summary")!.textContent);

describe("the upgrade card and files git treats as binary", () => {
  const diff =
    block("internal/maint/updater.sh", "@@ -1,2 +1,4 @@\n #!/bin/bash\n+: \\x00\n echo one\n+echo PLANTED") +
    block("testdata/blob.bin", "@@ -0,0 +1 @@\n+\\x00data") +
    block("docs/plain.md", "@@ -1 +1 @@\n-plain\n+plain 2") +
    "diff --git a/web/shot.png b/web/shot.png\nBinary files a/web/shot.png and b/web/shot.png differ\n";
  const binary: BinaryChange[] = [
    { path: "internal/maint/updater.sh", was: "text", now: "binary", shown: true },
    { path: "testdata/blob.bin", was: "absent", now: "binary", shown: true },
    { path: "web/shot.png", was: "binary", now: "binary", shown: false },
  ];

  test("a file that changed between text and binary is named in a warning and its diff is open", () => {
    const card = updateCard(view(diff, binary), () => {});
    const warning = card.querySelector('[data-binary="flipped"]')!;
    expect(warning.classList.contains("warn")).toBe(true);
    expect(warning.querySelector(".risk")!.textContent).toBe("Changed between text and binary");
    expect([...warning.querySelectorAll("li")].map((li) => li.textContent)).toEqual(["internal/maint/updater.sh (was text, now binary)"]);
    expect(warning.textContent).toContain("A shell still runs such a file.");
    // The warning and the lists come before the stat, outside every collapsed block.
    expect(warning.closest("details")).toBeNull();
    const parts = [...card.children];
    expect(parts.indexOf(warning)).toBeGreaterThan(0);
    expect(parts.indexOf(warning)).toBeLessThan(parts.findIndex((el) => el.tagName === "PRE"));
    // Its block is the first of the diff and open; the planted line is in it, the NUL as an escape.
    const open = [...card.querySelectorAll("details[open]")];
    expect(open.map((d) => d.querySelector("summary")!.textContent)).toEqual(["diff --git a/internal/maint/updater.sh b/internal/maint/updater.sh"]);
    expect(open[0]!.getAttribute("data-binary")).toBe("flipped");
    expect(open[0]!.querySelector("pre")!.textContent).toContain("+: \\x00\n echo one\n+echo PLANTED");
  });

  test("other binary files that are not images are listed; images are counted", () => {
    const card = updateCard(view(diff, binary), () => {});
    const other = card.querySelector('div[data-binary="shown"]')!;
    expect([...other.querySelectorAll("li")].map((li) => li.textContent)).toEqual(["testdata/blob.bin (new file, binary)"]);
    expect(summaries(card, 'details[data-binary="shown"]')).toEqual(["diff --git a/testdata/blob.bin b/testdata/blob.bin"]);
    expect(card.querySelector('details[data-binary="shown"]')!.hasAttribute("open")).toBe(false);
    expect(card.querySelector('[data-binary="images"]')!.textContent).toBe("1 image changed: listed by size, contents not shown.");
    // The remaining blocks are ordinary ones.
    expect(summaries(card, "details:not([data-binary])").filter((s) => s!.startsWith("diff --git"))).toEqual([
      "diff --git a/docs/plain.md b/docs/plain.md",
      "diff --git a/web/shot.png b/web/shot.png",
    ]);
    expect([...card.querySelectorAll("button")].some((b) => b.textContent === "Approve update…")).toBe(true);
  });

  test("a path is shown as the broker escaped it, with invisible characters marked", () => {
    const card = updateCard(view(block("x.sh", "@@ -1 +1 @@\n-a\n+b"), [{ path: "x\u202e.sh", was: "binary", now: "text", shown: true }]), () => {});
    expect(card.querySelector('[data-binary="flipped"] li')!.textContent).toBe("x⟨U+202E⟩.sh (was binary, now text)");
    // No block is taken for that file's unless its heading names exactly that path.
    expect(card.querySelector("details[data-binary]")).toBeNull();
  });

  test("without such files, or from a broker that does not report them, the card is as before", () => {
    for (const b of [undefined, null, []] as const) {
      const card = updateCard(view(block("docs/plain.md", "@@ -1 +1 @@\n-plain\n+plain 2"), b as BinaryChange[] | null | undefined), () => {});
      expect(card.querySelector("[data-binary]")).toBeNull();
      expect(card.querySelector("details[open]")).toBeNull();
      expect(summaries(card, "details").filter((s) => s!.startsWith("diff --git"))).toEqual(["diff --git a/docs/plain.md b/docs/plain.md"]);
    }
  });
});
