// A command as root on aqmas itself ([bastion] exec, decision 261206-160000-01): the signed
// exec_helper is aqmasd's, which the broker reserves for the bastion's own root target, and the
// confirmation then carries the red "ROOT ON AQMAS ITSELF" block; any other helper does not.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { ExecFacts } from "../src/canonical";
import { AQMAS_SELF_HELPER, execConfirmBlock } from "../src/exec";

const win = new Window({ url: "https://aqmas.example.net/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node"];
beforeAll(() => {
  for (const k of GLOBALS) {
    saved[k] = G[k];
    G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
  }
});
afterAll(() => {
  for (const k of GLOBALS) G[k] = saved[k];
});

const facts = (helper: string): ExecFacts => ({
  action: "approve", object: "request", host: "build-1", target: "bastion", user: "root", argv: ["systemctl", "restart", "aqmasd.service"],
  cwd: "", env: [], stdinBytes: 0, stdinSHA256: "", flags: ["root", "high-risk-target"], high: true, helper, analysis: [],
});

test("aqmasd's helper means root on aqmas itself", () => {
  const el = execConfirmBlock(facts(AQMAS_SELF_HELPER), undefined);
  expect(el.querySelector(".aqmas-self")?.textContent).toContain("ROOT ON AQMAS ITSELF");
});

test("another helper does not", () => {
  expect(execConfirmBlock(facts("/usr/local/bin/aqmas"), undefined).querySelector(".aqmas-self")).toBeNull();
});
