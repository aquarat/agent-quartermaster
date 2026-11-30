// The guided GitHub setup's judgement of a token (src/ghscopes.ts): scope nesting, what a
// missing scope disables, extra scopes, the workflow scope on either token, expiry, the shape of
// a pasted string, and GitHub's prefilled new-token page.
import { describe, expect, test } from "bun:test";
import { CAPABILITIES } from "../src/ghaccess";
import { RECOMMENDED_SCOPES, SCOPE_USES, capsLacking, covers, expiryFinding, expiryShort, extraScopes, mainTokenURL, missingScopes, newTokenURL, pairFindings, scopeDrift, tokenFindings, tokenNote, tokenShape, workflowTokenURL } from "../src/ghscopes";

const NOW = Date.parse("2026-11-30T12:00:00Z");
const ALL: string[] = [...RECOMMENDED_SCOPES];
const days = (n: number) => new Date(NOW + n * 86_400_000).toISOString().replace(/\.\d+Z$/, "Z");

describe("scopes", () => {
  test("the recommended list is GITHUB.md §1's, without workflow, and every scope's use names real capabilities", () => {
    expect(ALL).toEqual(["repo", "read:org", "gist", "notifications", "user", "read:packages", "project", "delete_repo", "admin:repo_hook", "admin:org", "admin:public_key", "admin:gpg_key", "admin:ssh_signing_key", "codespace"]);
    expect(ALL).not.toContain("workflow");
    expect(SCOPE_USES.map((u) => u.scope)).toEqual(ALL);
    const caps = CAPABILITIES.map((c) => c.name);
    for (const u of SCOPE_USES) for (const c of u.caps) expect(caps).toContain(c);
  });

  test("a parent covers its children, through every level; never the other way", () => {
    expect(covers(["admin:org"], "read:org")).toBe(true);
    expect(covers(["admin:org"], "write:org")).toBe(true);
    expect(covers(["write:org"], "read:org")).toBe(true);
    expect(covers(["read:org"], "admin:org")).toBe(false);
    expect(covers(["repo"], "public_repo")).toBe(true);
    expect(covers(["public_repo"], "repo")).toBe(false);
    expect(covers(["user"], "user:email")).toBe(true);
    expect(covers(["write:packages"], "read:packages")).toBe(true);
    expect(covers(["admin:org"], "manage_runners:org")).toBe(true);
    expect(extraScopes(["manage_runners:org"])).toEqual([]);
  });

  test("missing scopes say what they disable; a narrower scope is named as partial", () => {
    const granted = ALL.filter((s) => s !== "repo" && s !== "delete_repo" && s !== "read:org").concat("public_repo");
    const miss = missingScopes(granted);
    expect(miss.map((m) => m.scope)).toEqual(["repo", "delete_repo"]); // read:org is covered by admin:org
    expect(miss[0]!.partial).toEqual(["public_repo"]);
    const lacking = capsLacking(granted);
    expect(lacking.get("delete")).toEqual(["delete_repo"]);
    expect(lacking.get("approve")).toEqual(["repo"]);
    expect(lacking.has("gists")).toBe(false);
    const text = tokenFindings("main", { scopes: granted, expires_at: days(90) }, NOW).map((f) => f.text).join("\n");
    expect(text).toContain("Without repo (it has only public_repo): GitHub refuses private repositories");
    expect(text).toContain("the read level, the write level");
    expect(text).toContain("Without delete_repo: GitHub refuses deleting repositories, so the delete capability will not fully work.");
  });

  test("extra scopes are notes, with the narrower one that would do", () => {
    expect(extraScopes([...ALL, "write:packages", "admin:enterprise", "workflow"])).toEqual([
      { scope: "write:packages", instead: ["read:packages"] },
      { scope: "admin:enterprise", instead: [] },
    ]);
    expect(extraScopes(["public_repo", "read:user"])).toEqual([]);
    const f = tokenFindings("main", { scopes: [...ALL, "delete:packages"], expires_at: days(90) }, NOW);
    expect(f.find((x) => x.text.startsWith("delete:packages"))!.severity).toBe("info");
  });

  test("everything recommended, 90 days: no warning", () => {
    const f = tokenFindings("main", { scopes: ALL, expires_at: days(90) }, NOW);
    expect(f.map((x) => x.severity)).toEqual(["ok", "ok"]);
    expect(f.some((x) => x.blocks)).toBe(false);
  });

  test("workflow on the main token needs consent; a workflow token without it is refused; no scopes at all is refused", () => {
    const wf = tokenFindings("main", { scopes: [...ALL, "workflow"], expires_at: days(90) }, NOW);
    expect(wf[0]).toMatchObject({ severity: "bad", ack: "main-workflow" });
    expect(wf[0]!.blocks).toBeUndefined();
    expect(wf[0]!.text).toContain("any write grant can change .github/workflows");
    expect(tokenFindings("workflow", { scopes: ALL, expires_at: days(90) }, NOW)[0]).toMatchObject({ severity: "bad", blocks: true });
    expect(tokenFindings("workflow", { scopes: [...ALL, "workflow"], expires_at: days(90) }, NOW).map((x) => x.text)).toContain("Has the workflow scope.");
    expect(tokenFindings("main", { scopes: [], expires_at: "" }, NOW)[0]).toMatchObject({ severity: "bad", blocks: true });
  });

  test("the pair: no workflow token, different expiries, a workflow token narrower than the main", () => {
    expect(pairFindings({ scopes: ALL, expires_at: "" }, { digest: "", scopes: [], expires_at: "" })[0]!.text).toContain("No workflow token");
    const p = pairFindings({ scopes: ALL, expires_at: days(90) }, { digest: "ab", scopes: ["repo", "workflow"], expires_at: days(30) });
    expect(p.map((x) => x.severity)).toEqual(["info", "warn"]);
    expect(p[1]!.text).toContain("lacks read:org, gist");
    expect(pairFindings({ scopes: ALL, expires_at: days(90) }, { digest: "ab", scopes: [...ALL, "workflow"], expires_at: days(90) })).toEqual([]);
  });

  test("drift between the sealed scopes and GitHub's", () => {
    expect(scopeDrift(["read:org", "repo"], ["repo", "workflow"])).toEqual({ added: ["workflow"], removed: ["read:org"] });
    expect(scopeDrift(["repo"], ["repo"])).toEqual({ added: [], removed: [] });
  });
});

describe("expiry", () => {
  test("in words and weight", () => {
    expect(expiryFinding("", NOW)).toMatchObject({ severity: "warn", topic: "expiry" });
    expect(expiryFinding(days(-1), NOW)).toMatchObject({ severity: "bad", blocks: true });
    expect(expiryFinding(days(4), NOW).severity).toBe("warn");
    expect(expiryFinding(days(4), NOW).text).toContain("in 4 days");
    expect(expiryFinding(days(90), NOW).severity).toBe("ok");
    expect(expiryFinding(days(400), NOW).severity).toBe("info");
    expect(expiryFinding("soon", NOW).severity).toBe("warn");
    expect(expiryShort(days(1), NOW)).toBe("expires 1 Dec 2026 (in 1 day)");
    expect(expiryShort(days(-2), NOW)).toBe("expired on 28 Nov 2026");
    expect(expiryShort("", NOW)).toBe("no expiry");
  });
});

describe("what was pasted", () => {
  test("GitHub's prefixes, before anything is sent", () => {
    expect(tokenShape("")).toBeNull();
    expect(tokenShape("ghp_" + "a".repeat(36))).toBeNull();
    expect(tokenShape("ghp_short")!.severity).toBe("warn");
    expect(tokenShape("github_pat_11AAAA")).toMatchObject({ severity: "bad", blocks: true });
    expect(tokenShape("ghs_installation")).toMatchObject({ blocks: true });
    expect(tokenShape("gho_" + "a".repeat(36))!.text).toContain("OAuth token");
    expect(tokenShape("ghp_a b")).toMatchObject({ blocks: true });
    expect(tokenShape("a".repeat(40).replace(/a/g, "f"))!.severity).toBe("info");
    expect(tokenShape("hunter2")!.severity).toBe("warn");
  });
});

describe("GitHub's new-token page", () => {
  test("scopes comma-separated, the note encoded; the workflow link adds workflow", () => {
    const at = new Date("2026-11-30T09:00:00Z");
    expect(tokenNote("main", "client-a/paas", at)).toBe("aqmas main token (client-a/paas), 2026-11-30");
    expect(mainTokenURL("client-a/paas", at)).toBe(`https://github.com/settings/tokens/new?scopes=${ALL.join(",")}&description=aqmas%20main%20token%20(client-a%2Fpaas)%2C%202026-11-30`);
    expect(new URL(workflowTokenURL("p", at)).searchParams.get("scopes")).toBe([...ALL, "workflow"].join(","));
    // Nothing but scope characters reaches the scopes parameter.
    expect(newTokenURL(["repo", "x&y=z"], "n")).toBe("https://github.com/settings/tokens/new?scopes=repo&description=n");
  });
});
