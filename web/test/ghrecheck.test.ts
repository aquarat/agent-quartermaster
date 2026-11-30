// "Check again" (POST /api/ui/github/recheck): the page sends only the item's ID and accepts an
// answer only about the item's own tokens.
import { describe, expect, test } from "bun:test";
import type { Api } from "../src/api";
import { githubRecheck } from "../src/github";
import type { VaultSet } from "../src/vault";

const SET = { kind: "github", set_id: "a".repeat(32), main: { digest: "0123456789abcdef", expires_at: "", scopes: ["repo"] }, workflow: { digest: "", expires_at: "", scopes: [] } } as unknown as VaultSet;
const OK = { set_id: SET.set_id, checked_at: 1, ok: true, main: { digest: "0123456789abcdef", expires_at: "2027-01-01T00:00:00Z", scopes: ["read:org", "repo"] }, workflow: { digest: "", expires_at: "", scopes: [] }, main_status: "ok", workflow_status: "none", problems: [] };

function api(answer: unknown, sent: unknown[] = []): Api {
  return { githubPost: async (path: string, body: unknown) => (sent.push([path, body]), answer) } as unknown as Api;
}

describe("githubRecheck", () => {
  test("sends the item's ID only and returns GitHub's answer", async () => {
    const sent: unknown[] = [];
    const r = await githubRecheck(api(OK, sent), SET);
    expect(sent).toEqual([["recheck", { set_id: SET.set_id }]]);
    expect(r.main.scopes).toEqual(["read:org", "repo"]);
    expect(r.ok).toBe(true);
  });
  test("refuses an answer about other tokens, another item or an unknown status", async () => {
    await expect(githubRecheck(api({ ...OK, main: { ...OK.main, digest: "ffffffffffffffff" } }), SET)).rejects.toThrow("other tokens");
    await expect(githubRecheck(api({ ...OK, workflow: { digest: "ffffffffffffffff", expires_at: "", scopes: ["workflow"] } }), SET)).rejects.toThrow("other tokens");
    await expect(githubRecheck(api({ ...OK, set_id: "b".repeat(32) }), SET)).rejects.toThrow("Invalid answer");
    await expect(githubRecheck(api({ ...OK, main_status: "fine" }), SET)).rejects.toThrow("Invalid answer");
    await expect(githubRecheck(api({ ...OK, main: { ...OK.main, scopes: ["repo", "read:org"] } }), SET)).rejects.toThrow("not sorted");
  });
  test("a refused token comes back without scopes", async () => {
    const r = await githubRecheck(api({ ...OK, ok: false, main_status: "refused", main: { digest: "0123456789abcdef", expires_at: "", scopes: [] }, problems: ["GitHub refuses the main token (HTTP 401)"] }), SET);
    expect(r.ok).toBe(false);
    expect(r.problems).toEqual(["GitHub refuses the main token (HTTP 401)"]);
  });
  test("only a GitHub item", async () => {
    await expect(githubRecheck(api(OK), { ...SET, kind: "secret" } as VaultSet)).rejects.toThrow("Not a GitHub item");
  });
});
