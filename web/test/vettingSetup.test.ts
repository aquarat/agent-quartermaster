// Setting LLM vetting up from the page: the Setup task parameters (byte for byte what the Go
// runner signs and parses), the key checks, and the ChatGPT sign-in's signed parameters.
import { describe, expect, test } from "bun:test";
import { CanonicalError, describe as describeCanonical, parseCanonical, vettingParams } from "../src/canonical";
import { FlowError } from "../src/flows";
import { canonicalParams, secretNames } from "../src/setup";
import type { Api } from "../src/api";
import { callbackProblem, chatgptAuthorizeURL, signInAction, signOutAction, startChatGPT } from "../src/vetting";
import { DEFAULT_VETTING, builtinWords, capProblem, credentialWords, keySecrets, needsSetup, needsSignIn, normalPrice, vettingProblem } from "../src/vettingSetup";
import { Invalid } from "../src/setupPage";
import { canonicalJSON } from "../mock/server";
import { encode } from "../src/b64url";

const PIN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const params = () => ({
  anthropic: { enabled: true, model: "claude-test-1", effort: "low", price: { input: "2", output: "10", cache_read: "0.1", cache_write: "2.5" } },
  openai: { enabled: true, auth: "chatgpt", model: "gpt-test-1", effort: "low", price: { input: "", output: "", cache_read: "", cache_write: "" } },
  local: { enabled: true, base_url: "https://192.0.2.30:8443", model: "qwen-test", tls_pin_sha256: PIN, model_sha256: "" },
  egress_proxy: "",
  retention_days: 365,
  anthropic_key: true,
  openai_key: false,
  local_key: true,
});

describe("the vetting Setup tasks' parameters", () => {
  test("the same text the Go runner signs (internal/maint TestVettingParams)", () => {
    expect(canonicalParams("vetting-setup", params())).toBe(
      `{"anthropic":{"enabled":true,"model":"claude-test-1","effort":"low","price":{"input":"2","output":"10","cache_read":"0.1","cache_write":"2.5"}},` +
        `"openai":{"enabled":true,"auth":"chatgpt","model":"gpt-test-1","effort":"low","price":{"input":"","output":"","cache_read":"","cache_write":""}},` +
        `"local":{"enabled":true,"base_url":"https://192.0.2.30:8443","model":"qwen-test","tls_pin_sha256":"${PIN}","model_sha256":""},` +
        `"egress_proxy":"","retention_days":365,"anthropic_key":true,"openai_key":false,"local_key":true}`,
    );
    expect(canonicalParams("vetting-remove", { keep_data: true })).toBe(`{"keep_data":true}`);
    expect(secretNames("vetting-setup", params())).toEqual(["anthropic_key", "local_key"]);
    expect(secretNames("vetting-setup", { ...params(), anthropic_key: false, local_key: false, openai_key: true })).toEqual(["openai_key"]);
  });

  test("anything outside the schema is refused", () => {
    const p = params() as Record<string, unknown>;
    expect(() => canonicalParams("vetting-setup", { ...p, extra: 1 })).toThrow(/unknown parameter/);
    expect(() => canonicalParams("vetting-setup", { ...p, anthropic: { ...params().anthropic, key: "x" } })).toThrow(/unknown anthropic field/);
    expect(() => canonicalParams("vetting-setup", { ...p, openai: { ...params().openai, price: { input: "1" } } })).toThrow();
    expect(() => canonicalParams("vetting-setup", { ...p, retention_days: 0 })).toThrow();
    expect(() => canonicalParams("vetting-remove", { keep_data: "yes" })).toThrow();
  });

  test("prices are written one way, as the runner reads them back", () => {
    expect(normalPrice("2.50", "x")).toBe("2.5");
    expect(normalPrice("15.0", "x")).toBe("15");
    expect(normalPrice("0.30", "x")).toBe("0.3");
    expect(normalPrice("007", "x")).toBe("7");
    expect(normalPrice("0", "x")).toBe("0");
    expect(normalPrice("0", "x", true)).toBe("");
    expect(normalPrice(" ", "x")).toBe("");
    expect(() => normalPrice("1e3", "x")).toThrow(Invalid);
    expect(() => normalPrice("-1", "x")).toThrow(Invalid);
  });

  test("keys: kept when empty, refused when they cannot be a key", () => {
    expect(keySecrets({ anthropic: " sk-ant-api03-abc_DEF-123 ", openai: "" })).toEqual({ anthropic_key: "sk-ant-api03-abc_DEF-123" });
    expect(() => keySecrets({ anthropic: "has space inside" })).toThrow(Invalid);
    expect(() => keySecrets({ local: "short" })).toThrow(Invalid);
  });

  test("problems are found before the tap", () => {
    const stored = { anthropic: false, openai: false, local: false };
    const p = { ...DEFAULT_VETTING, anthropic: { ...DEFAULT_VETTING.anthropic, model: "m", price: { input: "1", output: "2", cache_read: "", cache_write: "" } }, openai: { ...DEFAULT_VETTING.openai, model: "g" } };
    expect(vettingProblem(p, stored, { anthropic: true })).toBe("");
    expect(vettingProblem(p, stored, {})).toContain("Paste the Anthropic key");
    expect(vettingProblem(p, { ...stored, anthropic: true }, {})).toBe("");
    // Prices are optional; one entered needs input and output.
    const noPrice = { ...p, anthropic: { ...p.anthropic, price: { input: "", output: "", cache_read: "", cache_write: "" } } };
    expect(vettingProblem(noPrice, stored, { anthropic: true })).toBe("");
    expect(vettingProblem({ ...p, anthropic: { ...p.anthropic, price: { input: "3", output: "", cache_read: "", cache_write: "" } } }, stored, { anthropic: true })).toContain("input and output price");
    expect(vettingProblem({ ...p, anthropic: { ...p.anthropic, price: { input: "", output: "", cache_read: "0.3", cache_write: "" } } }, stored, { anthropic: true })).toContain("input and output price");
    const keyed = { ...noPrice, openai: { ...noPrice.openai, auth: "key" } };
    expect(vettingProblem(keyed, stored, { anthropic: true, openai: true })).toBe("");
    // A cap needs a price to count with: entered or built in.
    const builtin = [{ vetter: "anthropic", model: "claude-sonnet-5-5", input: 2, output: 10, cache_read: 0.1, cache_write: 2.5, cache_known: true, source: "Anthropic pricing", version: "b" }];
    const capped = { caps: { anthropic: 5 }, builtin };
    expect(vettingProblem(noPrice, stored, { anthropic: true }, capped)).toContain("monthly spending cap of USD 5");
    expect(capProblem(noPrice, capped)).toContain("Override prices");
    expect(capProblem({ ...noPrice, anthropic: { ...noPrice.anthropic, model: "claude-sonnet-5-5" } }, capped)).toBe("");
    expect(capProblem(p, capped)).toBe(""); // a price was entered
    expect(capProblem(noPrice, { caps: { openai: 5 }, builtin })).toBe(""); // the plan has no money cost
    expect(capProblem(keyed, { caps: { openai: 5 }, builtin })).toContain("OpenAI: a monthly spending cap");
    expect(builtinWords(capped, "anthropic", "claude-sonnet-5-5")).toContain("input 2 · output 10 · cached input 0.1 · cache write 2.5 USD per million tokens");
    expect(builtinWords(capped, "anthropic", "claude-x")).toContain("a monthly cap of USD 5 is set");
    expect(builtinWords({ caps: {}, builtin }, "anthropic", "claude-x")).toContain("unknown cost (not 0)");
    expect(vettingProblem({ ...p, local: { enabled: true, base_url: "http://x:1", model: "q", tls_pin_sha256: "", model_sha256: "" } }, stored, { anthropic: true, local: true })).toContain("https://host:port");
    expect(vettingProblem({ ...p, egress_proxy: "http://u:p@proxy:3128" }, stored, { anthropic: true })).toContain("egress proxy");
    expect(vettingProblem({ ...p, anthropic: { ...p.anthropic, enabled: false }, openai: { ...p.openai, enabled: false } }, stored, {})).toContain("at least one vetter");
  });
});

describe("credentials in words", () => {
  const base = { enabled: true, config_enabled: true, queue: null, dropped: 0, last_ok: null, last_error: null, models: { openai: "g" }, spend: null, inputs: 0, calls: 0 };
  test("switched off is not missing; a missing sign-in has its own panel", () => {
    expect(credentialWords({ ...base, disabled: ["anthropic"] }, "anthropic")).toBe("switched off in the setup");
    expect(needsSetup({ ...base, disabled: ["anthropic", "local"] })).toBe(false);
    expect(needsSetup({ ...base, unavailable: { local: "no API key: the key file is missing or empty" } })).toBe(true);
    const signedOut = { ...base, auth: { openai: "chatgpt" }, unavailable: { openai: "not signed in to ChatGPT" }, chatgpt: { signed_in: false, error: "not signed in" } };
    expect(needsSetup(signedOut)).toBe(false);
    expect(needsSignIn(signedOut)).toBe(true);
    expect(credentialWords(signedOut, "openai")).toBe("ChatGPT plan: not signed in");
    expect(credentialWords({ ...signedOut, chatgpt: { signed_in: true, account: "a@example.com", error: "2026-11-30T10:00:00Z refreshed, but the sign-in file could not be written" } }, "openai")).toBe(
      "ChatGPT plan, signed in as a@example.com (renewal problem: 2026-11-30T10:00:00Z refreshed, but the sign-in file could not be written)",
    );
  });
});

describe("the ChatGPT sign-in's signed parameters", () => {
  const cb = "http://127.0.0.1:41234/auth/callback?code=abc&state=def&client_id=x";
  test("sign-in binds the attempt and the pasted address's digest", async () => {
    const a = await signInAction("AbCdEfGhIjKlMnOpQrStUvWx", `  ${cb} `);
    const hex = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(cb)))].map((b) => b.toString(16).padStart(2, "0")).join("");
    expect(a).toEqual({ action: "sign-in", id: "chatgpt", params: `{"attempt":"AbCdEfGhIjKlMnOpQrStUvWx","callback_sha256":"${hex}"}`, callback: cb });
    expect(signOutAction()).toEqual({ action: "sign-out", id: "chatgpt", params: "{}" });
  });

  test("addresses that are not the callback are refused before anything is signed", async () => {
    expect(callbackProblem("")).toContain("Paste the address");
    expect(callbackProblem("https://chatgpt.com/?code=1&state=2")).toContain("not the address");
    expect(callbackProblem("http://127.0.0.1:1/auth/callback?code=1")).toContain("not the address");
    expect(callbackProblem(cb + " " + cb)).toContain("only the one address");
    expect(callbackProblem("http://127.0.0.1:1/auth/callback?error=access_denied&state=s")).toBe("");
    await expect(signInAction("AbCdEfGhIjKlMnOpQrStUvWx", "nonsense")).rejects.toThrow(FlowError);
    await expect(signInAction("short", cb)).rejects.toThrow(FlowError);
  });

  test("the sign-in link opens OpenAI's sign-in page and nothing else", async () => {
    const start = (authorize_url: string) =>
      startChatGPT({ vettingPost: async () => ({ attempt: "AbCdEfGhIjKlMnOpQrStUvWx", authorize_url, expires_at: "2026-11-30T12:15:00Z" }) } as unknown as Api);
    expect((await start("https://auth.openai.com/api/accounts/authorize?client_id=x")).attempt).toBe("AbCdEfGhIjKlMnOpQrStUvWx");
    for (const bad of [
      "https://auth.openai.com.evil.example/api/accounts/authorize?x=1",
      "http://auth.openai.com/api/accounts/authorize?x=1",
      "https://auth.openai.com/api/accounts/other?x=1",
      "https://u:p@auth.openai.com/api/accounts/authorize?x=1",
      "https://auth.openai.com:8443/api/accounts/authorize?x=1",
      "javascript:alert(1)",
    ]) {
      await expect(start(bad)).rejects.toThrow(FlowError);
    }
    expect(chatgptAuthorizeURL(new URL("https://auth.openai.com/api/accounts/authorize#x"))).toBe(false);
  });

  test("the canonical check and words", () => {
    expect(() => vettingParams("sign-in", "anthropic", { attempt: "AbCdEfGhIjKlMnOpQrStUvWx", callback_sha256: "a".repeat(64) })).toThrow(CanonicalError);
    expect(() => vettingParams("sign-in", "chatgpt", { attempt: "AbCdEfGhIjKlMnOpQrStUvWx", callback_sha256: "A".repeat(64) })).toThrow(CanonicalError);
    expect(() => vettingParams("sign-out", "chatgpt", { x: 1 })).toThrow(CanonicalError);
    const text = canonicalJSON({ action: "sign-in", id: "chatgpt", issued_at: "2026-11-30T10:00:00Z", nonce: encode(new Uint8Array(32).fill(1)), object: "vetting", params: `{"attempt":"AbCdEfGhIjKlMnOpQrStUvWx","callback_sha256":"${"a".repeat(64)}"}`, v: 1 });
    const d = describeCanonical(parseCanonical(text));
    expect(d.headline).toBe("Sign the OpenAI vetter in to your ChatGPT plan with the address you pasted.");
    expect(d.warnings.join(" ")).toContain("sent to OpenAI");
  });
});
