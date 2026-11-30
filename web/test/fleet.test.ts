// Fleet CLI upgrades: the pure helpers of Hosts → "aqmas on each host" and the signed order
// (object "fleet") as the page checks it before a passkey signs it.
import { describe, expect, test } from "bun:test";
import { CanonicalError, describe as describeAction, fleetParams, fleetVersion, mismatches, parseCanonical } from "../src/canonical";
import { autoWords, enableCommand, fleetCounts, hostState, newer, platformWords, type FleetHost, type FleetView } from "../src/fleet";

const host = (over: Partial<FleetHost> = {}): FleetHost => ({
  id: "01ENROLLMENT",
  name: "web-1",
  class: "agent",
  version: "0.13.0",
  os: "linux",
  arch: "arm64",
  install: "user",
  autoupgrade: "user",
  seen_at: "2026-11-30T10:00:00Z",
  checkin_at: "2026-11-30T10:00:00Z",
  result: "",
  result_from: "",
  result_to: "",
  result_error: "",
  result_at: null,
  behind: false,
  ...over,
});
const view = (hosts: FleetHost[], over: Partial<FleetView> = {}): FleetView => ({ bastion_version: "0.13.0", target: "0.13.0", mode: "off", revision: 0, hosts, ...over });
const nonce = "A".repeat(43);
const text = (params: string, over: Record<string, unknown> = {}) => {
  const c: Record<string, unknown> = { action: "set", id: "cli", issued_at: "2026-11-30T10:00:00Z", nonce, object: "fleet", params, v: 1, ...over };
  return JSON.stringify(Object.fromEntries(Object.keys(c).sort().map((k) => [k, c[k]])));
};

describe("fleet helpers", () => {
  test("versions compare as releases, never as text", () => {
    expect(newer("0.13.0", "0.12.9")).toBe(true);
    expect(newer("0.10.0", "0.9.3")).toBe(true);
    expect(newer("1.0.0", "1.0.0")).toBe(false);
    expect(newer("0.12.0", "0.13.0")).toBe(false);
    expect(newer("0.13.0", "dev")).toBe(false);
  });

  test("each host's state in words", () => {
    const v = view([]);
    expect(hostState(v, host())).toEqual({ label: "current", tone: "ok" });
    expect(hostState(v, host({ version: "0.12.0", behind: true }))).toEqual({ label: "behind (0.13.0 available)", tone: "behind" });
    expect(hostState(v, host({ version: "" }))).toEqual({ label: "not reported yet", tone: "unknown" });
    expect(hostState(v, host({ version: "0.12.0", result: "failed", result_from: "0.12.0", result_to: "0.13.0" })).tone).toBe("failed");
    // A failure that a later upgrade overtook is history, not the state.
    expect(hostState(v, host({ version: "0.13.0", result: "failed", result_to: "0.13.0" })).tone).toBe("ok");
    // A root timer whose enrolment no longer matches its pin reports a failure without a target.
    expect(hostState(v, host({ version: "0.12.0", behind: true, result: "failed", result_from: "0.12.0", result_to: "", result_error: "server changed" }))).toEqual({ label: "automatic upgrade refused", tone: "failed" });
    expect(hostState(view([], { target: "" }), host()).label).toBe("no verified target");
    expect(hostState(v, host({ version: "dev" })).label).toBe("development build");
    expect(hostState(v, host({ version: "0.14.0" })).label).toBe("newer than the bastion's");
  });

  test("what the host does and how to opt it in", () => {
    expect(autoWords(host())).toBe("on (user timer)");
    expect(autoWords(host({ autoupgrade: "system" }))).toBe("on (root timer)");
    expect(autoWords(host({ autoupgrade: "" }))).toBe("off");
    expect(autoWords(host({ autoupgrade: "", os: "" }))).toBe("not reported (CLI before 0.13.0)");
    expect(autoWords(host({ autoupgrade: "", version: "" }))).toBe("unknown");
    expect(enableCommand(host())).toBe("aqmas autoupgrade enable");
    expect(enableCommand(host({ install: "system" }))).toBe("sudo aqmas autoupgrade enable");
    expect(platformWords(host({ os: "darwin", arch: "amd64", install: "system" }))).toBe("macOS amd64, system-wide");
    expect(platformWords(host({ os: "" }))).toBe("");
    const counts = fleetCounts(view([host(), host({ name: "b", version: "0.12.0", behind: true, autoupgrade: "" }), host({ name: "c", version: "", autoupgrade: "" })]));
    expect(counts).toEqual({ hosts: 3, behind: 1, auto: 1, unreported: 1, failed: 0 });
  });
});

describe("the signed fleet order", () => {
  test("only follow, with exactly its canonical parameters", () => {
    expect(fleetParams("0.13.0")).toBe('{"mode":"follow","version":"0.13.0"}');
    expect(() => fleetParams("0.13")).toThrow(CanonicalError);
    expect(fleetVersion('{"mode":"follow","version":"0.13.0"}')).toBe("0.13.0");
    for (const bad of ['{"version":"0.13.0","mode":"follow"}', '{"mode":"off","version":"0.13.0"}', '{"mode":"follow","version":"0.13.0","hosts":"all"}', '{"mode":"follow","version":"01.3.0"}', '{"mode": "follow","version":"0.13.0"}']) {
      expect(() => fleetVersion(bad)).toThrow(CanonicalError);
    }
  });

  test("the page parses, describes and compares the order", () => {
    const c = parseCanonical(text(fleetParams("0.13.0")));
    const d = describeAction(c);
    expect(d.headline).toBe("Upgrade fleet CLIs to 0.13.0 and keep them at the bastion's release.");
    expect(d.warnings.join(" ")).toContain("aqmas autoupgrade enable");
    expect(d.warnings.join(" ")).toContain("never downgrades");
    expect(d.fields.map(([k]) => k)).toContain("Parameters");
    expect(mismatches(c, { action: "set", object: "fleet", id: "cli", params: fleetParams("0.13.0") })).toEqual([]);
    expect(mismatches(c, { action: "set", object: "fleet", id: "cli", params: fleetParams("0.13.1") }).join()).toContain("params");
  });

  test("anything else is refused before signing", () => {
    expect(() => parseCanonical(text(fleetParams("0.13.0"), { id: "all" }))).toThrow(CanonicalError);
    expect(() => parseCanonical(text('{"mode":"off","version":"0.13.0"}'))).toThrow(CanonicalError);
    expect(() => parseCanonical(text(fleetParams("0.13.0"), { action: "revoke" }))).toThrow(CanonicalError);
    expect(() => parseCanonical(text(fleetParams("0.13.0"), { ttl_seconds: 0 }))).toThrow(CanonicalError);
    expect(() => parseCanonical(text(fleetParams("0.13.0"), { v: 2 }))).toThrow(CanonicalError);
  });
});
