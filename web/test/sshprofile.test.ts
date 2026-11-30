// The certificate profile of an SSH approval (docs/API.md "The SSH certificate"): what the owner
// signs says whether the certificate is bound to the requesting host's address, and the page
// says it in words. A target with source_address = false gets the unbound profile.
import { describe, expect, test } from "bun:test";
import { CanonicalError, describe as describeAction, mismatches, parseCanonical, SSH_PROFILE, SSH_PROFILE_UNBOUND, SSH_UNBOUND_WARNING, sshUnbound, type Expectation } from "../src/canonical";
import { planRows } from "../src/migration";
import vectors from "./fixtures/ssh-profile-vectors.json";

const text = (name: string) => vectors.valid.find((v) => v.name === name)!.text;

/** The facts a card would carry for this canonical (aqmasd sends them as scoped_facts). */
function cardFor(t: string): Expectation {
  const c = parseCanonical(t) as unknown as Record<string, string | number | boolean>;
  return {
    action: "approve", object: "request", id: String(c.id), requesting_host: String(c.requesting_host), kind: "ssh", target: String(c.target), login_user: String(c.login_user),
    key_fingerprint: String(c.key_fingerprint), ttl_seconds: Number(c.ttl_seconds), scoped_facts: c,
  };
}

describe("SSH certificate profile", () => {
  test("shared vectors (web/test/fixtures/ssh-profile-vectors.json; the Go tests read the same file)", () => {
    for (const v of vectors.valid) {
      const c = parseCanonical(v.text);
      expect(c.cert_profile, v.name).toBe(v.unbound ? SSH_PROFILE_UNBOUND : SSH_PROFILE);
      expect(sshUnbound(c), v.name).toBe(v.unbound);
    }
    for (const v of vectors.invalid) expect(() => parseCanonical(v.text), v.name).toThrow(CanonicalError);
  });

  test("an unbound certificate is announced in the confirmation, a bound one is not", () => {
    const u = describeAction(parseCanonical(text("unbound")));
    expect(u.warnings).toContain(SSH_UNBOUND_WARNING);
    expect(u.details!.map((line) => line.map((p) => (typeof p === "string" ? p : p.value)).join(""))).toContain("Certificate principal alice@forgejo, requested from 127.0.0.1 but usable from any address.");
    expect(u.fields).toContainEqual(["Certificate profile", SSH_PROFILE_UNBOUND]);

    const b = describeAction(parseCanonical(text("bound")));
    expect(b.warnings).not.toContain(SSH_UNBOUND_WARNING);
    expect(b.details!.map((line) => line.map((p) => (typeof p === "string" ? p : p.value)).join(""))).toContain("Certificate principal alice@db-1, usable from 127.0.0.1.");
    expect(b.fields).toContainEqual(["Certificate profile", SSH_PROFILE]);
  });

  test("a denial carries no such warning", () => {
    const deny = JSON.stringify(Object.fromEntries(Object.entries({ ...JSON.parse(text("unbound")), action: "deny", ttl_seconds: 0 }).sort(([a], [b]) => (a < b ? -1 : 1))));
    expect(describeAction(parseCanonical(deny)).warnings).not.toContain(SSH_UNBOUND_WARNING);
  });

  test("a card that showed a bound certificate cannot sign an unbound one", () => {
    const boundText = text("bound");
    expect(mismatches(parseCanonical(boundText), cardFor(boundText))).toEqual([]);
    // The same request, but the server's text now names the unbound profile.
    const swapped = boundText.replace(SSH_PROFILE, SSH_PROFILE_UNBOUND).replace('"offers_standing":true', '"offers_standing":false');
    const out = mismatches(parseCanonical(swapped), cardFor(boundText));
    expect(out.some((m) => m.startsWith("cert_profile:"))).toBe(true);
  });

  test("the cutover plan shows a target that is not address-bound, and refuses other shapes", () => {
    const target = { Aliases: null, Name: "forgejo", Address: "192.0.2.50", Port: 2222, Users: ["git"], HostKey: "", PrincipalOverride: "alice@forgejo", ForgejoUser: "", MaxTTLSeconds: 3600, HighRisk: false };
    const id = "a".repeat(32);
    const plan = (t: Record<string, unknown>) => JSON.stringify({
      source_schema: 5, organisation: { id, slug: "personal", title: "personal" }, owner_approver: { id, slug: "owner", title: "owner" }, owner_webauthn_id_hex: "00", owner_passkeys: [],
      ssh_ca_fingerprint: "SHA256:ca", tls_ca_pin: "pin", approval_origin: "https://approvals.example.com",
      legacy_ttl_policy: { OwnerMaxSeconds: 86400, OwnerMaxStandingHours: 720, DefaultSeconds: 1800, MaxSeconds: 28800, MinSeconds: 60, PendingExpirySeconds: 600, EnrollmentExpirySeconds: 3600, MaxStandingHours: 24 },
      services: [{ id, slug: "fleet", title: "fleet", sets: [{ id, slug: "forgejo", title: "forgejo", kind: "ssh-ca", ssh_target: t }] }],
      public_config_sha256: "0".repeat(64), admit_to_personal_only: [],
      retire: { expire_requests: [], expire_enrollments: [], revoke_grants: [], revoke_standing: [], outstanding_certificates_and_unverified_children: [], preserve_grant_high_water: 0, expire_challenges: "all", legacy_history: "kept" },
    });
    expect(planRows(plan(target), id).some(([k]) => k.endsWith("SourceAddress"))).toBe(false);
    const rows = planRows(plan({ ...target, SourceAddress: false }), id);
    expect(rows.find(([k]) => k.endsWith("SourceAddress"))![1]).toBe("false");
    expect(() => planRows(plan({ ...target, SourceAddress: "false" }), id)).toThrow();
    expect(() => planRows(plan({ SourceAddress: false, ...target }), id)).toThrow();
  });
});
