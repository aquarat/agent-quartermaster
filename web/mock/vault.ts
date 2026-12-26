// Mock of the Credential sets page's server side (docs/API.md "Vault") for `bun run mock`,
// the tests and the screenshots: neutral made-up organisations, real HPKE both ways and real
// signer keys, so the page's own crypto and canonical checks are exercised. Like the rest of
// the mock, passkey signatures are not verified.
//
//   GET /mock/vault?mode=buckets|migration-required&closed=1   turns the sealed, organisation-scoped view on (mock only)

import { createECDH, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { suite, tuple } from "../src/seal";
import type { MockBuckets } from "./buckets";
import { MockCFItems, cfCompare } from "./cfitems";
import { groupMetadata, sentNames, type EnvGroup, type EnvProposal } from "../src/envsets";
import { blockReason, renameStored, resolveReview, type NameReview } from "../src/envnames";
import { BIN_SECONDS, canonicalJSON, editChanges, editCommitment, entryFromWire, isFile, sshCommentProblem, type DeletedSet, type Edit, type Entry, type SignItem, type SignRequest, type SSHStanding, type VaultOrg, type VaultSet } from "../src/vault";
import { type Bounds, CAPABILITIES, accessHighRisk, accessProblem, boundsProblem, boundsRecord, levelRank, sortedSet } from "../src/ghaccess";
import { type GHCheck, type GHOwnerRequest, type GHTokenRecord, NO_TOKEN, workflowCapable } from "../src/github";
import { type Description, type DescribeItem, type DescribeProposal, type ItemDescription, describeMetadataObject, descriptionProblem, normal, sameDescription } from "../src/describe";
import { FLEET } from "./exec";
import { type CFDiscovery, type CFTokenCheck, type CFTokenFacts, type CFWebConfig, ENDS_ALL, ENDS_NO_CHANGE, ENDS_NOTHING, normalConfig } from "../src/cfweb";
import { ulid } from "./ulid";
import { MockForgejo } from "./forgejo";
import { MockLinear } from "./linear";
import { MockItemDeletes } from "./itemdelete";
import type { FJCheck, LinCheck } from "../src/types";

const b64url = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
const hex = (b: Uint8Array | Buffer) => Buffer.from(b).toString("hex");
const sha256 = (b: string | Uint8Array) => createHash("sha256").update(b).digest();
const utf8 = (s: string) => new TextEncoder().encode(s);
const ab = (b: Uint8Array) => new Uint8Array(b).buffer as ArrayBuffer;
const nowISO = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
/** The broker's defaults of [ttl] rule_max_hours and signing_rule_per_hour (0.24.0). */
const MOCK_RULE_MAX = 86400;
const MOCK_SIGNING_PER_HOUR = 30;
const id32 = (seed: string) => sha256("mock-id:" + seed).subarray(0, 16).toString("hex");

export interface VaultDeps {
  issue(text: string, canonical: Record<string, unknown>, session: string | undefined): { id: string; challenge: string };
  redeem(challengeId: unknown, assertion: unknown, session: string | undefined): Record<string, unknown>;
  requestOptions(req: Request, challenge: string): unknown;
  fail(status: number, code: string, message: string): never;
  audit(action: string, object: string, detail: string): void;
}

const SCHEMES = [
  { id: "ed25519", title: "Ed25519 (pure, RFC 8032)", key: "ed25519", input: "message", signed: "the artifact's own bytes", output: "64 raw bytes (R || S)", check: "openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in FILE -sigfile FILE.sig" },
  { id: "ed25519-sha256", title: "Ed25519 over the SHA-256 digest", key: "ed25519", input: "sha256", signed: "the 32 raw bytes of the artifact's SHA-256 (pure Ed25519 over that digest)", output: "64 raw bytes (R || S)", check: "openssl dgst -sha256 -binary FILE > d && openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in d -sigfile FILE.sig" },
  { id: "ed25519ph", title: "Ed25519ph (RFC 8032 prehash, SHA-512)", key: "ed25519", input: "sha512", signed: "the artifact's SHA-512, as Ed25519ph with an empty context", output: "64 raw bytes (R || S)", check: "an RFC 8032 Ed25519ph verifier (empty context) over FILE" },
  { id: "ecdsa-p256-sha256", title: "ECDSA P-256 over SHA-256", key: "ecdsa-p256", input: "sha256", signed: "the artifact's SHA-256 (ECDSA, NIST P-256)", output: "ASN.1 DER (r, s)", check: "openssl dgst -sha256 -verify pub.pem -signature FILE.sig FILE" },
];

const SSH_TYPES = [
  { id: "ssh-ed25519", title: "Ed25519", algorithm: "ssh-ed25519" },
  { id: "ssh-ecdsa-p256", title: "ECDSA P-256", algorithm: "ecdsa-sha2-nistp256" },
];
const sshString = (b: Uint8Array | string) => {
  const body = Buffer.from(b);
  const n = Buffer.alloc(4);
  n.writeUInt32BE(body.length);
  return Buffer.concat([n, body]);
};
/** The SSH wire blob, authorized_keys line and fingerprint of a raw public key. */
function sshPub(scheme: string, raw: Uint8Array, comment: string) {
  const algorithm = SSH_TYPES.find((t) => t.id === scheme)!.algorithm;
  const blob = scheme === "ssh-ed25519" ? Buffer.concat([sshString(algorithm), sshString(raw)]) : Buffer.concat([sshString(algorithm), sshString("nistp256"), sshString(raw)]);
  return { authorized_key: `${algorithm} ${blob.toString("base64")} ${comment}`, fingerprint: "SHA256:" + sha256(blob).toString("base64").replace(/=+$/, "") };
}
/** The raw public key inside an unencrypted OpenSSH private key file (the mock keeps no
 * private key). Throws for anything else, a passphrase-protected key included. */
function opensshPublic(scheme: string, pem: string): Buffer {
  const m = /^-----BEGIN OPENSSH PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----\s*$/.exec(pem.trim() + "\n");
  if (!m) throw new Error("not an OpenSSH private key");
  const b = Buffer.from(m[1]!.replace(/\s+/g, ""), "base64");
  const magic = Buffer.from("openssh-key-v1\0");
  if (!b.subarray(0, magic.length).equals(magic)) throw new Error("not an OpenSSH private key");
  let i = magic.length;
  const str = (buf: Buffer = b): Buffer => {
    const n = buf.readUInt32BE(i);
    i += 4;
    const out = buf.subarray(i, i + n);
    if (out.length !== n) throw new Error("truncated key");
    i += n;
    return out;
  };
  if (str().toString() !== "none" || str().toString() !== "none") throw new Error("encrypted key");
  str();
  if (b.readUInt32BE(i) !== 1) throw new Error("one key expected");
  i += 4;
  const blob = str();
  i = 0;
  const algorithm = str(blob).toString();
  if (algorithm !== SSH_TYPES.find((t) => t.id === scheme)!.algorithm) throw new Error("another key type");
  if (scheme !== "ssh-ed25519") str(blob);
  const raw = str(blob);
  if (raw.length !== (scheme === "ssh-ed25519" ? 32 : 65)) throw new Error("invalid public key");
  return Buffer.from(raw);
}
type Binned = DeletedSet & { set: VaultSet };

function spki(raw: Uint8Array): string {
  const prefix = raw.length === 32 ? "302a300506032b6570032100" : "3059301306072a8648ce3d020106082a8648ce3d030107034200";
  const der = Buffer.concat([Buffer.from(prefix, "hex"), raw]);
  return "-----BEGIN PUBLIC KEY-----\n" + der.toString("base64").replace(/(.{64})(?=.)/g, "$1\n") + "\n-----END PUBLIC KEY-----\n";
}
function rawPublic(key: ReturnType<typeof createPublicKey>): Buffer {
  const j = key.export({ format: "jwk" });
  return j.kty === "OKP" ? Buffer.from(j.x!, "base64url") : Buffer.concat([Buffer.from([4]), Buffer.from(j.x!, "base64url"), Buffer.from(j.y!, "base64url")]);
}
/** A new or pasted key's raw public half (the mock keeps no private key at all). */
function keyFor(scheme: string, pasted?: string): Buffer {
  const ed = SCHEMES.find((s) => s.id === scheme)!.key === "ed25519";
  if (pasted === undefined) {
    return rawPublic(ed ? generateKeyPairSync("ed25519").publicKey : generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
  }
  const t = pasted.trim();
  if (/^[0-9a-fA-F]+$/.test(t)) {
    const b = Buffer.from(t, "hex");
    if (ed && (b.length === 32 || b.length === 64)) return rawPublic(createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), b.subarray(0, 32)]), format: "der", type: "pkcs8" })));
    if (!ed && b.length === 32) {
      const e = createECDH("prime256v1");
      e.setPrivateKey(b);
      return e.getPublicKey();
    }
    throw new Error("not an unencrypted private key");
  }
  const k = createPrivateKey(t);
  if ((k.asymmetricKeyType === "ed25519") !== ed) throw new Error("not an unencrypted private key");
  return rawPublic(createPublicKey(k));
}

export interface Attempt {
  session: string | undefined;
  priv: Buffer;
  expires: number;
  purpose?: "edit" | "signer-import" | "signer-generate" | "ssh-generate" | "github-pat" | "forgejo-token" | "linear-key" | "cf-proxy";
  /** linear-key: what "Linear" said about the sealed key (POST /api/ui/linear/check). */
  linCheck?: LinCheck;
  /** forgejo-token: what "Forgejo" said about the sealed token (POST /api/ui/forgejo/check). */
  fjCheck?: FJCheck;
  /** cf-proxy: what "Cloudflare" said about the sealed token (POST /api/ui/cloudflare/token/check). */
  cfCheck?: CFTokenCheck;
  /** github-pat: what "GitHub" said about the sealed tokens (POST /api/ui/github/check). */
  check?: GHCheck;
  target?: string;
  enc?: Buffer;
  ct?: Buffer;
  commitment?: string;
  scheme?: string;
  pub?: Buffer;
  /** The upload recipient handed out for this attempt (base64url), signed in the canonical. */
  recipient?: string;
}

/** The mock's Cloudflare from the web (docs/API.md "Cloudflare from the web"). */
export const CF_SET = "c1f0c1f0c1f0c1f0c1f0c1f0c1f0c1f0";
export const CF_ACCOUNT = "0123456789abcdef0123456789abcdef";
const CF_SCOPES = [
  { name: "cf.read", title: "Read", risk: "L", auto_approve: true, standing_allowed: true, default_ttl_seconds: 28800, max_ttl_seconds: 28800 },
  { name: "cf.cache.purge", title: "Purge cache", risk: "L", auto_approve: true, standing_allowed: true, default_ttl_seconds: 3600, max_ttl_seconds: 28800 },
  { name: "cf.dns.edit", title: "Edit DNS", risk: "H", auto_approve: false, standing_allowed: true, default_ttl_seconds: 7200, max_ttl_seconds: 28800 },
  { name: "cf.tunnel.config", title: "Tunnel configuration", risk: "H", auto_approve: false, standing_allowed: true, default_ttl_seconds: 7200, max_ttl_seconds: 28800 },
  { name: "cf.workers.deploy", title: "Deploy a Worker", risk: "M", auto_approve: false, standing_allowed: true, default_ttl_seconds: 7200, max_ttl_seconds: 28800 },
  { name: "cf.d1", title: "D1", risk: "M", auto_approve: false, standing_allowed: true, default_ttl_seconds: 3600, max_ttl_seconds: 28800 },
  { name: "cf.email", title: "Email routing", risk: "H", auto_approve: false, standing_allowed: false, default_ttl_seconds: 3600, max_ttl_seconds: 28800 },
  { name: "cf.admin", title: "Break-glass", risk: "A", auto_approve: false, standing_allowed: false, default_ttl_seconds: 3600, max_ttl_seconds: 3600 },
];
export interface MockCloudflare {
  mode: "off" | "file" | "web";
  config: CFWebConfig | null;
  token: (CFTokenFacts & { account_id: string; checked_at: number }) | null;
  revision: number;
  pinned: string;
  /** Live grants the next configuration change ends (shown in the preview's counts). */
  grants: number;
  /** A pin found older than its anchor at start (Cloudflare held until confirmed). */
  rollback?: { anchor_repins: number; anchor_sha256: string; repins: number; pinned_sha256: string; reason: string };
}

export class MockVault {
  enabled = false;
  /** Cloudflare from the web: a sealed broker whose [cloudflare] is in its file, until a test
   * sets mode "off" (sealed without Cloudflare). */
  cf: MockCloudflare = {
    mode: "file",
    config: { ...normalConfig({ account_id: CF_ACCOUNT, zones: [{ name: "example.com", id: "a".repeat(32) }], tunnels: [], d1_databases: [], worker_bindings: [], protected_access_hostnames: ["id.example.com"], protected_dns_names: [], traefik_origin: "", traefik_plain_origins: [], email_forward_allow: [], scopes: {} }) },
    token: null,
    revision: 0,
    pinned: sha256("mock pin 0").toString("hex"),
    grants: 1,
  };
  /** Seal format 2: reveal and sign-approve open the set's bucket (mock/buckets.ts). */
  buckets?: MockBuckets;
  readonly installation = b64url(sha256("mock installation"));
  readonly epoch = b64url(randomBytes(32));
  orgs: VaultOrg[] = [];
  sets: VaultSet[] = [];
  requests: SignRequest[] = [];
  /** The bin: items deleted less than seven days ago (their values stay in `values`). */
  deleted: Binned[] = [];
  /** Application services (also ones that have no set yet). */
  services: { id: string; org_id: string; slug: string; title: string }[] = [];
  /** Enrolled hosts and the organisations each is admitted to (catalogue + /api/ui/hosts). */
  hosts: { row_id: number; enrollment: string; name: string; fingerprint: string; class: string; address: string; revoked_at: string | null; orgs: Map<string, { active: boolean; generation: number }> }[] = [];
  /** Per set: audit rows for the item view (newest first). */
  private history = new Map<string, { at: string; actor: string; action: string; object: string; detail: string }[]>();
  private values = new Map<string, Map<string, string>>();
  /** Per set: its file entries, key → file name (0.19.0). A file's value in `values` is its
   * bytes in standard base64. */
  private fileNames = new Map<string, Map<string, string>>();
  /** MOCK ONLY (tests): the last Vault form packet opened, as the page sealed it. */
  lastEditPacket?: unknown;
  private filesOf(set: string): Map<string, string> {
    let m = this.fileNames.get(set);
    if (!m) this.fileNames.set(set, (m = new Map()));
    return m;
  }
  /** The Vault's view of a set's file entries: key, file name and size, never the bytes. */
  private fileViews(set: string): { name: string; file: string; size: number }[] {
    const values = this.values.get(set);
    return [...(this.fileNames.get(set) ?? [])].filter(([n]) => values?.has(n)).sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, file]) => ({ name, file, size: Buffer.from(values!.get(name)!, "base64").length }));
  }
  attempts = new Map<string, Attempt>();
  /** Per organisation: the policy and its revision, once a replacement was applied. */
  policies = new Map<string, { policy: Record<string, unknown>; revision: number }>();
  /** Per set: an explicit "longest don't-ask-again" (the default is one hour). */
  private caps = new Map<string, number>();
  /** Env and secret releases hosts asked for, and the "don't ask again" rules. */
  releases: Record<string, unknown>[] = [];
  standing: Record<string, unknown>[] = [];
  /** "Don't ask again" rules of keys: SSH logins and signing (issue #23). */
  keyRules: SSHStanding[] = [];

  /** A host asks for a set (as `aqmas run` or `aqmas get` would): a pending release. */
  addRelease(path: string, mode: string, host = "build-1", reason = "list devices for the inventory report", only?: string[]): string {
    const s = this.sets.find((x) => `${x.org_slug}/${x.service_slug}/${x.set_slug}` === path);
    if (!s) throw new Error("no set " + path);
    const hst = this.hosts.find((x) => x.name === host)!;
    const id = ulid();
    // Key order is the broker's (envset.Release): it is what the page signs over.
    this.releases.push({
      path, title: `${s.org_title} / ${s.service_title} / ${s.set_title}`, org: s.org_id, service: s.service_id, set: s.set_id, revision: s.revision, service_revision: 1, policy_revision: this.policies.get(s.org_id)?.revision ?? 1, admission_generation: 1,
      enrollment: hst.enrollment, host, class: hst.class, names: [...s.names], default_seconds: 3600, soft_cap_seconds: 86400, offers_indefinite: true,
      id, grant_id: "", mode, address: hst.address, reason, ttl_seconds: 600, deadline: Date.now() + 540_000, not_after: 0, status: "pending", consumed: false,
    });
    // 0.19.0: `only` (sorted) and the released keys that are files, last and only when used.
    const r = this.releases.at(-1)!;
    const sorted = only ? [...new Set(only)].sort() : undefined;
    if (sorted && (!sorted.length || sorted.some((n) => !s.names.includes(n)))) throw new Error("only: name keys of " + path);
    if (sorted) r.only = sorted;
    const files = [...(this.fileNames.get(s.set_id)?.keys() ?? [])].filter((n) => s.names.includes(n) && (!sorted || sorted.includes(n))).sort();
    if (files.length) r.files = files;
    return id;
  }
  /** Multi-set requests (docs/API.md "Multi-set env releases"): every status. */
  groups: EnvGroup[] = [];
  /** A host asks for several sets with one request (as `aqmas run --set ... --set ...`
   * would): the members are the exact paths given, in path order. */
  addGroup(paths: string[], mode = "process", host = "build-1", reason = "start the stack"): string {
    const hst = this.hosts.find((x) => x.name === host)!;
    const members = [...paths].sort().map((path) => {
      const id = this.addRelease(path, mode, host);
      const r = this.releases.pop()!; // only its binding is kept (the first 16 keys)
      void id;
      const { id: _i, grant_id: _g, mode: _m, address: _a, reason: _r, ttl_seconds: _t, deadline: _d, not_after: _n, status: _s, consumed: _c, only: _o, files: _f, ...binding } = r;
      return binding as unknown as EnvGroup["members"][number];
    });
    const id = ulid();
    // Key order is the broker's (envset.Group): it is what the page signs over.
    this.groups.push({
      id, ref: id.slice(-6).toUpperCase(), org: paths[0]?.split("/")[0] ?? "client-a", host, enrollment: hst.enrollment, address: hst.address, selectors: { paths: [...paths], globs: [], regex: "" }, mode, reason, ttl_seconds: 600,
      members, over_limit: false, clash: [], undeliverable: [], listed: false, status: "pending", created_at: Date.now(), deadline: Date.now() + 540_000, releases: [],
    });
    return id;
  }
  /** Values hosts ask to store (docs/API.md "Env proposals"), every status; `state` lists the
   * pending ones. The values wait in `proposed` (the broker keeps them sealed to the bucket). */
  proposals: EnvProposal[] = [];
  private proposed = new Map<string, Record<string, string>>();
  private proposedFiles = new Map<string, Record<string, string>>();

  /** A host asks to store values (as `aqmas set import|put|unset PATH --why REASON` would):
   * a pending proposal. `values` are the entries sent (for `unset`, the one key with any
   * value). With `create`, the set, and the service when it is missing too, need not exist. */
  addProposal(path: string, operation: "import" | "put" | "unset", values: Record<string, string>, opts: { host?: string; reason?: string; create?: boolean; title?: string; files?: Record<string, string> } = {}): string {
    const [o, v, slug, ...rest] = path.split("/");
    const org = this.orgs.find((x) => x.slug === o);
    const hst = this.hosts.find((x) => x.name === (opts.host ?? "build-1"));
    if (!org || !hst || !v || !slug || rest.length) throw new Error("no organisation, host or path for " + path);
    const adm = hst.orgs.get(org.id);
    if (!adm?.active || hst.revoked_at) throw new Error(`${hst.name} is not admitted to ${org.slug}`); // the broker answers 404
    const svc = this.services.find((x) => x.org_id === org.id && x.slug === v);
    const s = this.sets.find((x) => x.org_id === org.id && x.service_slug === v && x.set_slug === slug);
    if (s && opts.create) throw new Error("409: " + path + " exists"); // an existing path given with create
    if (!s && (!opts.create || operation === "unset")) throw new Error("no set " + path + " (create?)");
    if (s && s.kind !== "env-set") throw new Error("a secret is replaced in the Vault");
    const keys = Object.keys(values).sort();
    if (operation !== "import" && keys.length !== 1) throw new Error(operation + " names exactly one key");
    const old = s?.names ?? [];
    const entries = operation === "unset" ? [] : keys.map((name) => ({ name, value: values[name]! }));
    const changes = editChanges({ operation: operation === "import" ? "import" : "merge", entries, remove: operation === "unset" ? keys : [] }, old);
    const now = Date.now();
    const id = ulid();
    const service = svc?.id ?? hex(randomBytes(16)), set = s?.set_id ?? hex(randomBytes(16)), revision = s?.revision ?? 0;
    // Key order is the broker's (envset.Proposal): it is what the page signs over. The
    // commitment is a stand-in of the right shape: the page never sees values to recompute it.
    this.proposals.push({
      path, title: `${org.title} / ${svc?.title ?? v} / ${s?.set_title ?? opts.title ?? slug}`, org: org.id, service, set, revision, service_revision: svc ? 1 : 0, policy_revision: this.policies.get(org.id)?.revision ?? 1, admission_generation: adm.generation,
      enrollment: hst.enrollment, host: hst.name, class: hst.class, names: [...old], default_seconds: 3600, soft_cap_seconds: 86400, offers_indefinite: true,
      id, ref: id.slice(-6).toUpperCase(), operation, commitment: hex(sha256(JSON.stringify(["aqmas-env-edit-v1", hex(randomBytes(32)), org.id, service, set, revision, operation, entries, changes]))), changes,
      reason: opts.reason ?? "store the values the deploy just generated", address: hst.address, new_service: !svc, new_set: !s, status: "pending", created_at: now, expires_at: now + 600_000, result_revision: 0,
    });
    // 0.19.0: the proposed keys that are files (their values here are base64), last.
    const files = Object.keys(opts.files ?? {}).filter((n) => n in values).sort();
    if (files.length) this.proposals.at(-1)!.files = files;
    this.proposed.set(id, values);
    if (files.length) this.proposedFiles.set(id, opts.files!);
    return id;
  }
  /** A proposal that sends a file (0.19.0): a renewed certificate for the TLS set. */
  fileProposal(): string {
    return this.addProposal("client-a/certs/tls", "put", { TLS_CERT: Buffer.from("-----BEGIN CERTIFICATE-----\nTU9DSyBSRU5FV0VE\n-----END CERTIFICATE-----\n").toString("base64") }, { reason: "the certificate was renewed", files: { TLS_CERT: "cert.pem" } });
  }
  /** The dev fixture's proposal: an import that adds, replaces and removes keys. */
  exampleProposal(): string {
    return this.addProposal("client-a/paas/staging", "import", { APP_SECRET: "mock-rotated-app-secret", DATABASE_URL: "postgres://app:mock-rotated@db.example.com:5432/staging", SMTP_PASSWORD: "mock rotated smtp pass", SENTRY_DSN: "https://mock@sentry.example.com/1" }, { reason: "rotate the staging credentials after the provider's key roll" });
  }
  // ---- descriptions (docs/API.md "Descriptions on Vault items") ----

  /** Per item: its current description (every revision is kept by the broker; here the last). */
  describes = new Map<string, ItemDescription>();
  /** Description proposals hosts made, every status; `state` lists the pending ones. */
  describeProposals: DescribeProposal[] = [];
  /** The Cloudflare item and the demo SSH targets are not application sets: their target
   * fields come from here (the broker reads them from credential_sets). */
  describeItems(): DescribeItem[] {
    const out: DescribeItem[] = [];
    const add = (t: Omit<DescribeItem, "path" | "description">) => out.push({ ...t, path: `${t.org_slug}/${t.service_slug}/${t.set_slug}`, description: this.describes.get(t.set_id) ?? null });
    for (const s of this.sets) add({ ...this.target(s) });
    for (const s of FLEET.sets) add({ org_id: FLEET.org.id, org_slug: FLEET.org.slug, org_title: FLEET.org.title, service_id: FLEET.service.id, service_slug: FLEET.service.slug, service_title: FLEET.service.title, set_id: s.id, set_slug: s.slug, set_title: s.title, kind: "ssh-target", revision: 1 });
    const personal = this.orgs.find((o) => o.slug === "personal");
    if (personal) add({ org_id: personal.id, org_slug: personal.slug, org_title: personal.title, service_id: id32("personal/dns-cdn"), service_slug: "dns-cdn", service_title: "DNS and CDN", set_id: CF_SET, set_slug: "proxy", set_title: "Cloudflare proxy", kind: "cloudflare-proxy", revision: this.cf.revision });
    return out;
  }
  /** Writes a description revision (owner's edit or an accepted proposal); the item's other
   * pending proposals end, as on the broker. A secret keeps its note and link in step. */
  private describeWrite(item: DescribeItem, d: Description, by: { host: string; edited: boolean }, except = ""): number {
    const revision = (item.description?.revision ?? 0) + 1;
    this.describes.set(item.set_id, { ...normal(d), revision, host: by.host, edited: by.edited, accepted_at: Date.now() });
    for (const p of this.describeProposals) if (p.set_id === item.set_id && p.status === "pending" && p.id !== except) Object.assign(p, { status: "expired", end_note: "the description changed meanwhile" });
    const s = this.sets.find((x) => x.set_id === item.set_id && x.kind === "secret");
    if (s) Object.assign(s, { note: d.text.split("\n")[0]!.slice(0, 200).trim(), url: d.url });
    return revision;
  }
  /** A host proposes a description (as `aqmas describe PATH --why ...` would). Parts left
   * out keep the current one. */
  addDescribeProposal(path: string, parts: Partial<Description>, opts: { host?: string; reason?: string } = {}): string {
    const item = this.describeItems().find((i) => i.path === path);
    const hst = this.hosts.find((x) => x.name === (opts.host ?? "build-1"));
    if (!item || !hst) throw new Error("no item or host for " + path);
    const old = normal(item.description);
    // Like the broker: only the parts sent are checked; the rest is the current one.
    const prob = descriptionProblem(normal(parts));
    if (prob) throw new Error(prob);
    const proposed = normal({ ...old, ...parts });
    // One pending proposal per item and host: a new one replaces the host's own.
    for (const p of this.describeProposals) if (p.set_id === item.set_id && p.host === hst.name && p.status === "pending") Object.assign(p, { status: "expired", end_note: "replaced by a newer proposal from the same host" });
    const now = Date.now();
    const id = ulid();
    this.describeProposals.push({
      id, ref: id.slice(-6).toUpperCase(), path, title: item.set_title, kind: item.kind, host: hst.name, address: hst.address, reason: opts.reason ?? "record what this item is for after listing it",
      proposed, sent: { ...parts }, problem: "", base_revision: item.description?.revision ?? 0, status: "pending", end_note: "", created_at: now, expires_at: now + 600_000, result_revision: 0, edited: false,
      org_id: item.org_id, org_title: item.org_title, set_id: item.set_id, enrollment: hst.enrollment, old, old_revision: item.description?.revision ?? 0,
    });
    this.deps.audit("describe_proposed", "describe:" + id, `${path} base_revision=${item.description?.revision ?? 0} from=${hst.address}`);
    return id;
  }
  /** The dev fixture's description proposal (`GET /mock/describe` adds another). */
  exampleDescribeProposal(path = "client-a/paas/staging", host = "build-1"): string {
    return this.addDescribeProposal(path, { text: "Staging stack for Client A's web shop.\nRotated by the deploy job every month.", facts: [{ label: "Environment", value: "staging" }, { label: "Owner", value: "platform team" }] }, { host, reason: "record what this set is for after a deploy" });
  }
  /** Pending proposals after the broker's sweeps: expiry, a changed description, a lost item. */
  private pendingDescribe(): DescribeProposal[] {
    const items = this.describeItems();
    for (const p of this.describeProposals.filter((x) => x.status === "pending")) {
      const it = items.find((i) => i.set_id === p.set_id);
      const end = p.expires_at <= Date.now() ? "nobody decided in time" : !it ? "the item was removed" : (it.description?.revision ?? 0) !== p.base_revision ? "the description changed meanwhile" : "";
      if (end) Object.assign(p, { status: "expired", end_note: end });
    }
    // The owner's view: the item's current description as "old".
    return this.describeProposals.filter((x) => x.status === "pending").map((p) => {
      const it = items.find((i) => i.set_id === p.set_id)!;
      const old = normal(it.description), proposed = normal({ ...old, ...(p.sent ?? {}) });
      return { ...p, proposed, problem: descriptionProblem(proposed) ?? "", old, old_revision: it.description?.revision ?? 0 };
    });
  }

  /** The host cancels its own pending proposal (`POST /v2/env/proposals/{id}/cancel`, Ctrl-C). */
  cancelProposal(id: string): void {
    const p = this.proposals.find((x) => x.id === id && x.status === "pending");
    if (!p) throw new Error("no pending proposal " + id);
    this.endProposal(p, "cancelled");
  }
  /** A proposal that is no longer pending keeps no values (the broker: no bucket, no record). */
  private endProposal(p: EnvProposal, status: string): void {
    p.status = status;
    this.proposed.delete(p.id);
  }
  /** Why a pending proposal can no longer be decided ("" while it can): what the broker's
   * triggers do when the set's revision, the host's admission or the policy changes, or, for
   * a new set, when the path or an ID is taken. */
  private proposalStale(p: EnvProposal): string {
    const hst = this.hosts.find((x) => x.enrollment === p.enrollment), adm = hst?.orgs.get(p.org);
    if (!hst || hst.revoked_at || !adm?.active || adm.generation !== p.admission_generation) return "the host's admission changed";
    if ((this.policies.get(p.org)?.revision ?? 1) !== p.policy_revision) return "the organisation's policy changed";
    const [, v, slug] = p.path.split("/");
    const svc = this.services.find((x) => x.org_id === p.org && x.slug === v);
    const s = this.sets.find((x) => x.org_id === p.org && x.service_slug === v && x.set_slug === slug);
    const taken = (id: string) => this.services.some((x) => x.id === id) || [...this.sets, ...this.deleted.map((d) => d.set)].some((x) => x.set_id === id);
    if (p.new_set) return s || taken(p.set) ? "the path or its ID was taken" : p.new_service ? (svc || taken(p.service) ? "the service or its ID was taken" : "") : svc?.id === p.service ? "" : "the service changed";
    if (!s || s.set_id !== p.set || s.kind !== "env-set") return "the set is gone or is no longer an env set";
    return s.revision === p.revision ? "" : "the set has a newer revision";
  }
  /** Pending proposals after the sweeps the broker runs: expiry and "superseded". */
  private pendingProposals(): EnvProposal[] {
    for (const p of this.proposals.filter((x) => x.status === "pending")) {
      if (p.expires_at <= Date.now()) {
        this.endProposal(p, "expired");
        this.deps.audit("env_proposal_expire", "env:" + p.id, p.path);
      } else if (this.proposalStale(p)) this.endProposal(p, "superseded");
    }
    return this.proposals.filter((x) => x.status === "pending");
  }
  /** Commit: creates the service and set when asked, then writes the next revision exactly
   * as a committed draft does. */
  private commitProposal(p: EnvProposal, rv: NameReview = { drop: [], rename: [] }): void {
    const [o, v, slug] = p.path.split("/") as [string, string, string];
    const org = this.orgs.find((x) => x.id === p.org)!;
    if (p.new_service) this.services.push({ id: p.service, org_id: org.id, slug: v, title: v });
    const svc = this.services.find((x) => x.id === p.service)!;
    if (p.new_set) {
      this.sets.push({ org_id: org.id, org_slug: o, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: p.set, set_slug: slug, set_title: p.title.split(" / ").at(-1)!, kind: "env-set", revision: 0, names: [], allow_reveal: org.allow_reveal, signatures: 0 });
      this.values.set(p.set, new Map());
    }
    const s = this.sets.find((x) => x.set_id === p.set)!;
    // The owner's review: dropped names are not stored, renamed ones under their new name.
    const sent: Record<string, string> = {};
    for (const [name, value] of Object.entries(this.proposed.get(p.id)!)) if (!rv.drop.includes(name)) sent[rv.rename.find((r) => r[0] === name)?.[1] ?? name] = value;
    const values = p.operation === "import" ? new Map<string, string>() : this.values.get(s.set_id)!;
    for (const [name, value] of Object.entries(sent)) p.operation === "unset" ? values.delete(name) : values.set(name, value);
    this.values.set(s.set_id, values);
    const files = p.operation === "import" ? new Map<string, string>() : this.filesOf(s.set_id);
    const pf = this.proposedFiles.get(p.id) ?? {};
    for (const [name, file] of Object.entries(pf)) if (!rv.drop.includes(name)) files.set(rv.rename.find((r) => r[0] === name)?.[1] ?? name, file);
    for (const name of Object.keys(sent)) if (!Object.entries(pf).some(([n]) => (rv.rename.find((r) => r[0] === n)?.[1] ?? n) === name)) files.delete(name);
    this.fileNames.set(s.set_id, files);
    s.revision++;
    s.names = [...values.keys()].sort();
    p.result_revision = s.revision;
    this.endProposal(p, "committed");
    const rows = this.history.get(s.set_id) ?? [];
    rows.unshift({ at: new Date().toISOString(), actor: "owner", action: "env_proposal_commit", object: "env:" + p.id, detail: `passkey=1 ${p.path} revision=${s.revision} host=${p.host} changes=${p.changes}` });
    this.history.set(s.set_id, rows);
  }
  /** A host asks to use an SSH key: logins through `aqmas ssh-agent`, or the key itself. */
  addSshRequest(path: string, use: "ssh-agent" | "ssh-handout", host = "build-1", ttl = 3600, max = 20, reason = "push the release branch"): string {
    const s = this.sets.find((x) => `${x.org_slug}/${x.service_slug}/${x.set_slug}` === path);
    if (!s || s.kind !== "ssh-key") throw new Error("no SSH key " + path);
    if (use === "ssh-handout" && !s.handout) throw new Error("hand-out is off for " + path);
    const hst = this.hosts.find((x) => x.name === host)!;
    const id = ulid();
    const handout = use === "ssh-handout";
    this.requests.push({
      path, title: `${s.org_title} / ${s.service_title} / ${s.set_title}`, org: s.org_id, service: s.service_id, set: s.set_id, revision: 0, service_revision: 1, policy_revision: this.policies.get(s.org_id)?.revision ?? 1, admission_generation: 1,
      enrollment: hst.enrollment, host, class: hst.class, scheme: s.scheme!, public_key: Buffer.from(s.public_key!, "base64url").toString("base64"), default_seconds: 3600, soft_cap_seconds: 86400,
      id, grant_id: "", address: hst.address, reason, items: [], ttl_seconds: handout ? 0 : ttl, max_signatures: handout ? 1 : max, deadline: Date.now() + 540_000, not_after: 0, status: "pending", used: 0, use,
    });
    return id;
  }
  /** An SSH key as the broker would list it (the mock keeps the public half only). */
  addSshKey(path: string, title: string, opts: { scheme?: string; handout?: boolean; comment?: string } = {}): VaultSet {
    const [o, v, slug] = path.split("/") as [string, string, string];
    const org = this.orgs.find((x) => x.slug === o)!, svc = this.services.find((x) => x.org_id === org.id && x.slug === v)!;
    const scheme = opts.scheme ?? "ssh-ed25519", comment = opts.comment ?? `aqmas:${path}`;
    const pub = rawPublic(scheme === "ssh-ed25519" ? generateKeyPairSync("ed25519").publicKey : generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
    const s: VaultSet = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: id32("ssh:" + path), set_slug: slug, set_title: title, kind: "ssh-key", revision: 0, names: [], allow_reveal: true, scheme, origin: "generated", created_at: Date.now(), signatures: 0, public_key: b64url(pub), ...sshPub(scheme, pub, comment), comment, handout: opts.handout ?? false };
    this.sets.push(s);
    return s;
  }
  // ---- GitHub items (docs/GITHUB.md, docs/API.md "GitHub proxy") ----

  /** GitHub requests, live grants and rules (every status; `state` lists the live ones). */
  github: GHOwnerRequest[] = [];
  /** "Check again" (POST /api/ui/github/recheck): `closed` answers 423 as a closed bucket
   * does; `answer` overrides fields of the answer (GitHub refusing a token, scopes changed). */
  ghRecheck: { closed?: boolean; answer?: Record<string, unknown> } = {};

  /** The mock's GitHub `GET /user`: a token is `gh?_` and eight or more word characters.
   * "other" in a token makes it another user's, "wf" gives the main token the workflow scope,
   * "exp" makes it expire in five days. Nothing of the token is kept but its digest. */
  ghUser(token: string, slot: "main" | "workflow"): { login: string; user_id: number; rec: GHTokenRecord } {
    if (!/^gh[pousr]_[A-Za-z0-9_]{8,}$/.test(token)) return this.deps.fail(400, "bad_request", `GitHub refused the ${slot} token (401 Bad credentials)`);
    const scopes = ["admin:gpg_key", "admin:org", "admin:public_key", "admin:repo_hook", "admin:ssh_signing_key", "codespace", "delete_repo", "gist", "notifications", "project", "read:org", "read:packages", "repo", "user"];
    // "noflow": a workflow token made without the workflow scope.
    if ((slot === "workflow" && !token.includes("noflow")) || token.includes("wf")) scopes.push("workflow");
    // "expd": expired yesterday (GitHub itself would answer 401; the page must refuse it too).
    const expires = token.includes("expd") ? new Date(Date.now() - 86_400_000).toISOString().replace(/\.\d+Z$/, "Z") : token.includes("exp") ? new Date(Date.now() + 5 * 86_400_000).toISOString().replace(/\.\d+Z$/, "Z") : "";
    const other = token.includes("other");
    return { login: other ? "someone-else" : "octo-owner", user_id: other ? 700001 : 583231, rec: { digest: hex(sha256(token).subarray(0, 8)), expires_at: expires, scopes: sortedSet(scopes) } };
  }
  private ghCheck(packet: { main?: unknown; workflow?: unknown }): GHCheck {
    const fail = this.deps.fail;
    if (typeof packet.main !== "string" || typeof packet.workflow !== "string") return fail(400, "bad_request", "invalid token packet");
    const m = this.ghUser(packet.main, "main");
    const w = packet.workflow ? this.ghUser(packet.workflow, "workflow") : undefined;
    if (w && w.user_id !== m.user_id) fail(400, "bad_request", "the two tokens belong to different GitHub users");
    const warnings = m.rec.scopes.includes("workflow") ? ["the main token has the workflow scope: GitHub no longer keeps workflow files behind the workflows capability"] : [];
    return { login: m.login, user_id: m.user_id, main: m.rec, workflow: w?.rec ?? { ...NO_TOKEN, scopes: [] }, warnings };
  }
  /** A GitHub item as the broker lists it (the mock keeps no token). */
  addGithubItem(path: string, title: string, opts: { workflow?: boolean; bounds?: Partial<Bounds>; login?: string; expiresAt?: string } = {}): VaultSet {
    const [o, v, slug] = path.split("/") as [string, string, string];
    const org = this.orgs.find((x) => x.slug === o)!;
    let svc = this.services.find((x) => x.org_id === org.id && x.slug === v);
    if (!svc) this.services.push((svc = { id: id32(o + "/" + v), org_id: org.id, slug: v, title: v === "github" ? "GitHub" : v }));
    const word = slug.replace(/[^A-Za-z0-9]/g, "_");
    const main = { ...this.ghUser("ghp_mockmaintoken" + word, "main").rec, ...(opts.expiresAt ? { expires_at: opts.expiresAt } : {}) };
    const workflow = opts.workflow ? this.ghUser("ghp_mockworkflow" + word, "workflow").rec : { ...NO_TOKEN, scopes: [] };
    const bounds: Bounds = { repositories: ["*/*"], levels: ["read", "write"], caps: sortedSet(CAPABILITIES.map((c) => c.name).filter((c) => c !== "workflows" || opts.workflow)), wildcards: false, max_repositories: 10, default_ttl_seconds: 3600, max_ttl_seconds: 3600, standing_cap_seconds: 0, ...opts.bounds };
    const s: VaultSet = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: id32("github:" + path), set_slug: slug, set_title: title, kind: "github", revision: 0, names: [], allow_reveal: org.allow_reveal, signatures: 0, login: opts.login ?? "octo-owner", user_id: 583231, main, workflow, bounds, checked_at: Date.now() };
    this.sets.push(s);
    return s;
  }
  /** A host asks for GitHub access (as `aqmas gh --repo ... --access ... --cap ...` would). */
  addGithubRequest(path: string, access: { repositories: string[]; level: string; caps?: string[] }, opts: { host?: string; ttl?: number; reason?: string } = {}): string {
    const s = this.sets.find((x) => `${x.org_slug}/${x.service_slug}/${x.set_slug}` === path && x.kind === "github");
    if (!s) throw new Error("no GitHub item " + path);
    const hst = this.hosts.find((x) => x.name === (opts.host ?? "build-1"))!;
    const id = ulid();
    const caps = sortedSet(access.caps ?? []);
    this.github.push({
      id, ref: id.slice(-6).toUpperCase(), kind: "github", status: "pending", path, set_id: s.set_id, host: hst.name, address: hst.address, reason: opts.reason ?? "push the fix for issue 42 and open the pull request",
      created_at: Date.now(), expires_at: Date.now() + 600_000, repositories: sortedSet(access.repositories), level: access.level, caps, ttl_seconds: opts.ttl ?? 3600,
      high_risk: accessHighRisk({ caps }), soft_cap_seconds: 86400, standing_cap_seconds: s.bounds!.standing_cap_seconds, enrollment: hst.enrollment, class: hst.class,
      admission_generation: hst.orgs.get(s.org_id)?.generation ?? 1, policy_revision: this.policies.get(s.org_id)?.revision ?? 1, service_revision: 1,
      calls: 0, writes: 0, main_has_workflow_scope: s.main!.scopes.includes("workflow"),
    });
    return id;
  }
  /** What the broker rebuilds for a GitHub decision (docs/API.md "Request record"). */
  private ghRecord(c: Record<string, unknown>): Record<string, unknown> {
    const fail = this.deps.fail;
    const r = this.github.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
    const s = this.sets.find((x) => x.set_id === r.set_id && x.kind === "github") ?? fail(409, "conflict", "the item changed; reload");
    const pending = r.status === "pending" && r.expires_at > Date.now();
    let repositories: string[], level: string, caps: string[], ttl: number, standing: number;
    if (c.action === "github-approve") {
      if (!pending) fail(409, "conflict", "decision no longer available");
      repositories = c.repositories as string[];
      level = c.level as string;
      caps = c.caps as string[];
      ttl = c.ttl_seconds as number;
      standing = c.standing_seconds as number;
      const a = { repositories, level, caps };
      if (!Array.isArray(repositories) || !Array.isArray(caps) || accessProblem(a, true)) fail(400, "bad_request", "invalid access");
      if (!repositories.every((x) => r.repositories.includes(x)) || !caps.every((x) => r.caps.includes(x)) || levelRank(level) > levelRank(r.level)) fail(400, "bad_request", "an approval can only narrow the request");
      const high = accessHighRisk(a);
      if (typeof ttl !== "number" || !Number.isSafeInteger(ttl) || ttl < 60 || ttl > r.ttl_seconds || (high && ttl > 3600)) fail(400, "bad_request", "duration exceeds the request");
      if (typeof standing !== "number" || !Number.isSafeInteger(standing) || standing < 0 || (standing > 0 && (high || standing < 60 || standing % 60 !== 0 || standing > s.bounds!.standing_cap_seconds))) fail(400, "bad_request", "don't-ask-again is off for this item, or longer than its limit");
    } else if (c.action === "github-deny") {
      if (!pending) fail(409, "conflict", "decision no longer available");
      [repositories, level, caps, ttl, standing] = [[], "", [], 0, 0];
    } else {
      if (r.status !== "approved" || (r.until ?? 0) <= Date.now()) fail(409, "conflict", "this grant has ended; reload");
      if (c.action === "github-standing-revoke" && !((r.standing_until ?? 0) > Date.now())) fail(409, "conflict", "this rule has ended; reload");
      // A revocation signs the granted values, with standing_seconds 0.
      [repositories, level, caps, ttl, standing] = [r.grant_repositories!, r.grant_level!, r.grant_caps!, r.grant_ttl_seconds!, 0];
    }
    const rec: Record<string, unknown> = {
      ...this.target(s), request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, class: r.class, admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision,
      login: s.login, requested_repositories: r.repositories, repositories, requested_level: r.level, level, requested_caps: r.caps, caps, high_risk: accessHighRisk({ caps }),
      requested_ttl_seconds: r.ttl_seconds, ttl_seconds: ttl, soft_cap_seconds: r.soft_cap_seconds, beyond_soft_cap: ttl > r.soft_cap_seconds, standing_seconds: standing,
    };
    if (c.action === "github-standing-revoke") rec.standing_until = r.standing_until;
    return rec;
  }
  /** A revision bump ends the item's grants, rules and waiting requests (as the broker's triggers). */
  private ghEnd(set: string): void {
    for (const r of this.github) if (r.set_id === set && (r.status === "pending" || r.status === "approved")) r.status = r.status === "pending" ? "expired" : "revoked";
  }
  private async ghSealed(session: string | undefined, attempt: unknown, target: string): Promise<{ a: Attempt; check: GHCheck }> {
    const a = this.live(session, attempt);
    if (a.purpose !== "github-pat" || a.target !== target || !a.check) return this.deps.fail(409, "conflict", "the token check expired or was for another item; check again");
    return { a, check: a.check };
  }

  private binnedView(d: Binned): DeletedSet {
    const { set: _set, ...rest } = d;
    return { ...rest, path_taken: this.sets.some((s) => s.service_id === d.service_id && s.set_slug === d.set_slug) };
  }
  /** One private key is a signing key or an SSH key, never both, and is held under one scheme
   * only (binned items count). */
  private oneFamily(pub: Uint8Array, ssh: boolean, scheme: string): void {
    const key = b64url(Buffer.from(pub));
    for (const s of [...this.sets, ...this.deleted.map((d) => d.set)]) {
      if (s.public_key !== key || (s.kind !== "ssh-key" && s.kind !== "signer")) continue;
      if ((s.kind === "ssh-key") !== ssh)
        this.deps.fail(409, "conflict", ssh ? "aqmas already holds this key as a signing key: an SSH key must be a key of its own" : "aqmas already holds this key as an SSH key: a signing key must be a key of its own");
      if (s.scheme !== scheme) this.deps.fail(409, "conflict", `aqmas already holds this key under the scheme ${s.scheme}: a key signs under one scheme only`);
    }
  }
  /** What the broker's sweeper does: destroy what has been in the bin for seven days. */
  private sweepBin(): void {
    for (const d of this.deleted.filter((x) => x.purge_at <= Date.now())) this.destroy(d, "auto ");
  }
  private destroy(d: Binned, prefix = ""): void {
    this.deleted = this.deleted.filter((x) => x !== d);
    this.values.delete(d.set_id);
    this.history.delete(d.set_id);
    this.caps.delete(d.set_id);
    this.deps.audit("vault_purge", "set:" + d.set_id, `${prefix}${d.org_slug}/${d.service_slug}/${d.set_slug} kind=${d.kind} digest=${d.digest}`);
  }
  private cap(set: string): number {
    return this.caps.get(set) ?? 3600;
  }
  private envMeta(c: Record<string, unknown>): string {
    const fail = this.deps.fail;
    const ttl = Number(c.ttl_seconds ?? 0), standing = Number(c.standing_seconds ?? 0);
    if (c.action === "standing-revoke") {
      const st = this.standing.find((x) => x.id === c.id) ?? fail(409, "conflict", "that rule has ended; reload");
      return JSON.stringify({ ...st, uses: 0 });
    }
    if (c.action === "proposal-commit" || c.action === "proposal-discard") {
      // Always one tap for one proposal: no duration, no "don't ask again".
      if (ttl !== 0 || standing !== 0) fail(400, "bad_request", "a proposal takes no duration");
      const p = this.proposals.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
      if (!this.pendingProposals().includes(p)) fail(409, "conflict", p.status === "superseded" ? "the set changed since this was proposed; the host must propose again" : "decision no longer available");
      if (c.action === "proposal-discard" && ((c.drop as unknown[] | undefined)?.length || (c.rename as unknown[] | undefined)?.length)) fail(400, "bad_request", "only a commit drops or renames names");
      return JSON.stringify({ ...p, reason: "" });
    }
    const r = this.releases.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
    if (standing !== 0 && c.action !== "approve") fail(400, "bad_request", "unexpected standing duration");
    if ((c.action === "revoke") !== (r.status === "approved") || (c.action !== "revoke" && r.status !== "pending")) fail(409, "conflict", "decision no longer available");
    if (c.action === "approve") {
      if (ttl <= 0 || ttl > (r.ttl_seconds as number)) fail(400, "bad_request", "duration exceeds request");
      if (standing !== 0 && (standing < 60 || standing > this.cap(r.set as string))) fail(400, "bad_request", "don't-ask-again is off for this set, or longer than its limit");
    } else if (ttl !== 0) fail(400, "bad_request", "unexpected duration");
    return JSON.stringify({ ...r, reason: "" });
  }
  /** One tap for a multi-set request: approve the ticked members (each becomes a release, as
   * aqmasd does) or deny the whole request. */
  private async envGroup(req: Request, verb: string, body: Record<string, unknown>, session: string | undefined): Promise<unknown> {
    const fail = this.deps.fail;
    if (verb === "challenge") {
      const g = this.groups.find((x) => x.id === body.id && x.status === "pending");
      if (!g) return fail(409, "conflict", "decision no longer available");
      const sets = (body.sets as string[]) ?? [];
      if (body.action === "approve" && (!sets.length || sets.some((s) => !g.members.some((b) => b.set === s)))) return fail(400, "bad_request", "sets must be members, each once, in the card's order");
      const standing = Number(body.standing_seconds ?? 0);
      const canonical: Record<string, unknown> = { v: 3, object: "env-group", action: body.action, id: g.id, installation: this.installation, epoch: this.epoch, issued_at: nowISO(), nonce: b64url(randomBytes(32)), metadata: groupMetadata(g), sets, ttl_seconds: Number(body.ttl_seconds ?? 0) };
      if (standing > 0) canonical.standing_seconds = standing;
      const text = canonicalJSON(canonical);
      const ch = this.deps.issue(text, { ...canonical, text }, session);
      return { canonical: text, challenge_id: ch.id, public_key: this.deps.requestOptions(req, ch.challenge) };
    }
    const c = this.buckets?.enabled ? (await this.buckets.finish(body, session)).canonical : this.deps.redeem(body.challenge_id, body.assertion, session);
    if (c.object !== "env-group") fail(409, "conflict", "wrong ceremony");
    const g = this.groups.find((x) => x.id === c.id && x.status === "pending");
    if (!g || groupMetadata(g) !== c.metadata) return fail(409, "conflict", "the request changed; review again");
    if (c.action === "approve") {
      for (const b of g.members.filter((x) => (c.sets as string[]).includes(x.set))) {
        const rid = ulid();
        const r = { ...b, id: rid, grant_id: "01MOCKGRANT" + rid.slice(-6), mode: g.mode, address: g.address, reason: g.reason, ttl_seconds: c.ttl_seconds, deadline: g.deadline, not_after: Date.now() + Number(c.ttl_seconds) * 1000, status: "approved", consumed: false };
        this.releases.push(r as unknown as Record<string, unknown>);
        g.releases.push(r as unknown as EnvGroup["releases"][number]);
        this.deps.audit("env_approve", "env:" + rid, `group=${g.id}`);
      }
      g.status = "approved";
    } else g.status = "denied";
    this.deps.audit("env_group_" + String(c.action), "env-group:" + g.id, "");
    return { ok: true };
  }

  private async env(req: Request, verb: string, body: Record<string, unknown>, session: string | undefined): Promise<unknown> {
    const fail = this.deps.fail;
    if (verb === "challenge") {
      const standing = Number(body.standing_seconds ?? 0);
      const canonical: Record<string, unknown> = { v: 3, object: "env", action: body.action, id: body.id, installation: this.installation, epoch: this.epoch, issued_at: nowISO(), nonce: b64url(randomBytes(32)), metadata: this.envMeta(body), ttl_seconds: Number(body.ttl_seconds ?? 0) };
      if (standing > 0) canonical.standing_seconds = standing;
      if (body.action === "proposal-commit") {
        // As aqmasd: the owner's review and its outcome are signed with every commit.
        const rv: NameReview = { drop: (body.drop as string[] | undefined) ?? [], rename: (body.rename as [string, string][] | undefined) ?? [] };
        const p = this.proposals.find((x) => x.id === body.id)!;
        let out;
        try {
          out = resolveReview(p.operation, sentNames(p.operation, p.changes), p.names, rv);
        } catch (e) {
          return fail(400, "bad_request", (e as Error).message);
        }
        Object.assign(canonical, { drop: rv.drop, rename: rv.rename, result_changes: out.changes, result_names: out.names, result_withheld: out.withheld });
      }
      const text = canonicalJSON(canonical);
      const ch = this.deps.issue(text, { ...canonical, text }, session);
      return { canonical: text, challenge_id: ch.id, public_key: this.deps.requestOptions(req, ch.challenge) };
    }
    if (verb !== "finish") return fail(404, "not_found", "not found");
    const c = this.buckets?.enabled ? (await this.buckets.finish(body, session)).canonical : this.deps.redeem(body.challenge_id, body.assertion, session);
    if (c.object !== "env") fail(409, "conflict", "wrong ceremony");
    if (this.envMeta(c) !== c.metadata) fail(409, "conflict", "env proposal changed; review again");
    if (c.action === "standing-revoke") this.standing = this.standing.filter((x) => x.id !== c.id);
    else if (c.action === "proposal-commit") this.commitProposal(this.proposals.find((x) => x.id === c.id)!, { drop: (c.drop as string[]) ?? [], rename: (c.rename as [string, string][]) ?? [] });
    else if (c.action === "proposal-discard") this.endProposal(this.proposals.find((x) => x.id === c.id)!, "discarded");
    else {
      const r = this.releases.find((x) => x.id === c.id)!;
      if (c.action === "approve") {
        Object.assign(r, { status: "approved", grant_id: "01MOCKGRANT" + String(r.id).slice(-6), ttl_seconds: c.ttl_seconds, not_after: Date.now() + Number(c.ttl_seconds) * 1000 });
        if (Number(c.standing_seconds ?? 0) > 0) {
          const { grant_id: _g, reason: _r, ttl_seconds: _t, deadline: _d, not_after: _n, status: _s, consumed: _c, only, files: _f, id, mode, address, ...binding } = r;
          // As envset.Standing: the release's only list, last and only when it had one.
          this.standing.push({ ...binding, id, mode, address, max_ttl_seconds: c.ttl_seconds, created_at: Date.now(), expires_at: Date.now() + Number(c.standing_seconds) * 1000, uses: 0, ...(only ? { only } : {}) });
        }
      } else {
        r.status = c.action === "deny" ? "denied" : "revoked";
        this.standing = this.standing.filter((x) => x.id !== c.id);
      }
    }
    this.deps.audit("env_" + String(c.action).replace("-", "_"), "env:" + c.id, c.standing_seconds ? `standing=${c.standing_seconds}` : "");
    return { ok: true };
  }

  /** Cloudflare items in any organisation (mock/cfitems.ts). */
  cfItems: MockCFItems;
  /** Forgejo items, grant requests and issues (mock/forgejo.ts). */
  fj: MockForgejo;
  /** Linear items and grant requests (mock/linear.ts). */
  lin: MockLinear;
  /** Hosts asking to delete a whole item (mock/itemdelete.ts). */
  dels: MockItemDeletes;
  cfScopes() {
    return CF_SCOPES;
  }

  constructor(readonly deps: VaultDeps) {
    this.cfItems = new MockCFItems(this);
    this.fj = new MockForgejo(this);
    this.lin = new MockLinear(this);
    this.dels = new MockItemDeletes(this);
    this.seed();
  }

  private seed(): void {
    const org = (slug: string, title: string, reveal = true) => {
      const o = { id: id32("org:" + slug), slug, title, allow_reveal: reveal };
      this.orgs.push(o);
      return o;
    };
    const personal = org("personal", "Personal"), client = org("client-a", "Client A"), club = org("club", "Club", false);
    const set = (o: VaultOrg, svc: string, svcTitle: string, slug: string, title: string, revision: number, values: Record<string, string>): VaultSet => {
      const s: VaultSet = { org_id: o.id, org_slug: o.slug, org_title: o.title, service_id: id32(o.slug + "/" + svc), service_slug: svc, service_title: svcTitle, set_id: id32(o.slug + "/" + svc + "/" + slug), set_slug: slug, set_title: title, kind: "env-set", revision, names: Object.keys(values).sort(), allow_reveal: o.allow_reveal, signatures: 0 };
      this.sets.push(s);
      this.values.set(s.set_id, new Map(Object.entries(values)));
      return s;
    };
    const signer = (o: VaultOrg, svc: string, svcTitle: string, slug: string, title: string, scheme: string, signatures: number): VaultSet => {
      const s = set(o, svc, svcTitle, slug, title, 0, {}); // a signer set stays at revision 0
      const pub = keyFor(scheme);
      Object.assign(s, { kind: "signer", scheme, origin: "generated", created_at: Date.now() - 9 * 86_400_000, signatures, public_key: b64url(pub), public_hex: hex(pub), public_pem: spki(pub), fingerprint: hex(sha256(pub)) });
      this.values.delete(s.set_id);
      return s;
    };
    set(client, "paas", "PaaS", "staging", "Staging env", 7, {
      APP_SECRET: "mock-app-secret-2f9c1e",
      DATABASE_URL: "postgres://app:mock-password@db.example.com:5432/staging",
      SMTP_PASSWORD: "mock smtp pass with spaces",
      TLS_KEY: "-----BEGIN PRIVATE KEY-----\nTU9DSyBLRVkgTUFURVJJQUwsIE5PVCBBIFJFQUwgS0VZ\nbW9jayBsaW5lIHR3bw==\n-----END PRIVATE KEY-----\n",
    });
    set(client, "paas", "PaaS", "production", "Production env", 0, {});
    // A set with file entries (0.19.0): a certificate and key pair beside a text value. A
    // file's value is its bytes in base64.
    const tls = set(client, "certs", "Certificates", "tls", "TLS certificates", 3, {
      APP_URL: "https://staging.example.com",
      TLS_CERT: Buffer.from("-----BEGIN CERTIFICATE-----\nTU9DSyBDRVJUSUZJQ0FURSwgTk9UIEEgUkVBTCBPTkU=\n-----END CERTIFICATE-----\n").toString("base64"),
      TLS_KEY: Buffer.from([0x30, 0x82, 0x01, 0x00, 0x00, 0xff, 0xfe, 0x0a, ...Buffer.from("mock key material, not a real key")]).toString("base64"),
    });
    this.fileNames.set(tls.set_id, new Map([["TLS_CERT", "cert.pem"], ["TLS_KEY", "key.der"]]));
    set(club, "website", "Website", "deploy", "Deploy secrets", 2, { DEPLOY_TOKEN: "mock-deploy-token", APP_ID: "club-site" });
    const manifestKey = signer(personal, "firmware", "Firmware", "release-key", "Release key", "ed25519", 12);
    const imageKey = signer(personal, "firmware", "Firmware", "image-key", "Image key", "ed25519-sha256", 3);
    const request = (s: VaultSet, id: string, host: string, address: string, reason: string, items: SignItem[], ttl: number, max: number, status = "pending", used = 0): void => {
      this.requests.push({
        path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, title: `${s.org_title} / ${s.service_title} / ${s.set_title}`, org: s.org_id, service: s.service_id, set: s.set_id, revision: 0, service_revision: 1, policy_revision: 1, admission_generation: 1,
        enrollment: id32("enrollment:" + host), host, class: "fleet", scheme: s.scheme!, public_key: Buffer.from(s.public_key!, "base64url").toString("base64"), default_seconds: 3600, soft_cap_seconds: 86400,
        id, grant_id: status === "approved" ? "01MOCKGRANT" + id.slice(-6) : "", address, reason, items, ttl_seconds: ttl, max_signatures: max, deadline: Date.now() + 540_000, not_after: status === "approved" ? Date.now() + 1_260_000 : 0, status, used,
      });
    };
    for (const x of this.sets) if (!this.services.some((v) => v.id === x.service_id)) this.services.push({ id: x.service_id, org_id: x.org_id, slug: x.service_slug, title: x.service_title });
    // Cloudflare items in two organisations, one account shared by both, one item held.
    this.cfItems.seed();
    const host = (name: string, cls: string, address: string, orgs: VaultOrg[]) =>
      this.hosts.push({ row_id: this.hosts.length + 1, enrollment: id32("enrollment:" + name), name, fingerprint: "SHA256:" + b64url(sha256("mock host " + name)), class: cls, address, revoked_at: null, orgs: new Map(orgs.map((o) => [o.id, { active: true, generation: 1 }])) });
    host("build-1", "agent", "192.0.2.14", [personal, client]);
    host("web-1", "agent", "192.0.2.21", [personal]);
    host("laptop", "owner-device", "198.51.100.7", [personal, client, club]);
    const staging = this.sets[0]!, sp = "client-a/paas/staging";
    const past = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
    this.history.set(staging.set_id, [
      { at: past(42), actor: "host:build-1", action: "env_collect_run", object: "grant:01MOCKGRANTENV0001", detail: `${sp} revision=7 enrollment=${id32("enrollment:build-1")}` },
      { at: past(43), actor: "owner", action: "env_approve", object: "env:01MOCKENVREQ0001", detail: `passkey=1 ${sp}` },
      { at: past(44), actor: "host:build-1", action: "env_request", object: "request:01MOCKENVREQ0001", detail: `${sp} mode=run` },
      { at: past(3 * 1440), actor: "owner", action: "vault_reveal", object: "set:" + staging.set_id, detail: `passkey=1 nonce=mock ${sp} revision=7 names=DATABASE_URL` },
      { at: past(5 * 1440), actor: "owner", action: "vault_commit", object: "set:" + staging.set_id, detail: `passkey=1 nonce=mock ${sp} revision=7 operation=merge changes=SMTP_PASSWORD:replace` },
    ]);
    const manifest = Buffer.concat([Buffer.from("S1M1"), Buffer.alloc(12, 1), sha256("mock image"), Buffer.alloc(92, 7)]);
    request(manifestKey, "01MOCKSIGNREQUEST0000A7K2QD", "build-1", "192.0.2.14", "sign the 2026.11 release manifest", [{ name: "manifest.bin", size: manifest.length, sha256: hex(sha256(manifest)), message: manifest.toString("base64") }], 0, 1);
    request(imageKey, "01MOCKSIGNREQUEST0000B3X9TM", "build-1", "192.0.2.14", "nightly image builds", [
      { name: "image-a.bin", size: 342852, sha256: hex(sha256("mock image a")) },
      { name: "image-b.bin", size: 339104, sha256: hex(sha256("mock image b")) },
    ], 1800, 20);
    request(imageKey, "01MOCKSIGNREQUEST0000C5R1WZ", "laptop", "198.51.100.7", "bench images", [{ name: "bench.bin", size: 120044, sha256: hex(sha256("mock bench")) }], 3600, 10, "approved", 4);
    // One host asks to store values, so the card is there to look at (it expires after ten
    // minutes like a real one; `GET /mock/propose` adds another).
    this.exampleProposal();
    // Described items: an application set, a signing key, an SSH target and the Cloudflare
    // item, and a description a host proposes (`GET /mock/describe` adds another).
    const items = this.describeItems();
    const at = (path: string) => items.find((i) => i.path === path)!;
    this.describeWrite(at("personal/firmware/release-key"), { text: "Signs the firmware release manifests.\nThe public half is pinned in the bootloader.", url: "https://example.com/firmware/keys", facts: [{ label: "Used for", value: "release manifests" }] }, { host: "", edited: false });
    this.describeWrite(at("fleet-demo/fleet/web-1"), { text: "The public web server.", url: "", facts: [{ label: "Owner", value: "web team" }] }, { host: "build-1", edited: false });
    this.describeWrite(at("personal/dns-cdn/proxy"), { text: "Production DNS and the Pages site.", url: "https://dash.example.com/", facts: [{ label: "Cloudflare login", value: "ops@example.com" }, { label: "Used for", value: "example.com, example.dev" }] }, { host: "build-1", edited: true });
    this.exampleDescribeProposal();
  }

  catalogue() {
    return {
      owner_id: id32("owner"),
      organisations: this.orgs.map((o) => ({
        id: o.id, slug: o.slug, title: o.title, revision: this.policies.get(o.id)?.revision ?? 1,
        policy: this.policies.get(o.id)?.policy ?? { default_seconds: 3600, soft_cap_seconds: 86400, indefinite: true, standing_default_seconds: 3600, standing_soft_cap_seconds: 86400, standing_indefinite: true },
        rules: [],
        services: this.services.filter((v) => v.org_id === o.id).map((v) => ({
          id: v.id, slug: v.slug, title: v.title, revision: 1, provider: "application",
          sets: this.sets.filter((s) => s.service_id === v.id).map((s) => ({ id: s.set_id, slug: s.set_slug, title: s.set_title, revision: s.revision, kind: s.kind, archived: false })),
        })),
        hosts: this.hosts.filter((x) => !x.revoked_at).map((x) => ({ row_id: x.row_id, enrollment: x.enrollment, name: x.name, fingerprint: x.fingerprint, class: x.class, active: x.orgs.get(o.id)?.active ?? false, generation: x.orgs.get(o.id)?.generation ?? 0 })),
        auto_access: [],
      })),
    };
  }
  /** An approved enrolment becomes a host that no organisation has admitted. */
  enrolled(enrollment: string, name: string, cls: string, address: string): void {
    this.hosts.push({ row_id: this.hosts.length + 1, enrollment, name, fingerprint: "SHA256:" + b64url(sha256("mock host " + name)), class: cls, address, revoked_at: null, orgs: new Map() });
  }
  hostList() {
    const day = 86_400_000;
    return this.hosts.map((x, i) => ({ id: x.enrollment, name: x.name, address: x.address, class: x.class, enrolled_at: new Date(Date.now() - (20 + i) * day).toISOString(), not_before: new Date(Date.now() - (20 + i) * day).toISOString(), not_after: new Date(Date.now() + 70 * day).toISOString(), last_request_at: i < 2 ? new Date(Date.now() - (i + 1) * 2_520_000).toISOString() : null, revoked_at: x.revoked_at }));
  }
  private note(set: string, action: string, detail: string): void {
    const rows = this.history.get(set) ?? [];
    rows.unshift({ at: new Date().toISOString(), actor: "owner", action, object: "set:" + set, detail: "passkey=1 nonce=mock " + detail });
    this.history.set(set, rows);
    this.deps.audit(action, "set:" + set, detail);
  }

  /** An enrolment approval's admission (decision 261210-160000-01): exactly the org_host admit
   * change without the host, as the catalogue gives it now (planString's spelling). */
  checkJoinAdmit(plan: string, fail: (status: number, code: string, message: string) => never): string {
    let c: { organisation?: { id?: string }; host?: unknown };
    try {
      c = JSON.parse(plan);
    } catch {
      return fail(400, "bad_request", "invalid admission");
    }
    if (c.host !== undefined) return fail(400, "bad_request", "invalid admission");
    const cat = this.catalogue();
    const o = cat.organisations.find((x) => x.id === c.organisation?.id);
    const want = o
      ? JSON.stringify({ owner_id: cat.owner_id, organisation: { id: o.id, slug: o.slug, title: o.title, revision: o.revision }, result_revision: 1, auto_access: o.auto_access ?? [], admitted_services: o.services ?? [] }).replace(/[<>&\u2028\u2029]/g, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"))
      : "";
    if (!o || want !== plan) return fail(409, "conflict", "the organisation changed since this was prepared; review it again");
    return o.id;
  }

  /** The admission that rides on an approved enrolment: the host was just created. */
  joinAdmit(enrollment: string, plan: string): void {
    const org = this.checkJoinAdmit(plan, (st, code, m) => this.deps.fail(st, code, m));
    const hst = this.hosts.find((x) => x.enrollment === enrollment);
    if (!hst) return this.deps.fail(409, "conflict", "the catalogue does not list the new host");
    hst.orgs.set(org, { active: true, generation: 1 });
    this.deps.audit("org_host_admit", `org_host:${enrollment}`, "with_enrollment=1 change=" + plan);
  }

  /** One catalogue change (create an organisation, service or empty set; admit or remove a
   * host): the plan the page proposed must be exactly what the current rows give. */
  private change(object: string, action: string, id: string, planText: unknown, apply: boolean): void {
    const fail = this.deps.fail, bad = () => fail(409, "conflict", "catalogue or admission changed; reload and review again");
    if (typeof planText !== "string") return fail(400, "bad_request", "invalid catalogue proposal");
    const c = JSON.parse(planText) as { old_policy?: Record<string, unknown>; new_policy?: Record<string, unknown>; result_revision?: number; organisation: { id: string; slug: string; title: string; revision: number }; service?: { id: string; slug: string; title: string; revision: number }; set?: { id: string; slug: string; title: string; revision: number }; host?: { enrollment: string } };
    const fresh = (n: { id: string; slug: string; title: string; revision: number } | undefined, taken: { id: string; slug: string }[]) => !!n && n.id === id && /^[0-9a-f]{32}$/.test(n.id) && /^[a-z0-9][a-z0-9-]{0,62}$/.test(n.slug) && /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(n.title) && !taken.some((t) => t.id === n.id || t.slug === n.slug);
    const cat = this.catalogue();
    const org = cat.organisations.find((o) => o.id === c.organisation?.id);
    if (object === "organisation" && action === "create") {
      if (!fresh(c.organisation, this.orgs)) bad();
      if (apply) {
        this.orgs.push({ id: c.organisation.id, slug: c.organisation.slug, title: c.organisation.title, allow_reveal: true });
        this.buckets?.scopes.push({ scope: c.organisation.id, title: c.organisation.title, has_key: false });
      }
      return;
    }
    if (!org) return bad();
    const service = org.services.find((v) => v.id === c.service?.id);
    if (object === "service" && action === "create") {
      if (!fresh(c.service, org.services)) bad();
      if (apply) this.services.push({ id: c.service!.id, org_id: org.id, slug: c.service!.slug, title: c.service!.title });
    } else if (object === "credential_set" && action === "create") {
      if (!service || !fresh(c.set, service.sets.map((x) => ({ id: x.id, slug: x.slug })))) bad();
      if (apply) {
        this.sets.push({ org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service!.id, service_slug: service!.slug, service_title: service!.title, set_id: c.set!.id, set_slug: c.set!.slug, set_title: c.set!.title, kind: "env-set", revision: 0, names: [], allow_reveal: true, signatures: 0 });
        this.values.set(c.set!.id, new Map());
      }
    } else if (object === "org_host" && (action === "admit" || action === "remove")) {
      const hst = this.hosts.find((x) => x.enrollment === id && x.enrollment === c.host?.enrollment);
      const cur = hst?.orgs.get(org.id) ?? { active: false, generation: 0 };
      if (!hst || cur.active !== (action === "remove")) return bad();
      if (apply) hst.orgs.set(org.id, { active: action === "admit", generation: cur.generation + 1 });
    } else if (object === "org_policy" && action === "replace") {
      // The whole policy is replaced; the plan names the old one exactly.
      if (id !== org.id || !c.new_policy || JSON.stringify(c.old_policy) !== JSON.stringify(org.policy) || c.organisation.revision !== org.revision || c.result_revision !== org.revision + 1) return bad();
      for (const k of ["discovery", "deny_get"]) if (Object.hasOwn(c.new_policy, k) && c.new_policy[k] !== true) return bad(); // omitted while off
      if (apply) {
        this.policies.set(org.id, { policy: c.new_policy, revision: org.revision + 1 });
        // As on the broker: a policy replacement ends the organisation's pending work and rules.
        this.standing = this.standing.filter((x) => x.org !== org.id);
        for (const r of this.releases) if (r.org === org.id && (r.status === "pending" || r.status === "approved")) r.status = r.status === "pending" ? "expired" : "revoked";
      }
    } else return fail(400, "bad_request", "unsupported catalogue change in the mock");
    if (apply) this.deps.audit(`${object}_${action}`, `${object}:${id}`, "change=" + planText);
  }

  /** Moves a live item to the bin (the Vault's delete, and an approved deletion request):
   * everything that could still use it ends. */
  bin(s: VaultSet, extra = "") {
    const path = `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
    const ended = { grants: 0, standing: 0, releases: 0, pending: 0 };
    for (const r of this.requests) {
      if (r.set !== s.set_id || (r.status !== "pending" && r.status !== "approved")) continue;
      if (r.status === "pending") ended.pending++;
      else ended.grants++;
      r.status = r.status === "pending" ? "expired" : "revoked";
    }
    for (const r of this.releases) {
      if (r.set !== s.set_id || (r.status !== "pending" && r.status !== "approved")) continue;
      if (r.status === "pending") ended.pending++;
      else ended.releases++;
      r.status = r.status === "pending" ? "expired" : "revoked";
    }
    // As the store's trigger item_del_end_set: waiting deletion requests about it end (the
    // approved one, if any, is marked deleted before this).
    for (const x of this.dels.requests) if (x.set_id === s.set_id && x.status === "pending") x.status = "expired";
    ended.standing = this.standing.filter((x) => x.set === s.set_id).length;
    this.standing = this.standing.filter((x) => x.set !== s.set_id);
    this.sets = this.sets.filter((x) => x !== s);
    const now = Date.now();
    const digest = hex(sha256(`mock-bin:${s.set_id}:${s.revision}:${s.fingerprint ?? ""}:${s.names.join(",")}`));
    this.deleted.push({ ...this.target(s), names: [...s.names], deleted_at: now, purge_at: now + BIN_SECONDS * 1000, deleted_by: "Mock passkey", digest, ...(s.scheme ? { scheme: s.scheme } : {}), ...(s.fingerprint ? { fingerprint: s.fingerprint } : {}), ...(s.authorized_key ? { authorized_key: s.authorized_key } : {}), path_taken: false, set: s });
    this.note(s.set_id, "vault_delete", `${path} kind=${s.kind} revision=${s.revision} digest=${digest} ended grants=${ended.grants} standing=${ended.standing} releases=${ended.releases} pending=${ended.pending}${extra ? " " + extra : ""}`);
    return { ok: true as const, purge_at: now + BIN_SECONDS * 1000, ended };
  }

  private state() {
    this.sweepBin();
    return {
      schemes: SCHEMES,
      ssh_key_types: SSH_TYPES,
      bin_seconds: BIN_SECONDS,
      organisations: this.orgs,
      sets: this.sets.map((s) => {
        const files = this.fileViews(s.set_id);
        return { ...s, allow_reveal: this.orgs.find((o) => o.id === s.org_id)!.allow_reveal, standing_cap_seconds: s.kind === "signer" || s.kind === "ssh-key" ? (this.caps.get(s.set_id) ?? 0) : s.kind === "github" ? s.bounds!.standing_cap_seconds : s.kind === "forgejo" ? s.forgejo!.bounds.standing_cap_seconds : s.kind === "linear" ? s.linear!.bounds.standing_cap_seconds : this.cap(s.set_id), ...(files.length ? { files } : {}) };
      }),
      deleted: this.deleted.map((d) => this.binnedView(d)),
      requests: this.requests.filter((r) => r.status === "pending" || r.status === "approved"),
      github: this.github.filter((r) => (r.status === "pending" && r.expires_at > Date.now()) || (r.status === "approved" && (r.until ?? 0) > Date.now())),
      capabilities: CAPABILITIES,
      ...this.fj.state(),
      ...this.lin.state(),
      ...this.dels.state(),
      descriptions: this.describeItems(),
      describe_proposals: this.pendingDescribe().sort((a, b) => (a.id < b.id ? 1 : -1)),
      tags: Object.fromEntries([...this.tags].filter(([, t]) => t.length > 0)),
      // The broker's defaults of [ttl] rule_max_hours and signing_rule_per_hour (0.24.0).
      rule_max_seconds: MOCK_RULE_MAX,
      signing_rule_per_hour: MOCK_SIGNING_PER_HOUR,
      ssh_standing: this.keyRules.filter((x) => x.expires_at > Date.now()),
    };
  }

  // ---- project tags (decision 261215-160000-01): session only, they grant nothing ----
  tags = new Map<string, string[]>();
  private tag(body: Record<string, unknown>) {
    const fail = this.deps.fail;
    const set = this.sets.find((s) => s.set_id === body.set_id) ?? fail(404, "not_found", "not found");
    const add = typeof body.add === "string" ? body.add : "", remove = typeof body.remove === "string" ? body.remove : "";
    if (!add === !remove) fail(400, "bad_request", "add or remove one tag");
    const tag = add || remove;
    if (!/^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/.test(tag)) fail(400, "bad_request", "invalid project tag");
    const now = this.tags.get(set.set_id) ?? [];
    if (add) {
      if (now.includes(tag) || now.length >= 16) fail(409, "conflict", "the item has this tag already, or 16 tags");
      this.tags.set(set.set_id, [...now, tag].sort());
    } else {
      if (!now.includes(tag)) fail(409, "conflict", "the item has no such tag");
      this.tags.set(set.set_id, now.filter((t) => t !== tag));
    }
    return { set_id: set.set_id, tags: this.tags.get(set.set_id)! };
  }
  private target(s: VaultSet) {
    return { org_id: s.org_id, org_slug: s.org_slug, org_title: s.org_title, service_id: s.service_id, service_slug: s.service_slug, service_title: s.service_title, set_id: s.set_id, set_slug: s.set_slug, set_title: s.set_title, kind: s.kind, revision: s.revision };
  }
  async open(a: Attempt, purpose: string, attempt: string, set: string): Promise<Buffer> {
    try {
      const recipientKey = await suite.kem.importKey("raw", ab(a.priv), false);
      const ctx = await suite.createRecipientContext({ recipientKey, enc: ab(a.enc!), info: ab(tuple("hpke-vault", Buffer.from(this.installation, "base64url"), utf8(purpose))) });
      return Buffer.from(await ctx.open(ab(a.ct!), ab(tuple("hpke-vault-aad", Buffer.from(attempt, "base64url"), Buffer.from(this.epoch, "base64url"), utf8(set)))));
    } catch {
      return this.deps.fail(400, "bad_request", "the sealed packet could not be opened; start again");
    }
  }
  live(session: string | undefined, id: unknown): Attempt {
    const a = typeof id === "string" ? this.attempts.get(id) : undefined;
    if (!a || a.session !== session || a.expires < Date.now()) return this.deps.fail(409, "conflict", "upload attempt expired or already used; start again");
    return a;
  }
  submit(session: string | undefined, c: Record<string, unknown>, purpose: "edit" | "signer-import" | "github-pat" | "forgejo-token" | "linear-key" | "cf-proxy", target: string): Attempt {
    const a = this.live(session, c.attempt_id);
    if (a.purpose) this.deps.fail(409, "conflict", "upload attempt already used; start again");
    if (typeof c.enc !== "string" || typeof c.ciphertext !== "string") this.deps.fail(400, "bad_request", "invalid sealed packet");
    Object.assign(a, { purpose, target, enc: Buffer.from(c.enc as string, "base64url"), ct: Buffer.from(c.ciphertext as string, "base64url"), commitment: c.commitment, scheme: c.scheme });
    return a;
  }

  /** Validates a choice against current data and returns the metadata that gets signed. */
  private async review(session: string | undefined, c: Record<string, unknown>, begin: boolean): Promise<{ meta: Record<string, unknown>; facts: Record<string, unknown> }> {
    const fail = this.deps.fail;
    const facts: Record<string, unknown> = {};
    const setOf = (id: unknown) => this.sets.find((s) => s.set_id === id) ?? fail(404, "not_found", "not found");
    switch (c.action) {
      case "policy": {
        const o = this.orgs.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
        if (typeof c.allow_reveal !== "boolean" || c.allow_reveal === o.allow_reveal) fail(409, "conflict", "policy already has that value; reload");
        return { meta: { org_id: o.id, org_slug: o.slug, org_title: o.title, old_allow_reveal: o.allow_reveal, allow_reveal: c.allow_reveal }, facts };
      }
      case "commit": {
        const s = setOf(c.id);
        if (s.kind !== "env-set" && s.kind !== "secret") fail(400, "bad_request", "not an env set");
        const a = begin ? this.submit(session, c, "edit", s.set_id) : this.live(session, c.attempt_id);
        if (a.purpose !== "edit" || a.target !== s.set_id) fail(409, "conflict", "upload attempt expired; start again");
        const edit = JSON.parse((await this.open(a, "edit", c.attempt_id as string, s.set_id)).toString("utf8")) as Edit & { salt: string };
        this.lastEditPacket = JSON.parse(JSON.stringify(edit));
        if (edit.operation !== "merge" && edit.operation !== "import") fail(400, "bad_request", "invalid form edit");
        let entries: Entry[] = [];
        try {
          entries = ((edit.entries ?? []) as unknown[]).map(entryFromWire);
        } catch (err) {
          fail(400, "bad_request", (err as Error).message);
        }
        const e = { operation: edit.operation, entries, remove: edit.remove ?? [], salt: new Uint8Array(Buffer.from(edit.salt, "base64")) };
        let commitment = "", changes = "";
        try {
          commitment = await editCommitment(e, { org: s.org_id, service: s.service_id, set: s.set_id, revision: s.revision });
          changes = editChanges(e, s.names);
        } catch (err) {
          fail(400, "bad_request", (err as Error).message);
        }
        if (commitment !== a.commitment) fail(400, "bad_request", "invalid edit commitment");
        for (const x of e.entries) if (blockReason(x.name)) fail(400, "bad_request", `${x.name} is blocked (${blockReason(x.name)}): rename it or drop it`);
        if (s.kind === "secret") {
          const after = new Set(e.operation === "import" ? [] : s.names);
          for (const x of e.entries) after.add(x.name);
          for (const n of e.remove) after.delete(n);
          if (after.size !== 1) fail(400, "bad_request", "a secret holds exactly one value: replace it, or keep several values in an env set");
        }
        facts.attempt_id = c.attempt_id;
        facts.edit = e; // mock-internal, removed before the response
        return { meta: { ...this.target(s), attempt_id: c.attempt_id, operation: e.operation, changes, commitment, result_revision: s.revision + 1, recipient: a.recipient ?? "" }, facts };
      }
      case "rename": {
        const s = setOf(c.id);
        if (s.kind !== "env-set" && s.kind !== "secret") fail(400, "bad_request", "not an env set");
        const rename = (c.rename as [string, string][] | undefined) ?? [];
        let names: string[] = [];
        try {
          names = renameStored(s.names, rename);
        } catch (e) {
          fail(400, "bad_request", (e as Error).message);
        }
        return { meta: { ...this.target(s), rename, names, result_revision: s.revision + 1 }, facts };
      }
      case "reveal": {
        const s = setOf(c.id);
        const o = this.orgs.find((x) => x.id === s.org_id)!;
        if (s.kind !== "env-set" && s.kind !== "secret") fail(403, "forbidden", "a signer key is never revealed");
        if (!o.allow_reveal) fail(403, "forbidden", "this organisation does not allow reveal");
        const names = c.names as string[];
        if (!Array.isArray(names) || !names.length || names.some((n, i) => !s.names.includes(n) || (i > 0 && names[i - 1]! >= n))) fail(400, "bad_request", "name the keys to reveal, sorted, each once");
        const pub = typeof c.recipient === "string" ? Buffer.from(c.recipient, "base64url") : Buffer.alloc(0);
        if (pub.length !== 65 || pub[0] !== 4) fail(400, "bad_request", "invalid reveal recipient");
        return { meta: { ...this.target(s), names, recipient: c.recipient }, facts };
      }
      case "signer-create": {
        const svc = this.services.find((v) => v.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.orgs.find((o) => o.id === svc.org_id)!;
        const parent = { org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title };
        const scheme = SCHEMES.find((x) => x.id === c.scheme);
        if (!scheme || typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(c.set_slug) || typeof c.set_title !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(c.set_title)) return fail(400, "bad_request", "invalid signer set");
        if (this.sets.some((s) => s.set_id === c.id || (s.service_id === parent.service_id && s.set_slug === c.set_slug))) fail(409, "conflict", "a set with that name or ID exists; reload");
        let attempt = c.attempt_id as string | undefined;
        let pub: Buffer;
        let recipient = "";
        if (c.source === "generate" && begin) {
          attempt = b64url(randomBytes(32));
          pub = keyFor(scheme.id);
          this.attempts.set(attempt, { session, priv: Buffer.alloc(0), expires: Date.now() + 300_000, purpose: "signer-generate", target: c.id, scheme: scheme.id, pub });
        } else if (c.source === "generate") {
          const a = this.live(session, attempt);
          if (a.purpose !== "signer-generate" || a.target !== c.id || a.scheme !== scheme.id) fail(409, "conflict", "generated key expired; start again");
          pub = a.pub!;
        } else if (c.source === "import") {
          const a = begin ? this.submit(session, c, "signer-import", c.id) : this.live(session, attempt);
          if (a.purpose !== "signer-import" || a.target !== c.id || a.scheme !== scheme.id) fail(409, "conflict", "upload attempt expired; start again");
          recipient = a.recipient ?? "";
          const packet = JSON.parse((await this.open(a, "signer-import", attempt!, c.id)).toString("utf8")) as { private_key?: string };
          try {
            pub = keyFor(scheme.id, String(packet.private_key ?? ""));
          } catch {
            return fail(400, "bad_request", `not an unencrypted ${scheme.key} private key (hex seed, PKCS#8, SEC1 or OpenSSH PEM)`);
          }
        } else return fail(400, "bad_request", "choose generate or import");
        this.oneFamily(pub, false, scheme.id);
        Object.assign(facts, { attempt_id: attempt, public_key: b64url(pub), fingerprint: hex(sha256(pub)), public_hex: hex(pub), public_pem: spki(pub) });
        return {
          meta: { org_id: parent.org_id, org_slug: parent.org_slug, org_title: parent.org_title, service_id: parent.service_id, service_slug: parent.service_slug, service_title: parent.service_title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "signer", revision: 0, scheme: scheme.id, source: c.source, attempt_id: attempt, public_key: b64url(pub), fingerprint: hex(sha256(pub)), result_revision: 0, recipient },
          facts,
        };
      }
      case "ssh-key-create": {
        const svc = this.services.find((v) => v.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.orgs.find((o) => o.id === svc.org_id)!;
        const type = SSH_TYPES.find((x) => x.id === c.scheme);
        if (!type || typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(c.set_slug) || typeof c.set_title !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(c.set_title) || typeof c.comment !== "string" || sshCommentProblem(c.comment) || typeof c.handout !== "boolean") return fail(400, "bad_request", "invalid SSH key");
        if (this.sets.some((s) => s.set_id === c.id || (s.service_id === svc.id && s.set_slug === c.set_slug)) || this.deleted.some((d) => d.set_id === c.id)) fail(409, "conflict", "a set with that name or ID exists; reload");
        let attempt = c.attempt_id as string | undefined;
        let pub: Buffer;
        let recipient = "";
        if (c.source === "generate" && begin) {
          if (c.attempt_id || c.enc || c.ciphertext) fail(400, "bad_request", "unexpected upload");
          attempt = b64url(randomBytes(32));
          pub = rawPublic(type.id === "ssh-ed25519" ? generateKeyPairSync("ed25519").publicKey : generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
          this.attempts.set(attempt, { session, priv: Buffer.alloc(0), expires: Date.now() + 300_000, purpose: "ssh-generate", target: c.id, scheme: type.id, pub });
        } else if (c.source === "generate") {
          const a = this.live(session, attempt);
          if (a.purpose !== "ssh-generate" || a.target !== c.id || a.scheme !== type.id) fail(409, "conflict", "generated key expired; start again");
          pub = a.pub!;
        } else if (c.source === "import") {
          const a = begin ? this.submit(session, c, "signer-import", c.id) : this.live(session, attempt);
          if (a.purpose !== "signer-import" || a.target !== c.id || a.scheme !== type.id) fail(409, "conflict", "upload attempt expired; start again");
          recipient = a.recipient ?? "";
          const packet = JSON.parse((await this.open(a, "signer-import", attempt!, c.id)).toString("utf8")) as { private_key?: string };
          // As the broker's ParsePrivate: an OpenSSH file, or a hex seed, PKCS#8 or SEC1 PEM.
          const text = String(packet.private_key ?? "");
          try {
            pub = text.includes("BEGIN OPENSSH PRIVATE KEY") ? opensshPublic(type.id, text) : keyFor(type.id === "ssh-ed25519" ? "ed25519" : "ecdsa-p256-sha256", text);
          } catch {
            return fail(400, "bad_request", `not an unencrypted ${type.title} private key (hex seed, PKCS#8, SEC1 or OpenSSH PEM)`);
          }
        } else return fail(400, "bad_request", "choose generate or import");
        this.oneFamily(pub, true, type.id);
        const line = sshPub(type.id, pub, c.comment);
        Object.assign(facts, { attempt_id: attempt, public_key: b64url(pub), ...line });
        return {
          meta: { org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "ssh-key", revision: 0, scheme: type.id, source: c.source, attempt_id: attempt, recipient, public_key: b64url(pub), ...line, comment: c.comment, handout: c.handout, result_revision: 0 },
          facts,
        };
      }
      case "ssh-key-handout": {
        const s = setOf(c.id);
        if (s.kind !== "ssh-key") fail(400, "bad_request", "not an SSH key");
        if (typeof c.handout !== "boolean" || c.handout === (s.handout ?? false)) fail(409, "conflict", "the setting already has that value; reload");
        return { meta: { ...this.target(s), fingerprint: s.fingerprint, old_handout: s.handout ?? false, handout: c.handout }, facts };
      }
      case "delete": {
        const s = setOf(c.id);
        if (c.revision !== s.revision) fail(409, "conflict", "the item changed; reload");
        return { meta: { ...this.target(s), path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, fingerprint: s.kind === "signer" || s.kind === "ssh-key" ? s.fingerprint : "", bin_seconds: BIN_SECONDS }, facts };
      }
      case "restore":
      case "purge": {
        // Like the broker: a restore asked for after the deadline, before the sweep, is 409.
        if (c.action === "restore" && this.deleted.some((x) => x.set_id === c.id && x.purge_at <= Date.now())) fail(409, "conflict", "the seven days are over: this item is being purged");
        this.sweepBin();
        const d = this.deleted.find((x) => x.set_id === c.id) ?? fail(404, "not_found", "not found");
        const path = `${d.org_slug}/${d.service_slug}/${d.set_slug}`;
        if (c.action === "restore" && this.binnedView(d).path_taken) fail(409, "conflict", `a live item has the path ${path} now: delete or purge one of them`);
        return { meta: { ...this.target(d.set), path, deleted_at: d.deleted_at, ...(c.action === "purge" ? { digest: d.digest } : {}) }, facts };
      }
      case "secret-create": {
        const svc = this.services.find((v) => v.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.orgs.find((o) => o.id === svc.org_id)!;
        if (typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(c.set_slug) || typeof c.set_title !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(c.set_title) || typeof c.note !== "string" || typeof c.url !== "string" || (c.url !== "" && !/^https?:\/\/[^\s"<>`\\]+$/.test(c.url))) return fail(400, "bad_request", "invalid secret");
        if (this.sets.some((s) => s.set_id === c.id || (s.service_id === svc.id && s.set_slug === c.set_slug))) fail(409, "conflict", "a set with that name or ID exists; reload");
        const a = begin ? this.submit(session, c, "edit", c.id) : this.live(session, c.attempt_id);
        if (a.purpose !== "edit" || a.target !== c.id) fail(409, "conflict", "upload attempt expired; start again");
        const edit = JSON.parse((await this.open(a, "edit", c.attempt_id as string, c.id)).toString("utf8")) as Edit & { salt: string };
        const e = { operation: edit.operation, entries: edit.entries ?? [], remove: edit.remove ?? [], salt: new Uint8Array(Buffer.from(edit.salt, "base64")) };
        if (e.operation !== "import" || e.entries.length !== 1 || e.remove.length || isFile(e.entries[0]!)) fail(400, "bad_request", "a secret is one name and one value");
        let commitment = "";
        try {
          commitment = await editCommitment(e, { org: po.id, service: svc.id, set: c.id, revision: 0 });
        } catch (err) {
          fail(400, "bad_request", (err as Error).message);
        }
        if (commitment !== a.commitment) fail(400, "bad_request", "invalid edit commitment");
        if (blockReason(e.entries[0]!.name)) fail(400, "bad_request", `${e.entries[0]!.name} is blocked: rename it or drop it`);
        facts.attempt_id = c.attempt_id;
        facts.edit = e; // mock-internal, removed before the response
        return { meta: { org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "secret", revision: 0, attempt_id: c.attempt_id, env_name: e.entries[0]!.name, note: c.note, url: c.url, commitment, result_revision: 1, recipient: a.recipient ?? "" }, facts };
      }
      case "secret-convert": {
        const s = setOf(c.id);
        if (s.kind !== "env-set" || s.names.length !== 1) fail(409, "conflict", "only an env set with exactly one key becomes a secret; reload");
        if (typeof c.note !== "string" || typeof c.url !== "string") fail(400, "bad_request", "invalid secret");
        return { meta: { ...this.target(s), env_name: s.names[0], note: c.note, url: c.url }, facts };
      }
      case "describe": {
        const it = this.describeItems().find((i) => i.set_id === c.id) ?? fail(404, "not_found", "not found");
        const old = normal(it.description), oldRev = it.description?.revision ?? 0;
        if (c.description_revision !== oldRev) fail(409, "conflict", "the description changed since you opened it; reload");
        const next = normal({ text: c.text as string, url: c.url as string, facts: c.facts as Description["facts"] });
        const prob = descriptionProblem(next);
        if (prob) fail(400, "bad_request", prob);
        if (sameDescription(old, next)) fail(400, "bad_request", "the description is unchanged");
        return { meta: describeMetadataObject({ action: "describe", target: it, path: it.path, old, old_revision: oldRev, new: next }), facts };
      }
      case "describe-accept":
      case "describe-discard": {
        const p = this.pendingDescribe().find((x) => x.id === c.id) ?? fail(409, "conflict", "decision no longer available");
        const it = this.describeItems().find((i) => i.set_id === p.set_id) ?? fail(409, "conflict", "the item was removed");
        const base = { target: it, path: it.path, old: p.old, old_revision: p.old_revision, proposed: p.proposed, host: p.host, enrollment: p.enrollment, address: p.address };
        if (c.action === "describe-discard") return { meta: describeMetadataObject({ action: "describe-discard", ...base }), facts };
        const next = normal({ text: c.text as string, url: c.url as string, facts: c.facts as Description["facts"] });
        const prob = descriptionProblem(next);
        if (prob) fail(400, "bad_request", prob);
        return { meta: describeMetadataObject({ action: "describe-accept", ...base, new: next }), facts };
      }
      case "standing-cap": {
        const s = setOf(c.id);
        const n = c.standing_cap_seconds;
        // A limit goes up to the broker's ceiling for every kind; a key's is off by default (issue #23).
        const key = s.kind === "signer" || s.kind === "ssh-key";
        const most = MOCK_RULE_MAX;
        const old = key ? (this.caps.get(s.set_id) ?? 0) : this.cap(s.set_id);
        if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0 || n > most || n % 60 !== 0) return fail(400, "bad_request", `the limit is between 0 (off) and ${most / 3600} hours, in whole minutes`);
        if (n === old) fail(409, "conflict", "the limit already has that value; reload");
        return { meta: { ...this.target(s), old_standing_cap_seconds: old, standing_cap_seconds: n }, facts };
      }
      case "ssh-standing-revoke": {
        const st = this.keyRules.find((x) => x.id === c.id && x.expires_at > Date.now()) ?? fail(404, "not_found", "not found");
        const s = setOf(st.set);
        return {
          meta: {
            ...this.target(s), rule_id: st.id, host: st.host, enrollment: st.enrollment, address: st.address, max_ttl_seconds: st.max_ttl_seconds, max_signatures: st.max_signatures, expires_at: st.expires_at,
            ...(st.kind === "sign" ? { signatures_per_hour: st.signatures_per_hour ?? 0 } : {}),
          },
          facts,
        };
      }
      case "sign-approve":
      case "sign-deny":
      case "sign-revoke": {
        const r = this.requests.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
        if ((c.action === "sign-revoke") !== (r.status === "approved") || (c.action !== "sign-revoke" && r.status !== "pending")) fail(409, "conflict", "decision no longer available");
        const s = setOf(r.set);
        const ttl = Number(c.ttl_seconds ?? 0), max = Number(c.max_signatures ?? 0);
        if (c.action === "sign-approve") {
          const single = r.use ? r.use === "ssh-handout" && ttl === 0 && max === 1 : ttl === 0 && max === r.items.length;
          const timed = r.use !== "ssh-handout" && r.ttl_seconds > 0 && ttl >= (r.use ? 60 : 1) && ttl <= r.ttl_seconds && max >= 1 && max <= r.max_signatures;
          if (r.use === "ssh-handout" && !s.handout) fail(409, "conflict", "this key may no longer be handed out; deny the request");
          if (!single && !timed) fail(400, "bad_request", "duration or count exceeds the request");
        } else if (ttl !== 0 || max !== 0) fail(400, "bad_request", "unexpected duration");
        // "Don't ask again" (issue #23): SSH logins, or signing with a signing key, up to the key's limit.
        const standing = Number(c.standing_seconds ?? 0);
        if (standing !== 0) {
          const login = r.use === "ssh-agent" && s.kind === "ssh-key", sign = !r.use && s.kind === "signer";
          if (c.action !== "sign-approve" || (!login && !sign)) fail(400, "bad_request", "never “don't ask again” for this request");
          if ((login && ttl <= 0) || !Number.isSafeInteger(standing) || standing < 60 || standing % 60 !== 0 || standing > (this.caps.get(s.set_id) ?? 0) || standing > MOCK_RULE_MAX) fail(400, "bad_request", "“don't ask again” is off for this key, or longer than its limit");
        }
        return {
          meta: {
            ...this.target(s), request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, scheme: r.scheme, fingerprint: r.use ? sshPub(r.scheme, Buffer.from(r.public_key, "base64"), "x").fingerprint : hex(sha256(Buffer.from(r.public_key, "base64"))),
            items: r.items.map((it) => (it.sha512 ? { name: it.name, size: it.size, sha256: it.sha256, sha512: it.sha512 } : { name: it.name, size: it.size, sha256: it.sha256 })),
            requested_ttl_seconds: r.ttl_seconds, requested_max_signatures: r.max_signatures, ttl_seconds: ttl, max_signatures: max,
            admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision, soft_cap_seconds: r.soft_cap_seconds, beyond_soft_cap: ttl > r.soft_cap_seconds,
            ...(r.use ? { use: r.use } : {}),
            ...(standing > 0 ? { standing_seconds: standing } : {}),
            ...(standing > 0 && !r.use ? { standing_signatures_per_hour: MOCK_SIGNING_PER_HOUR } : {}),
          },
          facts,
        };
      }
      case "github-create": {
        const svc = this.services.find((v) => v.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.orgs.find((o) => o.id === svc.org_id)!;
        if (typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(c.set_slug) || typeof c.set_title !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(c.set_title)) return fail(400, "bad_request", "invalid GitHub item");
        if (this.sets.some((s) => s.set_id === c.id || (s.service_id === svc.id && s.set_slug === c.set_slug))) fail(409, "conflict", "a set with that name or ID exists; reload");
        const { a, check } = await this.ghSealed(session, c.attempt_id, c.id);
        const b = boundsRecord(c.bounds as Bounds);
        const p = boundsProblem(b, workflowCapable(check.main, check.workflow));
        if (p) fail(400, "bad_request", "bounds: " + p);
        return { meta: { org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "github", revision: 0, attempt_id: c.attempt_id, recipient: a.recipient ?? "", login: check.login, user_id: check.user_id, main: check.main, workflow: check.workflow, bounds: b, result_revision: 0 }, facts };
      }
      case "github-replace": {
        const s = setOf(c.id);
        if (s.kind !== "github") fail(400, "bad_request", "not a GitHub item");
        const { a, check } = await this.ghSealed(session, c.attempt_id, s.set_id);
        if (check.user_id !== s.user_id) fail(409, "conflict", "these tokens belong to another GitHub user");
        if (s.bounds!.caps.includes("workflows") && !workflowCapable(check.main, check.workflow)) fail(409, "conflict", "the bounds offer workflows: keep a token with the workflow scope");
        return { meta: { ...this.target(s), attempt_id: c.attempt_id, recipient: a.recipient ?? "", login: check.login, user_id: check.user_id, old_main_digest: s.main!.digest, old_workflow_digest: s.workflow!.digest, main: check.main, workflow: check.workflow, result_revision: s.revision + 1 }, facts };
      }
      case "github-bounds": {
        const s = setOf(c.id);
        if (s.kind !== "github") fail(400, "bad_request", "not a GitHub item");
        if (!c.bounds || typeof c.bounds !== "object") return fail(400, "bad_request", "invalid bounds");
        const b = boundsRecord(c.bounds as Bounds);
        const p = boundsProblem(b, workflowCapable(s.main, s.workflow));
        if (p) fail(400, "bad_request", "bounds: " + p);
        if (canonicalJSON(b) === canonicalJSON(boundsRecord(s.bounds!))) fail(409, "conflict", "the bounds already have these values; reload");
        return { meta: { ...this.target(s), login: s.login, old_bounds: boundsRecord(s.bounds!), bounds: b, result_revision: s.revision + 1 }, facts };
      }
      case "github-approve":
      case "github-deny":
      case "github-revoke":
      case "github-standing-revoke":
        return { meta: this.ghRecord(c), facts };
      case "forgejo-create":
      case "forgejo-token":
      case "forgejo-bounds":
      case "forgejo-approve":
      case "forgejo-deny":
      case "forgejo-revoke":
      case "forgejo-standing-revoke":
      case "forgejo-issue-approve":
      case "forgejo-issue-deny":
        return { meta: this.fj.review(session, c), facts };
      case "linear-create":
      case "linear-key":
      case "linear-bounds":
      case "linear-approve":
      case "linear-deny":
      case "linear-revoke":
      case "linear-standing-revoke":
        return { meta: this.lin.review(session, c), facts };
      case "item-delete-approve":
      case "item-delete-deny":
        return { meta: this.dels.review(c), facts };
    }
    return fail(400, "bad_request", "unknown vault action");
  }

  // ---- Cloudflare from the web ----

  private cfView() {
    const c = this.cf;
    const sealed = !!this.buckets?.enabled;
    return {
      available: sealed,
      reason: sealed ? undefined : "Cloudflare from the web needs a sealed broker (its token is kept in a sealed bucket); this broker reads [cloudflare] from its configuration file (docs/CLOUDFLARE.md §8)",
      mode: c.mode,
      organisation: "personal",
      path: "personal/dns-cdn/proxy",
      set_id: CF_SET,
      pinned_sha256: c.pinned,
      review_waiting: false,
      restart_required: false,
      config: c.mode === "off" ? null : c.config,
      token: c.mode === "off" ? null : c.token ? { ...c.token, revision: c.revision, known: true } : { kind: "", token_id: "", digest: "", status: "", not_before: "", expires_on: "", account_id: "", checked_at: 0, revision: 0, known: false },
      bucket_open: false,
      warnings: c.config && !c.config.protected_access_hostnames.length ? ["cloudflare.protected_access_hostnames is empty"] : [],
      scopes: CF_SCOPES,
      token_revision: c.revision,
      rollback: c.rollback,
    };
  }
  private cfDiscovery(account: string, conf: CFWebConfig | null): CFDiscovery {
    const ok = (key: string, title: string, scopes: string[]) => ({ key, title, ok: true, status: 200, scopes });
    const ds = {
      zones: [{ name: "example.com", id: "a".repeat(32) }, { name: "example.org", id: "b".repeat(32) }],
      tunnels: [{ name: "Home Tunnel", id: "11111111-2222-3333-4444-555555555555" }],
      d1_databases: [{ name: "app-db", id: "99999999-8888-7777-6666-555555555555" }],
    };
    return {
      account_id: account,
      ...ds,
      ...cfCompare(account, ds, conf),
      scripts: ["hello"],
      pages_projects: ["site"],
      r2_buckets: ["assets"],
      kv_namespaces: [],
      probes: [ok("zones", "Zone: Zone Read", ["cf.read"]), ok("dns", "Zone: DNS", ["cf.dns.edit"]), ok("tunnels", "Account: Cloudflare Tunnel", ["cf.tunnel.config"]), { key: "kv", title: "Account: Workers KV Storage (optional)", ok: false, status: 403, scopes: [] }],
      notes: [],
    };
  }
  /** What the broker's cfDerive and textFields do, for the mock's simpler state. */
  private cfDerive(session: string | undefined, b: Record<string, unknown>) {
    const fail = this.deps.fail, c = this.cf;
    const action = String(b.action);
    if (!this.buckets?.enabled) fail(404, "not_found", "not found");
    if (c.rollback && action !== "confirm" && action !== "lookup") fail(409, "conflict", "Cloudflare is held: confirm its configuration first");
    if (Number(b.token_revision ?? 0) !== c.revision) fail(409, "conflict", "the Cloudflare token changed since this page loaded it: reload and try again");
    if (b.pinned_sha256 && b.pinned_sha256 !== c.pinned) fail(409, "conflict", "the configuration pin moved since this page loaded it: reload and try again");
    let pasted: Attempt | undefined;
    if (action === "setup" || action === "token-replace") {
      pasted = this.live(session, b.attempt_id);
      if (pasted.purpose !== "cf-proxy" || !pasted.cfCheck) fail(409, "conflict", "the token check expired; paste the token again");
      if (!pasted.cfCheck!.accounts.some((a) => a.id === b.account_id)) fail(400, "bad_request", "the token does not reach that account");
      const ack = [...((b.acknowledged as string[]) ?? [])].sort();
      if (ack.join() !== [...pasted.cfCheck!.dangerous].sort().join()) fail(400, "bad_request", "acknowledge exactly what the check found the token can do and should not");
    }
    const cfg = b.config ? normalConfig(b.config as CFWebConfig) : null;
    if (b.config && canonicalJSON(cfg) !== canonicalJSON(b.config)) fail(400, "bad_request", "send the configuration in the form the preview returned");
    let repin = false, ends = "";
    const old = c.mode === "off" ? null : c.config;
    let next: CFWebConfig | null = old;
    switch (action) {
      case "setup":
        if (c.mode !== "off") fail(409, "conflict", "Cloudflare is already set up on this broker");
        if (!cfg || cfg.account_id !== b.account_id) fail(400, "bad_request", "the configuration's account is not the one chosen for the token");
        (repin = true), (ends = ENDS_NOTHING), (next = cfg);
        break;
      case "configure":
        if (c.mode !== "web") fail(409, "conflict", c.mode === "file" ? "this broker's Cloudflare configuration is set in its configuration file" : "Cloudflare is not set up");
        if (!cfg) fail(400, "bad_request", "the configuration is missing");
        if (canonicalJSON(cfg) === canonicalJSON(old)) fail(400, "bad_request", "nothing changes");
        (repin = true), (ends = ENDS_ALL), (next = cfg);
        break;
      case "token-replace":
        if (c.mode === "off") fail(409, "conflict", "Cloudflare is not set up: set it up instead");
        if (b.account_id !== old!.account_id) fail(400, "bad_request", "another account: remove Cloudflare and set it up again");
        ends = ENDS_NO_CHANGE;
        break;
      case "remove":
        if (c.mode !== "web") fail(409, "conflict", "Cloudflare is not set up on this page");
        (repin = true), (ends = ENDS_ALL), (next = null);
        break;
      case "lookup":
        if (c.mode === "off") fail(409, "conflict", "Cloudflare is not set up");
        break;
      case "confirm": {
        const rb = c.rollback ?? fail(409, "conflict", "nothing to confirm");
        const fields = { pinned_sha256: rb.pinned_sha256, repins: rb.repins, anchor_repins: rb.anchor_repins, anchor_sha256: rb.anchor_sha256, reason: rb.reason, config: old ? canonicalJSON(old) : "", ends: ENDS_ALL };
        return { action, repin: false, ends: ENDS_ALL, old, next: old, configSha: "", review: "", fields, id: rb.pinned_sha256, pasted };
      }
      default:
        fail(400, "bad_request", "unknown Cloudflare action");
    }
    const configSha = repin ? sha256(canonicalJSON(next)).toString("hex") : "";
    const review = repin ? canonicalJSON({ pinned_sha256: c.pinned, config_sha256: configSha, sections: [{ section: "cloudflare", old: old ? canonicalJSON(old) : "", new: next ? canonicalJSON(next) : "" }] }) : "";
    const fields: Record<string, unknown> = {};
    let rev = c.revision;
    if (pasted) {
      const ch = pasted.cfCheck!;
      const acct = ch.accounts.find((a) => a.id === b.account_id)!;
      Object.assign(fields, { attempt_id: b.attempt_id, recipient: pasted.recipient, token: canonicalJSON({ digest: ch.digest, expires_on: ch.expires_on, kind: ch.kind, not_before: ch.not_before, status: ch.status, token_id: ch.token_id }), account: canonicalJSON({ id: acct.id, name: acct.name }), acknowledged: [...ch.dangerous].sort() });
      rev++;
    }
    if (action === "token-replace" || action === "remove") fields.old_token = canonicalJSON({ digest: c.token?.digest ?? "", token_id: c.token?.token_id ?? "" });
    if (action === "lookup") fields.account_id = b.account_id;
    if (action !== "configure" && action !== "remove") fields.token_revision = rev;
    if (action !== "lookup") fields.ends = ends;
    const id = repin ? configSha : CF_SET;
    if (repin) Object.assign(fields, { pinned_sha256: c.pinned, config_sha256: configSha, review, old: old ? canonicalJSON(old) : "", new: next ? canonicalJSON(next) : "" });
    return { action, repin, ends, old, next, configSha, review, fields, id, pasted };
  }
  private async cloudflare(req: Request, p: string, body: Record<string, unknown>, session: string | undefined): Promise<unknown> {
    const fail = this.deps.fail, c = this.cf, post = req.method === "POST";
    if (p === "/api/ui/cloudflare/items" || p.startsWith("/api/ui/cloudflare/items/")) return this.cfItems.handle(req, p, body, session);
    if (p === "/api/ui/cloudflare" && !post) return this.cfView();
    if (!this.buckets?.enabled) fail(404, "not_found", "not found");
    if (p === "/api/ui/cloudflare/token/check" && post) {
      const a = this.submit(session, body, "cf-proxy", CF_SET);
      const tok = JSON.parse((await this.open(a, "cf-proxy", body.attempt_id as string, CF_SET)).toString("utf8")).token as string;
      if (!/^cf-[A-Za-z0-9_-]{8,}$/.test(tok)) fail(400, "bad_request", "Cloudflare does not accept this token (it is not a valid user or account API token)");
      const digest = sha256(tok).subarray(0, 8).toString("hex");
      a.cfCheck = { kind: "user", token_id: "tok" + digest.slice(0, 8), digest, status: "active", not_before: "", expires_on: tok.includes("soon") ? new Date(Date.now() + 3 * 86400_000).toISOString().replace(/\.\d+Z$/, "Z") : "", accounts: [{ name: "Example account", id: CF_ACCOUNT }], dangerous: tok.includes("admin") ? ["api-tokens"] : [], warnings: tok.includes("admin") ? ["the token can read API tokens (API Tokens permission): leave API Tokens out of the proxy parent"] : [] };
      return a.cfCheck;
    }
    if (p === "/api/ui/cloudflare/discover" && post) {
      const a = this.live(session, body.attempt_id);
      if (!a.cfCheck?.accounts.some((x) => x.id === body.account_id)) fail(400, "bad_request", "the token does not reach that account");
      return this.cfDiscovery(String(body.account_id), this.cf.mode === "off" ? null : this.cf.config);
    }
    if (p === "/api/ui/cloudflare/preview" && post) {
      if (body.config) body = { ...body, config: normalConfig(body.config as CFWebConfig) };
      const d = this.cfDerive(session, body);
      return { action: d.action, repin: d.repin, pinned_sha256: c.pinned, config_sha256: d.repin ? d.configSha : undefined, old: d.old, new: d.repin ? d.next : d.old, review: d.repin ? d.review : undefined, ends: d.action === "lookup" ? undefined : d.ends, counts: { grants: d.action === "setup" ? 0 : c.grants, standing: 0, requests: 0, windows: 0 }, warnings: [] };
    }
    if (p === "/api/ui/cloudflare/challenge" && post) {
      const d = this.cfDerive(session, body);
      const canonical = { v: 3, object: "cloudflare", action: d.action, id: d.id, installation: this.installation, epoch: this.epoch, issued_at: nowISO(), nonce: b64url(randomBytes(32)), ...d.fields };
      const text = canonicalJSON(canonical);
      const kind = d.repin ? "ssh-ca" : d.action === "lookup" ? "cf-proxy" : "";
      const bucket = kind ? this.buckets!.buckets.find((x) => x.kind === kind) : undefined;
      if (bucket) return this.buckets!.bucketOffer(req, text, { ...canonical, text }, session, { buckets: [{ id: bucket.id, hold: "instant", until: "" }] });
      const ch = this.deps.issue(text, { ...canonical, text }, session);
      return { canonical: text, challenge_id: ch.id, public_key: this.deps.requestOptions(req, ch.challenge) };
    }
    if (p === "/api/ui/cloudflare/finish" && post) {
      const signed = (await this.buckets!.finish(body, session)).canonical;
      if (signed.object !== "cloudflare") fail(409, "conflict", "wrong ceremony");
      const action = String(signed.action);
      const ch: Record<string, unknown> = { action, pinned_sha256: signed.pinned_sha256, attempt_id: signed.attempt_id, account_id: signed.account ? JSON.parse(signed.account as string).id : signed.account_id, acknowledged: signed.acknowledged, config: signed.new ? JSON.parse(signed.new as string) : undefined, token_revision: signed.account ? Number(signed.token_revision) - 1 : action === "lookup" ? signed.token_revision : c.revision };
      const d = this.cfDerive(session, ch);
      const again = canonicalJSON({ v: 3, object: "cloudflare", action, id: d.id, installation: this.installation, epoch: this.epoch, issued_at: signed.issued_at, nonce: signed.nonce, ...d.fields });
      if (again !== signed.text) fail(409, "conflict", "the Cloudflare configuration or token changed since the review: reload and try again");
      const facts = d.pasted?.cfCheck;
      switch (action) {
        case "setup":
          Object.assign(c, { mode: "web", config: d.next, token: { ...facts!, account_id: String(ch.account_id), checked_at: Date.now() }, revision: c.revision + 1, pinned: d.configSha, grants: 0 });
          break;
        case "configure":
          Object.assign(c, { config: d.next, pinned: d.configSha, grants: 0 });
          break;
        case "token-replace":
          Object.assign(c, { token: { ...facts!, account_id: String(ch.account_id), checked_at: Date.now() }, revision: c.revision + 1 });
          break;
        case "remove":
          Object.assign(c, { mode: "off", config: null, token: null, revision: 0, pinned: d.configSha, grants: 0 });
          break;
        case "confirm":
          c.rollback = undefined;
          c.grants = 0;
          this.deps.audit("cf_confirm", "config:" + c.pinned, "mock");
          return { ok: true, action, pinned_sha256: c.pinned, restart_required: false };
        case "lookup":
          c.token = { ...(c.token ?? { kind: "user", token_id: "tokseal00", digest: "5ea1ed00aa11bb22", status: "active", not_before: "", expires_on: "" }), account_id: String(ch.account_id), checked_at: Date.now() };
          this.deps.audit("cf_lookup", "set:" + CF_SET, "account=" + ch.account_id);
          return { ok: true, action, pinned_sha256: c.pinned, restart_required: false, lookup: this.cfDiscovery(String(ch.account_id), c.config), token: c.token };
      }
      if (typeof ch.attempt_id === "string") this.attempts.delete(ch.attempt_id);
      this.deps.audit("cf_" + action.replace("-", "_"), "config:" + c.pinned, "mock");
      return { ok: true, action, pinned_sha256: c.pinned, restart_required: false };
    }
    return fail(404, "not_found", "not found");
  }

  /** The bucket a reveal or a signing approval opens (format 2). */
  private bucketFor(c: Record<string, unknown>): string | undefined {
    const set = c.action === "reveal" ? this.sets.find((s) => s.set_id === c.id) : c.action === "sign-approve" ? this.sets.find((s) => s.set_id === this.requests.find((r) => r.id === c.id)?.set) : c.action === "github-approve" ? this.sets.find((s) => s.set_id === this.github.find((r) => r.id === c.id)?.set_id) : (this.fj.bucketSet(c) ?? this.lin.bucketSet(c));
    if (!set) return undefined;
    return this.buckets?.buckets.find((b) => b.label === `${set.org_slug}/${set.service_slug}/${set.set_slug}`)?.id;
  }

  /** Returns undefined for a path that is not the vault's (or when the view is off). */
  async handle(req: Request, url: URL, body: Record<string, unknown>, session: string | undefined): Promise<unknown> {
    if (!this.enabled) return undefined;
    const p = url.pathname, post = req.method === "POST", fail = this.deps.fail;
    if (p === "/api/ui/seal/env/state" && !post) {
      const live = this.releases.filter((r) => r.status === "pending" || r.status === "approved");
      this.standing = this.standing.filter((x) => (x.expires_at as number) > Date.now());
      const groups = this.groups.filter((g) => g.status === "pending");
      const proposals = this.pendingProposals();
      // What `aqmas checkout --file` can do (the broker records it per sealed value): for a
      // release the set's values, for a proposal the values it sends, for a group's member the
      // set's values (under "GROUP/SET").
      const files: Record<string, unknown> = {};
      for (const r of live) files[r.id as string] = mockFileDelivery(this.values.get(r.set as string) ?? new Map());
      for (const x of proposals) if (x.operation !== "unset") files[x.id] = mockFileDelivery(new Map(Object.entries(this.proposed.get(x.id) ?? {})));
      for (const g of groups) for (const b of g.members) files[`${g.id}/${b.set}`] = mockFileDelivery(this.values.get(b.set) ?? new Map());
      return { drafts: [], releases: live, proposals, standing: this.standing, standing_caps: Object.fromEntries([...live.map((r) => [r.set, this.cap(r.set as string)]), ...groups.flatMap((g) => g.members.map((b) => [b.set, this.cap(b.set)]))]), groups, file_delivery: files };
    }
    if ((p === "/api/ui/seal/env/group/challenge" || p === "/api/ui/seal/env/group/finish") && post) return this.envGroup(req, p.endsWith("challenge") ? "challenge" : "finish", body, session);
    if ((p === "/api/ui/seal/env/challenge" || p === "/api/ui/seal/env/finish") && post) return this.env(req, p.slice("/api/ui/seal/env/".length), body, session);
    if (p === "/api/ui/catalogue" && !post) return this.catalogue();
    const cm = p.match(/^\/api\/ui\/catalogue\/([a-z_]+)\/([^/]+)\/(challenge|decide)$/);
    if (cm && post) {
      const [, object, id, verb] = cm as unknown as [string, string, string, string];
      if (verb === "challenge") {
        this.change(object, String(body.action), id, body.plan, false);
        const canonical = { v: 2, action: body.action, object, id, plan: body.plan, nonce: b64url(randomBytes(32)), issued_at: nowISO() };
        const text = JSON.stringify(canonical, Object.keys(canonical).sort());
        const ch = this.deps.issue(text, canonical, session);
        return { challenge_id: ch.id, canonical: text, public_key: this.deps.requestOptions(req, ch.challenge) };
      }
      const c = this.deps.redeem(body.challenge_id, body.assertion, session);
      if (c.object !== object || c.id !== id) fail(403, "forbidden", "challenge is for a different object");
      this.change(object, String(c.action), id, c.plan, true);
      return { ok: true };
    }
    if (p === "/api/ui/seal/vault/history" && !post) {
      const set = this.sets.find((x) => x.set_id === url.searchParams.get("set")) ?? fail(404, "not_found", "not found");
      const entries = this.history.get(set.set_id) ?? [];
      const at = (re: RegExp) => Date.parse(entries.find((e) => re.test(e.action))?.at ?? "") || 0;
      return { entries: entries.slice(0, 20), last_changed_at: at(/^(vault_commit|vault_signer_create|vault_secret_create|env_commit)$/), last_used_at: at(/^(sign|env_collect_.*)$/) };
    }
    if (p === "/api/ui/github/check" && post) {
      const set = typeof body.set_id === "string" && /^[0-9a-f]{32}$/.test(body.set_id) ? body.set_id : fail(400, "bad_request", "invalid set ID");
      const known = this.sets.find((s) => s.set_id === set);
      if (known && known.kind !== "github") fail(409, "conflict", "that item is not a GitHub item");
      const a = this.submit(session, body, "github-pat", set);
      const packet = JSON.parse((await this.open(a, "github-pat", body.attempt_id as string, set)).toString("utf8")) as { main?: unknown; workflow?: unknown };
      a.check = this.ghCheck(packet);
      return a.check;
    }
    if (p.startsWith("/api/ui/forgejo/") && post) return this.fj.route(p, body, session);
    if (p.startsWith("/api/ui/linear/") && post) return this.lin.route(p, body, session);
    if (p === "/api/ui/github/recheck" && post) {
      const set = this.sets.find((s) => s.set_id === body.set_id && s.kind === "github") ?? fail(404, "not_found", "not found");
      if (this.ghRecheck.closed) fail(423, "locked", `${set.org_slug}/${set.service_slug}/${set.set_slug} is closed: waiting for the owner to reopen it`);
      const now = Date.now();
      const out = { set_id: set.set_id, checked_at: now, ok: true, main: { ...set.main! }, workflow: { ...set.workflow! }, main_status: "ok", workflow_status: set.workflow?.digest ? "ok" : "none", problems: [] as string[], ...this.ghRecheck.answer };
      if (out.ok) set.checked_at = now;
      return out;
    }
    if (p === "/api/ui/cloudflare" || p.startsWith("/api/ui/cloudflare/")) return this.cloudflare(req, p, body, session);
    if (!p.startsWith("/api/ui/seal/vault/")) return undefined;
    const verb = p.slice("/api/ui/seal/vault/".length);
    if (verb === "state" && !post) return this.state();
    if (verb === "tags" && post) return this.tag(body);
    if (verb === "attempt" && post) {
      const e = createECDH("prime256v1");
      e.generateKeys();
      const priv = Buffer.alloc(32);
      e.getPrivateKey().copy(priv, 32 - e.getPrivateKey().length);
      const id = b64url(randomBytes(32));
      this.attempts.set(id, { session, priv, expires: Date.now() + 300_000, recipient: b64url(e.getPublicKey()) });
      return { attempt_id: id, recipient: b64url(e.getPublicKey()), expires_at: Date.now() + 300_000 };
    }
    if (verb === "challenge" && post) {
      const { meta, facts } = await this.review(session, body, true);
      delete facts.edit;
      const canonical = { v: 3, object: "vault", action: body.action, id: body.id, installation: this.installation, epoch: this.epoch, issued_at: nowISO(), nonce: b64url(randomBytes(32)), metadata: canonicalJSON(meta) };
      const text = canonicalJSON(canonical);
      const bucket = this.bucketFor(body);
      if (bucket && this.buckets?.enabled) {
        const ttl = Number(body.ttl_seconds ?? 0);
        const hold = body.action === "github-approve" || body.action === "forgejo-approve" || body.action === "linear-approve" ? { hold: "grant", until: new Date(Date.now() + ttl * 1000).toISOString().replace(/\.\d+Z$/, "Z") } : body.action === "sign-approve" ? { hold: "sign", until: new Date(Date.now() + (ttl > 0 ? ttl : 600) * 1000).toISOString().replace(/\.\d+Z$/, "Z") } : { hold: "instant", until: "" };
        return { ...(await this.buckets.bucketOffer(req, text, { ...canonical, text }, session, { buckets: [{ id: bucket, ...hold }] })), facts };
      }
      const ch = this.deps.issue(text, { ...canonical, text }, session);
      return { canonical: text, challenge_id: ch.id, public_key: this.deps.requestOptions(req, ch.challenge), facts };
    }
    if (verb === "finish" && post) {
      const c = this.buckets?.enabled ? (await this.buckets.finish(body, session)).canonical : this.deps.redeem(body.challenge_id, body.assertion, session);
      if (c.object !== "vault") fail(409, "conflict", "wrong ceremony");
      const signed = JSON.parse(c.metadata as string) as Record<string, unknown>;
      const choice: Record<string, unknown> = String(c.action).startsWith("item-delete-") ? { action: c.action, id: c.id } : String(c.action).startsWith("forgejo-") ? this.fj.choice(String(c.action), String(c.id), signed) : String(c.action).startsWith("linear-") ? this.lin.choice(String(c.action), String(c.id), signed) : { action: c.action, id: c.id, attempt_id: signed.attempt_id, names: signed.names, recipient: signed.recipient, allow_reveal: signed.allow_reveal, service_id: signed.service_id, set_slug: signed.set_slug, set_title: signed.set_title, scheme: signed.scheme, source: signed.source, ttl_seconds: signed.ttl_seconds, max_signatures: signed.max_signatures, note: signed.note, url: signed.url, standing_cap_seconds: signed.standing_cap_seconds, comment: signed.comment, handout: signed.handout, revision: signed.revision, rename: signed.rename, repositories: signed.repositories, level: signed.level, caps: signed.caps, standing_seconds: signed.standing_seconds, bounds: signed.bounds };
      // The describe actions carry the description as signed (docs/API.md "Descriptions").
      if (c.action === "describe") Object.assign(choice, { description_revision: signed.old_revision }, signed.new as object);
      if (c.action === "describe-accept") Object.assign(choice, signed.new as object);
      let reviewed: Awaited<ReturnType<MockVault["review"]>>;
      try {
        reviewed = await this.review(session, choice, false);
      } finally {
        if (typeof signed.attempt_id === "string") queueMicrotask(() => this.attempts.delete(signed.attempt_id as string));
      }
      if (canonicalJSON(reviewed.meta) !== c.metadata) fail(409, "conflict", "the proposal changed; review again");
      if (String(c.action).startsWith("forgejo-")) return this.fj.apply(String(c.action), String(c.id), signed, typeof body.note === "string" ? body.note : undefined);
      if (String(c.action).startsWith("linear-")) return this.lin.apply(String(c.action), String(c.id), signed, typeof body.note === "string" ? body.note : undefined);
      if (String(c.action).startsWith("item-delete-")) return this.dels.apply(String(c.action), String(c.id), typeof body.note === "string" ? body.note : undefined);
      switch (c.action) {
        case "policy": {
          const o = this.orgs.find((x) => x.id === c.id)!;
          o.allow_reveal = signed.allow_reveal as boolean;
          this.deps.audit("vault_policy", "org:" + o.id, `org=${o.slug} allow_reveal=${o.allow_reveal}`);
          return { ok: true };
        }
        case "commit": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          const edit = reviewed.facts.edit as Edit;
          const values = edit.operation === "import" ? new Map<string, string>() : this.values.get(s.set_id)!;
          const files = edit.operation === "import" ? new Map<string, string>() : this.filesOf(s.set_id);
          for (const e of edit.entries) {
            if (isFile(e)) {
              values.set(e.name, Buffer.from(e.bytes).toString("base64"));
              files.set(e.name, e.file);
            } else {
              values.set(e.name, e.value);
              files.delete(e.name);
            }
          }
          for (const n of edit.remove) values.delete(n), files.delete(n);
          this.values.set(s.set_id, values);
          this.fileNames.set(s.set_id, files);
          s.revision++;
          s.names = [...values.keys()].sort();
          this.note(s.set_id, "vault_commit", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision} changes=${signed.changes}`);
          return { ok: true };
        }
        case "rename": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          const values = this.values.get(s.set_id)!;
          const files = this.filesOf(s.set_id);
          for (const [from, to] of signed.rename as [string, string][]) {
            values.set(to, values.get(from)!);
            values.delete(from);
            if (files.has(from)) files.set(to, files.get(from)!), files.delete(from);
          }
          s.revision++;
          s.names = [...values.keys()].sort();
          this.note(s.set_id, "vault_rename", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision}`);
          return { ok: true };
        }
        case "reveal": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          const names = signed.names as string[];
          // A file entry in its wire form (envset.Entry.MarshalJSON): {"name","file","data"}.
          const files = this.fileNames.get(s.set_id);
          const plain = utf8(JSON.stringify({ entries: names.map((n) => (files?.has(n) ? { name: n, file: files.get(n)!, data: this.values.get(s.set_id)!.get(n)! } : { name: n, value: this.values.get(s.set_id)!.get(n)! })) }));
          const recipientPublicKey = await suite.kem.deserializePublicKey(ab(Buffer.from(signed.recipient as string, "base64url")));
          const sender = await suite.createSenderContext({ recipientPublicKey, info: ab(tuple("hpke-vault", Buffer.from(this.installation, "base64url"), utf8("reveal"))) });
          const ct = await sender.seal(ab(plain), ab(tuple("hpke-vault-aad", sha256(c.text as string), Buffer.from(this.epoch, "base64url"), utf8(s.set_id))));
          this.note(s.set_id, "vault_reveal", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision} names=${names.join(",")}`);
          return { enc: b64url(new Uint8Array(sender.enc)), ciphertext: b64url(new Uint8Array(ct)) };
        }
        case "secret-create": {
          const m = reviewed.meta as Record<string, string>;
          const edit = reviewed.facts.edit as Edit;
          const s: VaultSet = { org_id: m.org_id!, org_slug: m.org_slug!, org_title: m.org_title!, service_id: m.service_id!, service_slug: m.service_slug!, service_title: m.service_title!, set_id: m.set_id!, set_slug: m.set_slug!, set_title: m.set_title!, kind: "secret", revision: 1, names: [edit.entries[0]!.name], allow_reveal: true, signatures: 0, ...(m.note ? { note: m.note } : {}), ...(m.url ? { url: m.url } : {}) };
          this.sets.push(s);
          // A secret's note and link are its description (revision 1, written by the owner).
          if (m.note || m.url) this.describes.set(s.set_id, { text: m.note ?? "", url: m.url ?? "", facts: [], revision: 1, host: "", edited: false, accepted_at: Date.now() });
          this.values.set(s.set_id, new Map([[edit.entries[0]!.name, (edit.entries[0] as { value: string }).value]]));
          this.note(s.set_id, "vault_secret_create", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=1 env=${s.names[0]}`);
          return { set_id: s.set_id, path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, env_name: s.names[0] };
        }
        case "secret-convert": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          Object.assign(s, { kind: "secret", ...(signed.note ? { note: signed.note } : {}), ...(signed.url ? { url: signed.url } : {}) });
          if ((signed.note || signed.url) && !this.describes.has(s.set_id)) this.describes.set(s.set_id, { text: (signed.note as string) ?? "", url: (signed.url as string) ?? "", facts: [], revision: 1, host: "", edited: false, accepted_at: Date.now() });
          this.note(s.set_id, "vault_secret_convert", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision} env=${s.names[0]}`);
          return { ok: true };
        }
        case "describe": {
          const it = this.describeItems().find((i) => i.set_id === c.id)!;
          const revision = this.describeWrite(it, signed.new as Description, { host: "", edited: false });
          this.deps.audit("vault_describe", "set:" + it.set_id, `${it.path} revision=${revision}`);
          return { ok: true, revision };
        }
        case "describe-accept": {
          const p = this.describeProposals.find((x) => x.id === c.id)!;
          const it = this.describeItems().find((i) => i.set_id === p.set_id)!;
          const edited = signed.edited as boolean;
          const revision = this.describeWrite(it, signed.new as Description, { host: p.host, edited }, p.id);
          Object.assign(p, { status: "accepted", result_revision: revision, edited });
          this.deps.audit("vault_describe", "set:" + it.set_id, `${it.path} revision=${revision} host=${p.host} proposal=${p.id} edited=${edited}`);
          return { ok: true, revision };
        }
        case "describe-discard": {
          const p = this.describeProposals.find((x) => x.id === c.id)!;
          p.status = "discarded";
          this.deps.audit("describe_discarded", "describe:" + p.id, p.path);
          return { ok: true };
        }
        case "standing-cap": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          this.caps.set(s.set_id, signed.standing_cap_seconds as number);
          this.standing = this.standing.filter((x) => x.set !== s.set_id);
          this.keyRules = this.keyRules.filter((x) => x.set !== s.set_id);
          this.note(s.set_id, "vault_standing_cap", `${s.org_slug}/${s.service_slug}/${s.set_slug} standing_cap=${signed.standing_cap_seconds}`);
          return { ok: true };
        }
        case "ssh-standing-revoke": {
          const st = this.keyRules.find((x) => x.id === c.id);
          this.keyRules = this.keyRules.filter((x) => x.id !== c.id);
          if (st) this.deps.audit("vault_ssh_standing_revoke", "standing:" + st.id, `${st.path} host=${st.host} address=${st.address} kind=${st.kind}`);
          return { ok: true };
        }
        case "ssh-key-create": {
          const m = reviewed.meta as Record<string, string> & { handout: boolean };
          const s: VaultSet = { org_id: m.org_id!, org_slug: m.org_slug!, org_title: m.org_title!, service_id: m.service_id!, service_slug: m.service_slug!, service_title: m.service_title!, set_id: m.set_id!, set_slug: m.set_slug!, set_title: m.set_title!, kind: "ssh-key", revision: 0, names: [], allow_reveal: true, scheme: m.scheme, origin: m.source === "import" ? "imported" : "generated", created_at: Date.now(), signatures: 0, public_key: m.public_key, fingerprint: m.fingerprint, authorized_key: m.authorized_key, comment: m.comment, handout: m.handout };
          this.sets.push(s);
          const path = `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
          this.note(s.set_id, "vault_ssh_key_create", `${path} scheme=${s.scheme} origin=${s.origin} fingerprint=${s.fingerprint} handout=${s.handout}`);
          return { set_id: s.set_id, path, scheme: s.scheme, public_key: s.public_key, fingerprint: s.fingerprint, authorized_key: s.authorized_key, comment: s.comment, handout: s.handout };
        }
        case "ssh-key-handout": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          s.handout = signed.handout as boolean;
          // Turning hand-out off ends hand-out requests that were not collected.
          if (!s.handout) for (const r of this.requests) if (r.set === s.set_id && r.use === "ssh-handout" && (r.status === "pending" || r.status === "approved")) r.status = r.status === "pending" ? "expired" : "revoked";
          this.note(s.set_id, "vault_ssh_key_handout", `${s.org_slug}/${s.service_slug}/${s.set_slug} handout=${s.handout}`);
          return { ok: true };
        }
        case "delete":
          return this.bin(this.sets.find((x) => x.set_id === c.id)!);
        case "restore": {
          const d = this.deleted.find((x) => x.set_id === c.id)!;
          this.deleted = this.deleted.filter((x) => x !== d);
          this.sets.push(d.set);
          const path = `${d.org_slug}/${d.service_slug}/${d.set_slug}`;
          this.note(d.set_id, "vault_restore", `${path} kind=${d.kind} revision=${d.revision}`);
          return { ok: true, path };
        }
        case "purge": {
          this.destroy(this.deleted.find((x) => x.set_id === c.id)!);
          return { ok: true };
        }
        case "github-create": {
          const m = reviewed.meta as Record<string, unknown>;
          const s: VaultSet = { org_id: m.org_id as string, org_slug: m.org_slug as string, org_title: m.org_title as string, service_id: m.service_id as string, service_slug: m.service_slug as string, service_title: m.service_title as string, set_id: m.set_id as string, set_slug: m.set_slug as string, set_title: m.set_title as string, kind: "github", revision: 0, names: [], allow_reveal: true, signatures: 0, login: m.login as string, user_id: m.user_id as number, main: m.main as GHTokenRecord, workflow: m.workflow as GHTokenRecord, bounds: m.bounds as Bounds, checked_at: Date.now() };
          this.sets.push(s);
          const path = `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
          this.note(s.set_id, "vault_github_create", `${path} login=${s.login} main=${s.main!.digest} workflow=${s.workflow!.digest || "none"}`);
          return { set_id: s.set_id, path };
        }
        case "github-replace": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          Object.assign(s, { main: signed.main, workflow: signed.workflow, checked_at: Date.now(), revision: s.revision + 1 });
          this.ghEnd(s.set_id);
          this.note(s.set_id, "vault_github_replace", `${s.org_slug}/${s.service_slug}/${s.set_slug} main=${s.main!.digest}`);
          return { ok: true };
        }
        case "github-bounds": {
          const s = this.sets.find((x) => x.set_id === c.id)!;
          Object.assign(s, { bounds: signed.bounds, revision: s.revision + 1 });
          this.ghEnd(s.set_id);
          for (const r of this.github) if (r.set_id === s.set_id) r.standing_cap_seconds = s.bounds!.standing_cap_seconds;
          this.note(s.set_id, "vault_github_bounds", `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision}`);
          return { ok: true };
        }
        case "github-approve":
        case "github-deny":
        case "github-revoke":
        case "github-standing-revoke": {
          const r = this.github.find((x) => x.id === c.id)!;
          if (c.action === "github-approve") {
            const ttl = signed.ttl_seconds as number, st = signed.standing_seconds as number;
            Object.assign(r, { status: "approved", grant_repositories: signed.repositories, grant_level: signed.level, grant_caps: signed.caps, grant_ttl_seconds: ttl, standing_seconds: st, until: Date.now() + ttl * 1000, ...(st > 0 ? { standing_until: Date.now() + st * 1000 } : {}) });
          } else if (c.action === "github-deny") r.status = "denied";
          else if (c.action === "github-revoke") Object.assign(r, { status: "revoked", standing_until: 0 });
          else r.standing_until = 0;
          this.deps.audit("vault_" + String(c.action).replaceAll("-", "_"), "request:" + r.id, `${r.path} host=${r.host}`);
          return { ok: true };
        }
        case "signer-create": {
          const m = reviewed.meta as Record<string, string>;
          const pub = Buffer.from(m.public_key!, "base64url");
          const s: VaultSet = { org_id: m.org_id!, org_slug: m.org_slug!, org_title: m.org_title!, service_id: m.service_id!, service_slug: m.service_slug!, service_title: m.service_title!, set_id: m.set_id!, set_slug: m.set_slug!, set_title: m.set_title!, kind: "signer", revision: 0, names: [], allow_reveal: true, scheme: m.scheme, origin: m.source === "import" ? "imported" : "generated", created_at: Date.now(), signatures: 0, public_key: m.public_key, public_hex: hex(pub), public_pem: spki(pub), fingerprint: m.fingerprint };
          this.sets.push(s);
          this.note(s.set_id, "vault_signer_create", `${s.org_slug}/${s.service_slug}/${s.set_slug} scheme=${s.scheme} origin=${s.origin} fingerprint=${s.fingerprint}`);
          return { set_id: s.set_id, path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, scheme: s.scheme, public_key: s.public_key, public_hex: s.public_hex, public_pem: s.public_pem, fingerprint: s.fingerprint };
        }
        default: {
          const r = this.requests.find((x) => x.id === c.id)!;
          if (c.action === "sign-approve") {
            const ttl = signed.ttl_seconds as number;
            Object.assign(r, { status: "approved", grant_id: "01MOCKGRANT" + r.id.slice(-6), ttl_seconds: ttl, max_signatures: signed.max_signatures, not_after: Date.now() + (ttl > 0 ? ttl : 600) * 1000 });
            const st = Number(signed.standing_seconds ?? 0);
            if (st > 0) {
              const sign = !r.use;
              this.keyRules.push({
                id: r.id, kind: sign ? "sign" : "ssh-login", set: r.set, path: r.path, host: r.host, enrollment: r.enrollment, address: r.address,
                max_ttl_seconds: sign ? 600 : ttl, max_signatures: sign ? 16 : (signed.max_signatures as number), created_at: Date.now(), expires_at: Date.now() + st * 1000, uses: 0,
                ...(sign ? { signatures_per_hour: signed.standing_signatures_per_hour as number } : {}),
              });
              this.deps.audit(sign ? "sign_standing_create" : "ssh_standing_create", "standing:" + r.id, `${r.path} host=${r.host} seconds=${st}`);
            }
          } else r.status = c.action === "sign-deny" ? "denied" : "revoked";
          if (c.action === "sign-revoke") {
            // As the broker does: the rule made with this grant and the rule that approved it
            // end, with the grants they approved.
            const ended = [r.id, r.rule];
            this.keyRules = this.keyRules.filter((x) => !ended.includes(x.id));
            for (const g of this.requests) if (g.rule && ended.includes(g.rule) && g.status === "approved") g.status = "revoked";
          }
          this.deps.audit("vault_" + String(c.action).replace("-", "_"), "request:" + r.id, `${r.path} host=${r.host}`);
          return { ok: true };
        }
      }
    }
    return fail(404, "not_found", "not found");
  }
}

/** The broker's envset.FileClass, for the mock's cards: bare, quote or process, by name. */
function mockFileDelivery(values: Map<string, string>): { quote: string[]; process: string[]; unknown: string[] } {
  const out = { quote: [] as string[], process: [] as string[], unknown: [] as string[] };
  for (const [name, v] of [...values].sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (/^[A-Za-z0-9_./:@%+,=-]*$/.test(v)) continue;
    (/[\n'\\$\x00-\x08\x0a-\x1f\x7f]/.test(v) ? out.process : out.quote).push(name);
  }
  return out;
}
