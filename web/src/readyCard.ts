// The ready version of the v3 ceremonies (signatures, GitHub, env, descriptions; decision
// 261210-140000-01): the card prepares the broker's text before the click, shows it under "What
// your passkey signs", and its button starts the passkey prompt inside the click.
import { opensList } from "./approvals";
import { h, replace, type Child } from "./dom";
import { visibleText as vt } from "./format";
import { CHALLENGE_LIFETIME_MS } from "./flows";
import { ReadyTap } from "./ready";
import { type Authenticator } from "./webauthn";

/** What a v3 ceremony's prepare returns (vault.ts, github.ts, describe.ts, envsets.ts). */
export interface CeremonyPrep {
  detail: string;
  opens?: string[];
  /** The exact text the passkey signs. */
  canonical?: string;
  tap(a: Authenticator): Promise<unknown>;
}

type Prep = CeremonyPrep & { validUntil: number };

/** The signed text, readable: its fields, with a JSON field (the metadata) laid out. */
export function canonicalView(canonical: string | undefined): Child {
  if (!canonical) return null;
  let shown = canonical;
  try {
    const m = JSON.parse(canonical) as Record<string, unknown>;
    for (const [k, v] of Object.entries(m))
      if (typeof v === "string" && /^[[{]/.test(v)) {
        try {
          m[k] = JSON.parse(v);
        } catch {
          /* not JSON: as it is */
        }
      }
    shown = JSON.stringify(m, null, 2);
  } catch {
    /* shown as sent */
  }
  return h("details", { class: "signed-text" }, h("summary", null, "The exact text"), h("pre", { class: "mono" }, vt(shown)));
}

export interface ReadyCeremony {
  ready: ReadyTap<Prep>;
  /** Where a failed tap says what happened. */
  error: HTMLElement;
}

/** A card's ready approval for a v3 ceremony. `prepare` reads the card's choice as it is now and
 * throws (with words for the owner) when it cannot be approved; call `ready.invalidate()` when a
 * choice changes. `done` runs after the broker applied it. */
export function readyCeremony(o: {
  auth: Authenticator;
  label: string;
  cls?: string;
  prepare: () => Promise<CeremonyPrep>;
  /** Shown first in "What your passkey signs" (the card's own words for the choice). */
  before?: (p: CeremonyPrep) => Child[];
  done: (out: unknown) => void;
}): ReadyCeremony {
  const error = h("div", { class: "ready-error", role: "alert" });
  // What the review step showed open stays in sight next to the button: a duration beyond the
  // soft cap, anything indefinite, a "don't ask again" granted with it.
  const loud = /BEYOND SOFT CAP|INDEFINITE|DON'T ASK AGAIN/;
  const ready: ReadyTap<Prep> = new ReadyTap<Prep>({
    label: o.label,
    cls: o.cls,
    prepare: async () => {
      // Counted from before the request: never thought valid for longer than it is.
      const start = Date.now();
      const p = await o.prepare();
      return { ...p, validUntil: start + CHALLENGE_LIFETIME_MS };
    },
    alerts: (p) => p.detail.split("\n").filter((l) => loud.test(l)).map((l) => h("p", { class: "warn" }, vt(l))),
    details: (p) => [
      ...(o.before?.(p) ?? []),
      p.opens?.length ? opensList(p.opens) : null,
      h("pre", { class: "signed-detail" }, vt(p.detail)),
      canonicalView(p.canonical),
      h("p", { class: "validity muted" }, "Prepared again before it runs out."),
    ],
    tap: (p) => {
      replace(error);
      // tap.sign starts the passkey prompt before its first await (inside the click).
      p.tap(o.auth).then(
        (out) => {
          ready.settled(true);
          o.done(out);
        },
        (e: unknown) => {
          ready.settled(false);
          replace(error, h("p", { class: "error" }, vt(`Not applied: ${e instanceof Error ? e.message || e.name : String(e)}. Nothing changed; it is being prepared again.`)));
        },
      );
    },
  });
  return { ready, error };
}
