// Settings → Sessions: "Sign out everywhere" (docs/API.md, POST /api/ui/logout/all; decision
// 261224-202043-01). It ends every signed-in browser and app at once. No passkey: it only
// takes access away, so the one guard is an inline question against a stray tap.
import type { Api } from "./api";
import { ApiError } from "./api";
import { h, replace } from "./dom";
import { explainError } from "./flows";
import { visibleText as vt } from "./format";

/** The card. `done` runs once the server has ended every session (this one too). */
export function sessionsCard(api: Api, done: (ended?: number) => void): HTMLElement {
  const box = h("div", { class: "sessions-control" });
  const ask = () => {
    const b = h("button", { type: "button", class: "btn deny", "data-sessions": "end-all" }, "Sign out everywhere…");
    b.addEventListener("click", sure);
    replace(box, h("div", { class: "actions" }, b));
  };
  const sure = () => {
    const yes = h("button", { type: "button", class: "btn deny confirm", "data-sessions": "end-all-yes" }, "Yes, sign out everywhere");
    const no = h("button", { type: "button", class: "btn" }, "Stay signed in");
    const err = h("p", { class: "error", role: "alert" });
    no.addEventListener("click", ask);
    yes.addEventListener("click", async () => {
      yes.disabled = no.disabled = true;
      try {
        const out = await api.logoutAll!();
        done(typeof out?.sessions === "number" ? out.sessions : undefined);
      } catch (e) {
        // Already signed out (another device did it first): the same result for this browser.
        if (e instanceof ApiError && e.code === "unauthenticated") return done();
        err.textContent = `Could not sign out everywhere (${vt(explainError(e))}). Try again.`;
        yes.disabled = no.disabled = false;
      }
    });
    replace(
      box,
      h("p", { role: "alertdialog", "aria-label": "Sign out everywhere" }, "Sign out everywhere now? Every browser and app, this one included, has to sign in again with a passkey. Approval windows close."),
      err,
      h("div", { class: "actions" }, no, yes),
    );
    yes.focus();
  };
  ask();
  return h(
    "article",
    { class: "card", "data-sessions": "card" },
    h("p", null, "Ends every signed-in browser and app at once, this one included, and closes every approval window. Each has to sign in again with a passkey."),
    h("p", { class: "muted" }, "Use it when a notice tells you of a change you did not make, or when a device that was signed in is lost. It needs no passkey, because it only takes access away; it is recorded in Activity and announced on your notification channels. Passkeys, hosts and what was already approved stay as they are."),
    box,
  );
}
