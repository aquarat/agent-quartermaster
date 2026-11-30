// Settings → Shadow votes: how each vetter authenticates, and the owner's setup steps for the
// vetters' credentials (docs/LLM-VETTING.md §1). The steps run on the bastion as root or as the
// vetting service's user; nothing here handles a key or a token.

import { h, type Child } from "./dom";
import type { Health } from "./vetting";

/** What the Vetters table says about a vetter's credential. */
export function credentialWords(hl: Health | null, n: string): string {
  const why = hl?.unavailable?.[n];
  if (why) return `not called: ${why}`;
  const auth = hl?.auth?.[n];
  if (auth === "chatgpt") {
    const si = hl?.chatgpt;
    if (!si) return "ChatGPT plan";
    return si.signed_in ? "ChatGPT plan, signed in" : `ChatGPT plan: ${si.error || "not signed in"}`;
  }
  if (auth === "key") return "API key";
  if (n === "local") return hl?.models?.[n] ? "local server key" : "not configured";
  return hl?.models?.[n] ? "–" : "not configured";
}

/** Whether a vetter in the configuration lacks its credential (the guide then opens). */
export function needsSetup(hl: Health | null): boolean {
  if (!hl) return true;
  if (Object.keys(hl.unavailable ?? {}).length > 0) return true;
  return !!hl.chatgpt && !hl.chatgpt.signed_in;
}

function cmd(text: string): HTMLElement {
  const pre = h("pre", { class: "cmd" });
  pre.textContent = text;
  return pre;
}

function step(...children: Child[]): HTMLElement {
  return h("li", null, ...children);
}

/** The owner's setup steps, folded unless something is missing. */
export function setupGuide(hl: Health | null, installed = true, open = !installed || needsSetup(hl)): HTMLElement {
  const d = h(
    "details",
    { class: "vet-setup", "data-vet": "setup" },
    h("summary", null, "Setting up the vetters (on the bastion)"),
    installed
      ? null
      : h(
          "p",
          null,
          "First install the vetting service: deploy/bastion/aqmas-vet.service, /etc/aqmas-vet/config.toml and [vetting] socket in the broker's configuration (docs/LLM-VETTING.md §1). The steps below then add the vetters' credentials.",
        ),
    h("p", { class: "muted" }, "Run these in a terminal on the bastion. Keys and sign-ins stay there: this page never sees them."),

    h("h4", null, "Anthropic: an API key"),
    h(
      "ol",
      null,
      step("Create an API key in the Anthropic Console (console.anthropic.com → API keys). A workspace of its own with a spending limit is optional."),
      step("Store it, readable by root only (paste the key, press Enter, then Ctrl-D; it is not echoed into your shell history):", cmd("sudo sh -c 'umask 077; cat > /etc/aqmas-vet/anthropic.key'")),
      step(
        "Check that /etc/aqmas-vet/config.toml has an [anthropic] section with key = \"anthropic.key\", and that aqmas-vet.service has the line ",
        h("code", null, "LoadCredential=anthropic.key:/etc/aqmas-vet/anthropic.key"),
        ".",
      ),
      step("Restart the service; the Vetters table then says “API key” for anthropic:", cmd("sudo systemctl restart aqmas-vet")),
    ),

    h("h4", null, "OpenAI: your ChatGPT plan (Sign in with ChatGPT)"),
    h(
      "ol",
      null,
      step("In /etc/aqmas-vet/config.toml, under [openai], set ", h("code", null, 'auth = "chatgpt"'), " and remove the key line."),
      step(
        "Remove the line ",
        h("code", null, "LoadCredential=openai.key:/etc/aqmas-vet/openai.key"),
        " from the unit (systemd will not start a service whose credential file is missing):",
        cmd("sudo systemctl edit --full aqmas-vet"),
      ),
      step("Start or restart the service once, so that its state directory /var/lib/aqmas-vet exists:", cmd("sudo systemctl restart aqmas-vet")),
      step(
        "Sign in as the service's user:",
        cmd("sudo -u aqmas-vet aqmasd vet chatgpt-login"),
        "It prints an address. Open it in a browser signed in to your ChatGPT account and allow access, including token sharing. The browser then goes to an http://127.0.0.1:… address that will not load: copy that whole address from the address bar, paste it into the terminal and press Enter. The command checks the sign-in, saves it in /var/lib/aqmas-vet/chatgpt.json and makes one test call.",
      ),
      step("Restart the service (only needed when it started without a sign-in); the Vetters table then says “ChatGPT plan, signed in”:", cmd("sudo systemctl restart aqmas-vet")),
    ),
    h(
      "ul",
      { class: "muted" },
      h("li", null, "Votes then count against your ChatGPT plan's usage limits instead of API credit, so their cost shows as $0. When the plan's limit is reached, the OpenAI votes are recorded as errors until it resets."),
      h("li", null, "The service renews the sign-in by itself. If it expires or you revoke it, this page shows the error: run chatgpt-login again (no restart needed). "),
      h("li", null, "Status: ", h("code", null, "sudo -u aqmas-vet aqmasd vet chatgpt-status"), ". Sign out (revokes it at OpenAI): ", h("code", null, "sudo -u aqmas-vet aqmasd vet chatgpt-logout"), "."),
      h(
        "li",
        null,
        "Requests sent this way may fall under your ChatGPT account's data controls rather than the API's: check “Improve the model for everyone” in ChatGPT → Settings → Data controls if you do not want them used for training.",
      ),
      h("li", null, "If the bastion's outbound traffic is restricted, it must also reach auth.openai.com (sign-in and renewal)."),
    ),

    h("h4", null, "OpenAI with an API key instead"),
    h(
      "p",
      null,
      "Leave auth unset (or \"key\"), store the key as for Anthropic in /etc/aqmas-vet/openai.key with the unit's LoadCredential=openai.key line, add a [prices.\"openai/<model>\"] table (calls without a price are skipped), and restart.",
    ),

    h("h4", null, "The local model"),
    h("p", null, "Serve the model with llama-server as docs/LLM-VETTING.md §9 describes, put its key in /etc/aqmas-vet/local.key and its address and certificate pin in the [local] section, then restart."),
  );
  if (open) d.setAttribute("open", "");
  return d;
}

/** The spending cell for a cloud vetter on a plan rather than API billing. */
export function onPlan(hl: Health | null, n: string): boolean {
  return hl?.auth?.[n] === "chatgpt";
}
