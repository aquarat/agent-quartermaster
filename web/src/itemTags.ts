// Project tags on a Vault item (decision 261215-160000-01). A tag names a project the item
// belongs to; a workload launcher's ceiling may name, as projects, only tags on items of its
// organisations. A tag grants nothing, so adding and removing one needs the session only, no
// passkey.

import { h, replace } from "./dom";
import { explainError } from "./flows";
import { visibleText as vt } from "./format";
import type { VaultHost } from "./vaultPage";

export const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;
export const MAX_TAGS = 16;

/** The item's "Projects" card: its tags, an × on each, and an input to add one. */
export function tagsCard(host: VaultHost, setId: string, tags: string[]): HTMLElement {
  const status = h("p", { class: "item-tags-status", role: "status" });
  const input = h("input", { type: "text", class: "item-tag-input", maxlength: "128", placeholder: "project name", "aria-label": "Project to add" }) as HTMLInputElement;
  const card = h("article", { class: "card item-tags", "data-tags-item": setId });
  const say = (t: string, bad = true) => {
    status.textContent = vt(t);
    status.classList.toggle("error", bad);
  };
  const send = async (body: { set_id: string; add?: string; remove?: string }) => {
    if (!host.api.vaultTags) return say("This server has no project tags.");
    for (const b of card.querySelectorAll<HTMLButtonElement>("button")) b.disabled = true;
    try {
      await host.api.vaultTags(body);
      input.value = "";
      say("", false);
      host.changed();
    } catch (e) {
      say(explainError(e));
    } finally {
      for (const b of card.querySelectorAll<HTMLButtonElement>("button")) b.disabled = false;
    }
  };
  const add = () => {
    const t = input.value.trim();
    if (!TAG_RE.test(t)) return say("A project is 1 to 128 letters, digits and . _ : / @ + - and starts with a letter or digit.");
    if (tags.includes(t)) return say("The item has this project already.");
    if (tags.length >= MAX_TAGS) return say(`An item has at most ${MAX_TAGS} projects.`);
    void send({ set_id: setId, add: t });
  };
  input.addEventListener("keydown", (ev) => {
    if ((ev as KeyboardEvent).key === "Enter") add();
  });
  replace(
    card,
    h("h4", null, "Projects"),
    tags.length
      ? h(
          "ul",
          { class: "item-tag-list" },
          tags.map((t) =>
            h(
              "li",
              { class: "item-tag", "data-tag": t },
              h("bdi", null, vt(t)),
              " ",
              h("button", { type: "button", class: "btn small", "data-act": "remove-tag", "aria-label": `Remove project ${t}`, title: "Remove this project", on: { click: () => void send({ set_id: setId, remove: t }) } }, "×"),
            ),
          ),
        )
      : h("p", { class: "muted item-tags-none" }, "No projects."),
    h("div", { class: "actions" }, input, h("button", { type: "button", class: "btn small", "data-act": "add-tag", on: { click: add } }, "Add")),
    h("p", { class: "hint muted" }, "Tags this item with the projects it belongs to. A tag grants nothing; a workload launcher's ceiling may only name projects that are tags on items of its organisations."),
    status,
  );
  return card;
}
