import { h } from "./dom";

/** The most a reason may hold (the server's limit). */
export const REASON_MAX = 500;

export interface ReasonField {
  el: HTMLElement;
  /** The reason as typed, trimmed ("" for none). */
  value(): string;
}

/**
 * An optional reason for a refusal, shown to the agent that asked, word for word. It goes with
 * the signed refusal but is not part of what the passkey signs: it changes nothing aqmas does.
 */
let seq = 0;

export function reasonField(): ReasonField {
  const id = `refusal-reason-${++seq}`;
  const box = h("textarea", { id, class: "reason", "data-reason": "", maxlength: String(REASON_MAX), placeholder: "e.g. That host is not part of this task; work only on web-1." });
  box.rows = 2;
  const el = h(
    "div",
    { class: "reason-field" },
    h("label", { for: id }, "Reason for the agent (optional)"),
    box,
    h("p", { class: "muted small" }, "The agent that asked sees this word for word. It is not part of what your passkey signs."),
  );
  return { el, value: () => box.value.trim() };
}
