// The Approvals page's order: waiting cards oldest first, then decided ones newest first.
import { describe, expect, test } from "bun:test";
import { arrange, askedAt, ulidTime, type QueueItem } from "../src/queue";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function ulidAt(ms: number, tail = "0000000000000000"): string {
  let t = "";
  for (let i = 0; i < 10; i++) {
    t = CROCKFORD[ms % 32] + t;
    ms = Math.floor(ms / 32);
  }
  return t + tail;
}
const item = (id: string, waiting: boolean, at = askedAt(id)): QueueItem => ({ id, at, waiting, data: null, card: () => null as unknown as HTMLElement });

describe("ulidTime", () => {
  test("reads the millisecond time of a ULID", () => {
    expect(ulidTime(ulidAt(1765364400123))).toBe(1765364400123);
    expect(ulidTime(ulidAt(1765364400123).toLowerCase())).toBe(1765364400123);
    expect(ulidTime("01M8T0Z4G7JK34KGVVWEVN4S81")).toBeGreaterThan(0);
  });
  test("anything else is NaN", () => {
    for (const id of ["", "draft-1", "0123456789abcdef0123456789abcdef", "81M8T0Z4G7JK34KGVVWEVN4S81", "01M8T0Z4G7JK34KGVVWEVN4SU1"]) expect(ulidTime(id)).toBeNaN();
    expect(askedAt("draft-1", 5)).toBe(5);
  });
});

describe("arrange", () => {
  test("waiting oldest first, decided newest first, whatever the kind", () => {
    const t = 1765364400000;
    const a = item(ulidAt(t + 3000), true), b = item(ulidAt(t + 1000), true), c = item("draft-x", true, t + 2000);
    const d = item(ulidAt(t + 500), false), e = item(ulidAt(t + 4000), false);
    const { waiting, decided } = arrange([a, d, b, e, c]);
    expect(waiting.map((x) => x.id)).toEqual([b.id, c.id, a.id]);
    expect(decided.map((x) => x.id)).toEqual([e.id, d.id]);
  });
  test("an unknown time counts as newest; ties go by ID, so the order is stable", () => {
    const t = 1765364400000;
    const known = item(ulidAt(t), true), unknown = item("zz", true), unknown2 = item("aa", true);
    const same1 = item(ulidAt(t + 10, "0000000000000001"), true), same2 = item(ulidAt(t + 10, "0000000000000002"), true);
    expect(arrange([unknown, same2, known, unknown2, same1]).waiting.map((x) => x.id)).toEqual([known.id, same1.id, same2.id, "aa", "zz"]);
    const old = item(ulidAt(t), false), unk = item("x", false);
    expect(arrange([old, unk]).decided.map((x) => x.id)).toEqual(["x", old.id]);
  });
});
