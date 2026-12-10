// IDs as the broker makes them (internal/server/ids): a ULID, 48 bits of milliseconds then 80
// random bits, Crockford base32. The Approvals page orders cards by that time.
import { randomBytes } from "node:crypto";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
let last = 0;

export function ulid(ms = Date.now()): string {
  // Strictly increasing within the mock, so cards made in the same millisecond keep their order.
  if (ms <= last) ms = last + 1;
  last = ms;
  let t = "";
  for (let i = 0, x = ms; i < 10; i++, x = Math.floor(x / 32)) t = CROCKFORD[x % 32] + t;
  const r = randomBytes(16);
  let tail = "";
  for (let i = 0; i < 16; i++) tail += CROCKFORD[r[i]! % 32];
  return t + tail;
}
