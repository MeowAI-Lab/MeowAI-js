/**
 * Enterprise Wiki reliability metric `pass^k` (exact combinatorial without-replacement via `@meowai/core`).
 */

import { exactPassHatK } from "@meowai/core";

export function passPowK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n || c < 0 || c > n) {
    throw new RangeError(`Invalid parameters for pass^k: n=${n}, c=${c}, k=${k}`);
  }
  return exactPassHatK(n, c, k);
}
