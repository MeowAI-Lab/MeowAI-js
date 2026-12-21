/**
 * Enterprise Wiki reliability metric `pass^k`.
 */

export function passPowK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || c < 0 || c > n) {
    throw new Error(`Invalid parameters for pass^k: n=${n}, c=${c}, k=${k}`);
  }
  return (c / n) ** k;
}
