/**
 * Exact Arbitrary-Precision Rational Arithmetic (`BigInt` numerator/denominator).
 *
 * Guarantees zero floating-point drift for USD FinOps accounting and evaluation math.
 * Invariant: denominator > 0n and gcd(|numerator|, denominator) === 1n.
 */

function absBigInt(n: bigint): bigint {
  return n < 0n ? -n : n;
}

function gcdBigInt(a: bigint, b: bigint): bigint {
  let x = absBigInt(a);
  let y = absBigInt(b);
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x === 0n ? 1n : x;
}

export class Rational {
  public readonly numerator: bigint;
  public readonly denominator: bigint;

  public static readonly ZERO = new Rational(0n, 1n);
  public static readonly ONE = new Rational(1n, 1n);

  private constructor(numerator: bigint, denominator: bigint) {
    if (denominator === 0n) {
      throw new RangeError("RATIONAL_DIVISION_BY_ZERO");
    }
    if (numerator === 0n) {
      this.numerator = 0n;
      this.denominator = 1n;
      return;
    }
    const sign = denominator < 0n ? -1n : 1n;
    const num = numerator * sign;
    const den = denominator * sign;
    const g = gcdBigInt(num, den);
    this.numerator = num / g;
    this.denominator = den / g;
  }

  public static of(numerator: bigint | number, denominator: bigint | number = 1n): Rational {
    if (typeof numerator === "number" && !Number.isInteger(numerator)) {
      throw new RangeError(`Rational.of expects integer numerator, got ${numerator}`);
    }
    if (typeof denominator === "number" && !Number.isInteger(denominator)) {
      throw new RangeError(`Rational.of expects integer denominator, got ${denominator}`);
    }
    const num = typeof numerator === "bigint" ? numerator : BigInt(numerator);
    const den = typeof denominator === "bigint" ? denominator : BigInt(denominator);
    return new Rational(num, den);
  }

  public static fromString(raw: string): Rational {
    const cleaned = raw.trim();
    if (!cleaned) {
      throw new SyntaxError("Empty Rational string");
    }
    if (cleaned.includes("/")) {
      const parts = cleaned.split("/");
      if (parts.length !== 2) {
        throw new SyntaxError(`Invalid Rational fraction: ${raw}`);
      }
      return new Rational(BigInt(parts[0]!.trim()), BigInt(parts[1]!.trim()));
    }
    // Support integer, decimal, and bounded scientific notation (e.g. "1e-6", "-2.5E+3")
    const match = /^([+-]?)(\d+(?:\.\d*)?|\.\d+)(?:[eE]([+-]?\d+))?$/.exec(cleaned);
    if (!match) {
      throw new SyntaxError(`Invalid Rational string: ${raw}`);
    }
    const sign = match[1] === "-" ? -1n : 1n;
    const mantissa = match[2]!;
    const exp = match[3] ? Number.parseInt(match[3], 10) : 0;
    const dotIdx = mantissa.indexOf(".");
    let digitsStr: string;
    let fracLen: number;
    if (dotIdx >= 0) {
      digitsStr = mantissa.slice(0, dotIdx) + mantissa.slice(dotIdx + 1);
      fracLen = mantissa.length - dotIdx - 1;
    } else {
      digitsStr = mantissa;
      fracLen = 0;
    }
    const netExp = exp - fracLen;
    if (!Number.isSafeInteger(netExp) || Math.abs(netExp) > 10_000) {
      throw new RangeError(`RATIONAL_EXPONENT_OVERFLOW:${raw}`);
    }
    const digits = BigInt(digitsStr || "0") * sign;
    if (netExp >= 0) {
      return new Rational(digits * 10n ** BigInt(netExp), 1n);
    }
    return new Rational(digits, 10n ** BigInt(-netExp));
  }

  public add(other: Rational): Rational {
    return new Rational(
      this.numerator * other.denominator + other.numerator * this.denominator,
      this.denominator * other.denominator,
    );
  }

  public sub(other: Rational): Rational {
    return new Rational(
      this.numerator * other.denominator - other.numerator * this.denominator,
      this.denominator * other.denominator,
    );
  }

  public mul(other: Rational): Rational {
    return new Rational(this.numerator * other.numerator, this.denominator * other.denominator);
  }

  public div(other: Rational): Rational {
    if (other.numerator === 0n) {
      throw new RangeError("RATIONAL_DIVISION_BY_ZERO");
    }
    return new Rational(this.numerator * other.denominator, this.denominator * other.numerator);
  }

  public cmp(other: Rational): -1 | 0 | 1 {
    const lhs = this.numerator * other.denominator;
    const rhs = other.numerator * this.denominator;
    if (lhs < rhs) return -1;
    if (lhs > rhs) return 1;
    return 0;
  }

  public equals(other: Rational): boolean {
    return this.numerator === other.numerator && this.denominator === other.denominator;
  }

  public gt(other: Rational): boolean {
    return this.cmp(other) > 0;
  }

  public gte(other: Rational): boolean {
    return this.cmp(other) >= 0;
  }

  public lt(other: Rational): boolean {
    return this.cmp(other) < 0;
  }

  public lte(other: Rational): boolean {
    return this.cmp(other) <= 0;
  }

  public toNumber(): number {
    if (this.numerator === 0n) return 0;
    const sign = this.numerator < 0n ? -1 : 1;
    const absNum = absBigInt(this.numerator);
    const den = this.denominator;
    // Bit-length normalized conversion prevents underflow for <1e-18 and overflow for huge BigInts
    const numBits = absNum.toString(2).length;
    const denBits = den.toString(2).length;
    const targetBits = 60;
    const shift = targetBits - (numBits - denBits);
    let q: bigint;
    if (shift >= 0) {
      q = (absNum << BigInt(shift)) / den;
      return sign * Number(q) * 2 ** -shift;
    }
    q = absNum / (den << BigInt(-shift));
    return sign * Number(q) * 2 ** -shift;
  }

  /** Exact BigInt round-half-to-even (banker's rounding). */
  public static roundHalfToEvenInt(num: bigint, den: bigint): bigint {
    if (den <= 0n) {
      throw new RangeError("RATIONAL_DIVISION_BY_ZERO");
    }
    const neg = num < 0n;
    const absNum = neg ? -num : num;
    const quot = absNum / den;
    const rem = absNum % den;
    const twiceRem = rem * 2n;
    let rounded = quot;
    if (twiceRem > den || (twiceRem === den && quot % 2n === 1n)) {
      rounded += 1n;
    }
    return neg ? -rounded : rounded;
  }

  public toRoundedNumber(decimals = 6): number {
    const scale = 10n ** BigInt(Math.max(0, Math.trunc(decimals)));
    const scaledInt = Rational.roundHalfToEvenInt(this.numerator * scale, this.denominator);
    return Number(scaledInt) / Number(scale);
  }

  /** Canonical exact rational string: `"0"`, `"3"`, or `"3/50"`. */
  public toString(): string {
    if (this.denominator === 1n) {
      return this.numerator.toString();
    }
    return `${this.numerator.toString()}/${this.denominator.toString()}`;
  }

  public toJSON(): string {
    return this.toString();
  }
}
