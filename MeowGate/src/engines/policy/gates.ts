/**
 * Stage-4 Three Mandatory Sequential Code Gates: `shape -> sanity -> grounding` (0 LLM).
 */

import {
  Rational,
  StructuredContractError,
  type TypedSchemaContract,
  validateTypedPayload,
} from "@meowai/core";

export type GateStageName = "shape" | "sanity" | "grounding";

export type ExpectedFieldType = "string" | "number" | "integer" | "boolean" | "object" | "array";

export interface SanityBounds {
  readonly minValue?: Rational | number | string | null;
  readonly maxValue?: Rational | number | string | null;
}

export interface DateOrderCheck {
  readonly earlierField: string;
  readonly laterField: string;
}

export interface ThreeStageGateReport {
  readonly passed: boolean;
  readonly failed_stage: GateStageName | null;
  readonly shape_errors: readonly string[];
  readonly sanity_errors: readonly string[];
  readonly grounding_errors: readonly string[];
  readonly all_errors: readonly string[];
}

export function extractValuesAtPath(
  record: Record<string, unknown>,
  pathExpr: string,
): Array<[string, unknown]> {
  const segments = pathExpr.split(".").filter(Boolean);
  const walk = (cur: unknown, idx: number, prefix: string): Array<[string, unknown]> => {
    if (idx >= segments.length) {
      return [[prefix || "$", cur]];
    }
    const seg = segments[idx]!;
    const isArr = seg.endsWith("[]");
    const key = isArr ? seg.slice(0, -2) : seg;
    if (
      cur === null ||
      typeof cur !== "object" ||
      Array.isArray(cur) ||
      !Object.prototype.hasOwnProperty.call(cur, key)
    ) {
      return [];
    }
    const nxt = (cur as Record<string, unknown>)[key];
    const curPath = prefix ? `${prefix}.${key}` : key;
    if (isArr) {
      if (!Array.isArray(nxt)) return [];
      const out: Array<[string, unknown]> = [];
      for (let i = 0; i < nxt.length; i += 1) {
        out.push(...walk(nxt[i], idx + 1, `${curPath}[${i}]`));
      }
      return out;
    }
    return walk(nxt, idx + 1, curPath);
  };
  return walk(record, 0, "");
}

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})/;

function parseIsoDateMs(val: unknown): number | null {
  if (val instanceof Date) {
    const t = val.getTime();
    return Number.isNaN(t) ? null : t;
  }
  if (typeof val !== "string") return null;
  const m = ISO_DATE_RE.exec(val.trim());
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 || dt.getUTCDate() !== d) {
    return null;
  }
  return dt.getTime();
}

function parseRational(val: unknown): Rational | null {
  if (val === null || val === undefined || typeof val === "boolean") return null;
  if (val instanceof Rational) return val;
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return null;
    try {
      return Rational.fromString(String(val));
    } catch {
      return null;
    }
  }
  if (typeof val === "string") {
    const cleaned = val.replaceAll(",", "").trim();
    if (!cleaned) return null;
    try {
      return Rational.fromString(cleaned);
    } catch {
      return null;
    }
  }
  return null;
}

function matchesFieldType(val: unknown, expected: ExpectedFieldType): boolean {
  switch (expected) {
    case "string":
      return typeof val === "string";
    case "boolean":
      return typeof val === "boolean";
    case "number":
      return typeof val === "number" && Number.isFinite(val);
    case "integer":
      return typeof val === "number" && Number.isInteger(val);
    case "array":
      return Array.isArray(val);
    case "object":
      return val !== null && typeof val === "object" && !Array.isArray(val);
  }
}

export interface ShapeSanityGroundingGateOptions {
  readonly requiredFields?: readonly string[];
  readonly fieldTypes?: Readonly<Record<string, ExpectedFieldType>>;
  readonly contract?: TypedSchemaContract<Record<string, unknown>> | null;
  readonly numericBounds?: Readonly<Record<string, SanityBounds>>;
  readonly dateOrderChecks?: readonly DateOrderCheck[];
  readonly requiredNonEmptyPages?: readonly number[];
  readonly arithmeticCheck?: ((record: Record<string, unknown>) => readonly string[]) | null;
  readonly sourceCorpus?: string | null;
  readonly evidenceFields?: readonly string[];
  readonly masterRegistries?: Readonly<Record<string, ReadonlySet<string>>>;
}

export class ShapeSanityGroundingGate {
  public readonly required_fields: readonly string[];
  public readonly field_types: Readonly<Record<string, ExpectedFieldType>>;
  public readonly contract: TypedSchemaContract<Record<string, unknown>> | null;
  public readonly numeric_bounds: Readonly<Record<string, SanityBounds>>;
  public readonly date_order_checks: readonly DateOrderCheck[];
  public readonly required_non_empty_pages: readonly number[];
  public readonly arithmetic_check:
    | ((record: Record<string, unknown>) => readonly string[])
    | null;
  public readonly source_corpus: string | null;
  public readonly evidence_fields: readonly string[];
  public readonly master_registries: Readonly<Record<string, ReadonlySet<string>>>;

  public constructor(options: ShapeSanityGroundingGateOptions = {}) {
    this.required_fields = Object.freeze([...(options.requiredFields ?? [])]);
    this.field_types = Object.freeze({ ...(options.fieldTypes ?? {}) });
    this.contract = options.contract ?? null;
    this.numeric_bounds = Object.freeze({ ...(options.numericBounds ?? {}) });
    this.date_order_checks = Object.freeze([...(options.dateOrderChecks ?? [])]);
    this.required_non_empty_pages = Object.freeze([...(options.requiredNonEmptyPages ?? [])]);
    this.arithmetic_check = options.arithmeticCheck ?? null;
    this.source_corpus = options.sourceCorpus ?? null;
    this.evidence_fields = Object.freeze([...(options.evidenceFields ?? [])]);
    this.master_registries = Object.freeze({ ...(options.masterRegistries ?? {}) });
  }

  public evaluate(
    record: Record<string, unknown>,
    options: {
      pageTexts?: Readonly<Record<number, string>> | null;
      failFast?: boolean;
    } = {},
  ): ThreeStageGateReport {
    const failFast = options.failFast ?? false;

    // Gate 1: SHAPE
    const shapeErrors: string[] = [];
    if (this.contract !== null) {
      try {
        validateTypedPayload(record, this.contract);
      } catch (err) {
        if (err instanceof StructuredContractError) {
          const vs = err.violations.length > 0 ? err.violations : [err.message];
          for (const v of vs) shapeErrors.push(`SHAPE_MODEL:${v}`);
        } else {
          shapeErrors.push(`SHAPE_MODEL:${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }

    for (const req of this.required_fields) {
      const vals = extractValuesAtPath(record, req);
      if (
        vals.length === 0 ||
        vals.every(([, v]) => v === null || v === undefined || (typeof v === "string" && !v.trim()))
      ) {
        shapeErrors.push(`SHAPE_MISSING_REQUIRED:${req}`);
      }
    }

    for (const [fld, expectedT] of Object.entries(this.field_types)) {
      for (const [loc, val] of extractValuesAtPath(record, fld)) {
        if (val === null || val === undefined) continue;
        if (typeof val === "boolean" && (expectedT === "number" || expectedT === "integer")) {
          shapeErrors.push(`SHAPE_BOOL_AS_NUMBER:${loc}`);
        } else if (!matchesFieldType(val, expectedT)) {
          shapeErrors.push(`SHAPE_TYPE_MISMATCH:${loc} got ${typeof val}`);
        }
      }
    }

    if (shapeErrors.length > 0 && failFast) {
      const frozenShape = Object.freeze(shapeErrors);
      return Object.freeze({
        passed: false,
        failed_stage: "shape",
        shape_errors: frozenShape,
        sanity_errors: Object.freeze([]),
        grounding_errors: Object.freeze([]),
        all_errors: frozenShape,
      });
    }

    // Gate 2: SANITY
    const sanityErrors: string[] = [];
    for (const [fld, bounds] of Object.entries(this.numeric_bounds)) {
      const minR = bounds.minValue !== undefined && bounds.minValue !== null ? parseRational(bounds.minValue) : null;
      const maxR = bounds.maxValue !== undefined && bounds.maxValue !== null ? parseRational(bounds.maxValue) : null;
      for (const [loc, val] of extractValuesAtPath(record, fld)) {
        if (val === null || val === undefined) continue;
        const r = parseRational(val);
        if (r === null) {
          sanityErrors.push(`SANITY_INVALID_NUMBER:${loc}=${JSON.stringify(val)}`);
          continue;
        }
        if (minR !== null && r.lt(minR)) {
          sanityErrors.push(`SANITY_BELOW_MIN:${loc}=${r.toString()} < ${minR.toString()}`);
        }
        if (maxR !== null && r.gt(maxR)) {
          sanityErrors.push(`SANITY_ABOVE_MAX:${loc}=${r.toString()} > ${maxR.toString()}`);
        }
      }
    }

    for (const dc of this.date_order_checks) {
      const eVals = extractValuesAtPath(record, dc.earlierField);
      const lVals = extractValuesAtPath(record, dc.laterField);
      const e0 = eVals[0]?.[1];
      const l0 = lVals[0]?.[1];
      if (e0 !== undefined && e0 !== null && l0 !== undefined && l0 !== null) {
        const dEarly = parseIsoDateMs(e0);
        const dLate = parseIsoDateMs(l0);
        if (dEarly === null || dLate === null) {
          sanityErrors.push(
            `SANITY_INVALID_DATE:${dc.earlierField}=${JSON.stringify(e0)},${dc.laterField}=${JSON.stringify(l0)}`,
          );
        } else if (dEarly > dLate) {
          sanityErrors.push(
            `SANITY_DATE_ORDER:${dc.earlierField}(${String(e0)}) > ${dc.laterField}(${String(l0)})`,
          );
        }
      }
    }

    if (this.required_non_empty_pages.length > 0) {
      const pages = options.pageTexts ?? {};
      for (const pIdx of this.required_non_empty_pages) {
        if (!String(pages[pIdx] ?? "").trim()) {
          sanityErrors.push(`SANITY_EMPTY_CRITICAL_PAGE:page_${pIdx}`);
        }
      }
    }

    if (this.arithmetic_check !== null) {
      for (const err of this.arithmetic_check(record)) {
        sanityErrors.push(`SANITY_ARITHMETIC:${err}`);
      }
    }

    if (sanityErrors.length > 0 && failFast) {
      const frozenShape = Object.freeze(shapeErrors);
      const frozenSanity = Object.freeze(sanityErrors);
      return Object.freeze({
        passed: false,
        failed_stage: shapeErrors.length > 0 ? "shape" : "sanity",
        shape_errors: frozenShape,
        sanity_errors: frozenSanity,
        grounding_errors: Object.freeze([]),
        all_errors: Object.freeze([...frozenShape, ...frozenSanity]),
      });
    }

    // Gate 3: GROUNDING
    const groundingErrors: string[] = [];
    if (this.source_corpus !== null) {
      for (const evPath of this.evidence_fields) {
        for (const [loc, val] of extractValuesAtPath(record, evPath)) {
          if (typeof val === "string" && val.trim()) {
            if (!this.source_corpus.includes(val.trim())) {
              groundingErrors.push(`GROUNDING_UNGROUNDED_QUOTE:${loc}`);
            }
          } else if (Array.isArray(val)) {
            for (let qIdx = 0; qIdx < val.length; qIdx += 1) {
              const q = val[qIdx];
              if (typeof q === "string" && q.trim() && !this.source_corpus.includes(q.trim())) {
                groundingErrors.push(`GROUNDING_UNGROUNDED_QUOTE:${loc}[${qIdx}]`);
              }
            }
          }
        }
      }
    }

    for (const [regPath, validSet] of Object.entries(this.master_registries)) {
      for (const [loc, val] of extractValuesAtPath(record, regPath)) {
        if (val === null || val === undefined || (typeof val === "string" && !val.trim())) {
          continue;
        }
        if (!validSet.has(String(val).trim())) {
          groundingErrors.push(
            `GROUNDING_MASTER_DATA_404:${loc}=${JSON.stringify(val)} not in authoritative registry.`,
          );
        }
      }
    }

    let failedStage: GateStageName | null = null;
    if (shapeErrors.length > 0) failedStage = "shape";
    else if (sanityErrors.length > 0) failedStage = "sanity";
    else if (groundingErrors.length > 0) failedStage = "grounding";

    const frozenShape = Object.freeze(shapeErrors);
    const frozenSanity = Object.freeze(sanityErrors);
    const frozenGround = Object.freeze(groundingErrors);
    return Object.freeze({
      passed: failedStage === null,
      failed_stage: failedStage,
      shape_errors: frozenShape,
      sanity_errors: frozenSanity,
      grounding_errors: frozenGround,
      all_errors: Object.freeze([...frozenShape, ...frozenSanity, ...frozenGround]),
    });
  }
}
