/**
 * Stage-3 Zero-Tolerance 4-Layer Cross-Verification (Route -> Dual Heterogeneous Models -> Math -> Diff HITL).
 */

import { Rational, type TypedSchemaContract } from "@meowai/core";

import { TerminalBusinessError } from "../../domain/errors.js";
import {
  type EscalationPayload,
  type ProviderName,
  RouteTarget,
  ServiceTier,
} from "../../domain/models.js";
import type { StructuredOutputPipeline } from "../structured/schema-and-repair.js";

export interface ExtractionModelSpec {
  readonly provider: ProviderName;
  readonly model: string;
  readonly system_prompt?: string;
  readonly label?: string;
}

function specDisplayName(spec: ExtractionModelSpec): string {
  return spec.label || `${spec.provider}:${spec.model}`;
}

export interface FieldDiffEntry {
  readonly field_path: string;
  readonly model_a_value: unknown;
  readonly model_b_value: unknown;
  readonly source_locator: string;
  readonly severity: "blocker" | "warning";
}

export interface CrossVerificationResult {
  readonly status: "verified" | "blocked_for_hitl";
  readonly doc_type: string;
  readonly merged_record: Record<string, unknown> | null;
  readonly record_a: Record<string, unknown>;
  readonly record_b: Record<string, unknown>;
  readonly diffs: readonly FieldDiffEntry[];
  readonly arithmetic_errors: readonly string[];
  readonly route_target: RouteTarget;
  readonly escalation: EscalationPayload | null;
  readonly models_used: readonly [string, string];
  readonly heterogeneous: boolean;
  renderDiffTable(): string;
}

const LEADING_ZERO_INT_RE = /^[+-]?0\d/;

function hasLeadingZeroIdentifier(val: unknown): boolean {
  if (typeof val !== "string") return false;
  const cleaned = val.trim().replaceAll(",", "");
  return LEADING_ZERO_INT_RE.test(cleaned);
}

function tryRational(val: unknown): Rational | null {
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
    const cleaned = val.trim().replaceAll(",", "");
    if (
      !cleaned ||
      LEADING_ZERO_INT_RE.test(cleaned) ||
      !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(cleaned)
    ) {
      return null;
    }
    try {
      return Rational.fromString(cleaned);
    } catch {
      return null;
    }
  }
  return null;
}

function absRational(r: Rational): Rational {
  return r.numerator < 0n ? Rational.of(-r.numerator, r.denominator) : r;
}

function escapeMarkdownCell(val: string): string {
  return val.replaceAll("\\", "\\\\").replaceAll("|", "\\|").replaceAll("`", "\\`").replaceAll("\n", " ");
}

function valuesEqual(
  a: unknown,
  b: unknown,
  tolerance: Rational,
  allowStringTolerance = false,
): boolean {
  if (typeof a === "boolean" || typeof b === "boolean") {
    return typeof a === typeof b && a === b;
  }
  if ((a === null || a === undefined) && (b === null || b === undefined)) return true;
  if (a === null || a === undefined || b === null || b === undefined) return false;
  if (hasLeadingZeroIdentifier(a) || hasLeadingZeroIdentifier(b)) {
    if (typeof a === "string" && typeof b === "string") {
      return a.trim().replace(/\s+/g, " ") === b.trim().replace(/\s+/g, " ");
    }
    return false;
  }
  const ra = tryRational(a);
  const rb = tryRational(b);
  if (ra !== null && rb !== null) {
    const bothStrings = typeof a === "string" && typeof b === "string";
    const effTol = bothStrings && !allowStringTolerance ? Rational.ZERO : tolerance;
    return absRational(ra.sub(rb)).lte(effTol);
  }
  if (typeof a === "string" && typeof b === "string") {
    return a.trim().replace(/\s+/g, " ") === b.trim().replace(/\s+/g, " ");
  }
  return a === b;
}

export function compareExtractedRecords(
  recordA: Readonly<Record<string, unknown>>,
  recordB: Readonly<Record<string, unknown>>,
  options: {
    numericTolerance?: Rational;
    ignoreFields?: ReadonlySet<string>;
    ignorePaths?: ReadonlySet<string>;
    numericFields?: ReadonlySet<string>;
    sourceLocators?: Readonly<Record<string, string>>;
  } = {},
): FieldDiffEntry[] {
  const tol = options.numericTolerance ?? Rational.of(1, 100);
  const ignore = options.ignoreFields ?? new Set(["evidence", "reason"]);
  const ignorePaths = options.ignorePaths ?? new Set<string>();
  const numericFields = options.numericFields ?? new Set<string>();
  const locators = options.sourceLocators ?? {};
  const diffs: FieldDiffEntry[] = [];

  const walk = (a: unknown, b: unknown, nodePath: string): void => {
    const leaf = nodePath.split(".").pop() ?? nodePath;
    if (ignorePaths.has(nodePath) || ignore.has(leaf)) return;
    if (
      a !== null &&
      typeof a === "object" &&
      !Array.isArray(a) &&
      b !== null &&
      typeof b === "object" &&
      !Array.isArray(b)
    ) {
      const objA = a as Record<string, unknown>;
      const objB = b as Record<string, unknown>;
      const keys = [...new Set([...Object.keys(objA), ...Object.keys(objB)])].sort();
      for (const k of keys) {
        const nextPath = nodePath ? `${nodePath}.${k}` : k;
        if (ignorePaths.has(nextPath) || ignore.has(k)) continue;
        walk(objA[k], objB[k], nextPath);
      }
      return;
    }
    if (Array.isArray(a) && Array.isArray(b)) {
      const maxLen = Math.max(a.length, b.length);
      for (let i = 0; i < maxLen; i += 1) {
        walk(a[i], b[i], `${nodePath}[${i}]`);
      }
      return;
    }
    const allowStringTol = numericFields.has(nodePath) || numericFields.has(leaf);
    if (!valuesEqual(a, b, tol, allowStringTol)) {
      diffs.push(
        Object.freeze({
          field_path: nodePath || "$",
          model_a_value: a ?? null,
          model_b_value: b ?? null,
          source_locator: locators[nodePath] ?? locators[leaf] ?? "",
          severity: "blocker",
        }),
      );
    }
  };

  walk(recordA, recordB, "");
  return diffs;
}

export class ZeroToleranceCrossVerifier {
  private readonly pipeA: StructuredOutputPipeline;
  private readonly pipeB: StructuredOutputPipeline;
  public readonly modelA: ExtractionModelSpec;
  public readonly modelB: ExtractionModelSpec;
  private readonly docClassifier: ((text: string) => Promise<string>) | null;
  private readonly specializedPrompts: Record<string, string>;
  private readonly heterogeneous: boolean;

  public constructor(options: {
    pipelineA: StructuredOutputPipeline;
    modelA: ExtractionModelSpec;
    modelB: ExtractionModelSpec;
    pipelineB?: StructuredOutputPipeline | null;
    docClassifier?: ((text: string) => Promise<string>) | null;
    specializedPrompts?: Readonly<Record<string, string>> | null;
    requireHeterogeneousModels?: boolean;
  }) {
    const normProvA = String(options.modelA.provider).trim().toLowerCase();
    const normProvB = String(options.modelB.provider).trim().toLowerCase();
    const normModA = options.modelA.model.trim().toLowerCase();
    const normModB = options.modelB.model.trim().toLowerCase();
    this.heterogeneous = normProvA !== normProvB || normModA !== normModB;
    if ((options.requireHeterogeneousModels ?? true) && !this.heterogeneous) {
      throw new TerminalBusinessError(
        `Zero-tolerance cross-verification requires two distinct heterogeneous models (got identical '${specDisplayName(options.modelA)}').`,
        { errorCode: "HOMOGENEOUS_CROSS_VERIFY_FORBIDDEN" },
      );
    }
    this.pipeA = options.pipelineA;
    this.pipeB = options.pipelineB ?? options.pipelineA;
    this.modelA = options.modelA;
    this.modelB = options.modelB;
    this.docClassifier = options.docClassifier ?? null;
    this.specializedPrompts = { ...(options.specializedPrompts ?? {}) };
  }

  public async verifyAndExtract<T extends Record<string, unknown>>(options: {
    documentText: string;
    contract: TypedSchemaContract<T>;
    docType?: string | null;
    defaultSystemPrompt?: string;
    arithmeticVerifier?: ((rec: Record<string, unknown>) => readonly string[]) | null;
    numericTolerance?: Rational;
    ignoreFields?: ReadonlySet<string>;
    sourceLocators?: Readonly<Record<string, string>>;
    textVerbosity?: "low" | "medium" | "high" | null;
    maxTokens?: number;
    serviceTier?: ServiceTier;
  }): Promise<CrossVerificationResult> {
    const resolvedDocType =
      options.docType ?? (this.docClassifier ? await this.docClassifier(options.documentText) : "generic");
    const basePrompt =
      this.specializedPrompts[resolvedDocType] ??
      options.defaultSystemPrompt ??
      "Extract all fields accurately. Use null when evidence is absent.";
    const promptA = this.modelA.system_prompt || basePrompt;
    const promptB = this.modelB.system_prompt || basePrompt;

    const [resA, resB] = await Promise.all([
      this.pipeA.extractTyped({
        provider: this.modelA.provider,
        model: this.modelA.model,
        systemPrompt: promptA,
        userPrompt: options.documentText,
        contract: options.contract,
        textVerbosity: options.textVerbosity ?? "low",
        maxTokens: options.maxTokens ?? 512,
        serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
      }),
      this.pipeB.extractTyped({
        provider: this.modelB.provider,
        model: this.modelB.model,
        systemPrompt: promptB,
        userPrompt: options.documentText,
        contract: options.contract,
        textVerbosity: options.textVerbosity ?? "low",
        maxTokens: options.maxTokens ?? 512,
        serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
      }),
    ]);

    const dictA = { ...resA.parsed };
    const dictB = { ...resB.parsed };
    const diffs = compareExtractedRecords(dictA, dictB, {
      numericTolerance: options.numericTolerance,
      ignoreFields: options.ignoreFields,
      sourceLocators: options.sourceLocators,
    });
    const mathErrors: string[] = [];
    if (options.arithmeticVerifier) {
      mathErrors.push(...options.arithmeticVerifier(dictA));
      for (const err of options.arithmeticVerifier(dictB)) {
        const tagged = `[model_b] ${err}`;
        if (!mathErrors.includes(tagged)) mathErrors.push(tagged);
      }
    }

    const modelsUsed: readonly [string, string] = [
      specDisplayName(this.modelA),
      specDisplayName(this.modelB),
    ];
    const renderDiffTable = (): string => {
      if (diffs.length === 0) return "(no field discrepancies)";
      const lines = [
        `| Field | ${escapeMarkdownCell(modelsUsed[0])} | ${escapeMarkdownCell(modelsUsed[1])} | Locator | Severity |`,
        "| :--- | :--- | :--- | :--- | :--- |",
      ];
      for (const d of diffs) {
        lines.push(
          `| \`${escapeMarkdownCell(d.field_path)}\` | \`${escapeMarkdownCell(JSON.stringify(d.model_a_value))}\` | \`${escapeMarkdownCell(JSON.stringify(d.model_b_value))}\` | ${escapeMarkdownCell(d.source_locator || "-")} | ${d.severity} |`,
        );
      }
      return lines.join("\n");
    };

    if (diffs.length > 0 || mathErrors.length > 0) {
      const facts = [
        `doc_type=${resolvedDocType}`,
        `models=${modelsUsed[0]} || ${modelsUsed[1]}`,
        `field_diffs=${diffs.length}`,
        `arithmetic_errors=${mathErrors.length}`,
      ];
      if (diffs.length > 0) {
        facts.push(`diff_fields=${diffs.slice(0, 5).map((d) => d.field_path).join(",")}`);
      }
      return Object.freeze({
        status: "blocked_for_hitl" as const,
        doc_type: resolvedDocType,
        merged_record: null,
        record_a: dictA,
        record_b: dictB,
        diffs: Object.freeze(diffs),
        arithmetic_errors: Object.freeze(mathErrors),
        route_target: RouteTarget.HUMAN_REVIEW,
        escalation: Object.freeze({
          verified_facts: Object.freeze(facts),
          blocker: "Dual heterogeneous extraction discrepancy or deterministic arithmetic mismatch.",
          options: Object.freeze([
            "Inspect localized diff table & confirm authoritative values",
            "Reject document for re-scan",
          ] as const),
          anonymized: true,
        }),
        models_used: modelsUsed,
        heterogeneous: this.heterogeneous,
        renderDiffTable,
      });
    }

    return Object.freeze({
      status: "verified" as const,
      doc_type: resolvedDocType,
      merged_record: dictA,
      record_a: dictA,
      record_b: dictB,
      diffs: Object.freeze([]),
      arithmetic_errors: Object.freeze([]),
      route_target: RouteTarget.DIRECT_ANSWER,
      escalation: null,
      models_used: modelsUsed,
      heterogeneous: this.heterogeneous,
      renderDiffTable,
    });
  }
}
