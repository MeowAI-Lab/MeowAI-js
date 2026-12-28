/**
 * Stage-4 Offline Policy Compiler + Pure-TS 0-LLM Deterministic Compliance Rule Engine.
 */

import fs from "node:fs";
import path from "node:path";

import { Rational } from "@meowai/core";
import { z } from "zod";

import { TerminalBusinessError } from "../../domain/errors.js";
import { sha256Hex } from "../../domain/ports.js";

export type RuleOperator =
  | "required"
  | "eq"
  | "neq"
  | "lte"
  | "gte"
  | "in"
  | "not_in"
  | "regex_forbid"
  | "judged_field"
  | "field_eq"
  | "field_neq"
  | "field_lte"
  | "field_gte";

export type ConditionOperator = "eq" | "neq" | "lte" | "gte" | "in" | "not_in";

const RuleConditionSchema = z
  .object({
    field: z.string(),
    operator: z.enum(["eq", "neq", "lte", "gte", "in", "not_in"]),
    value: z.unknown().optional(),
  })
  .strict();

export interface RuleCondition {
  readonly field: string;
  readonly operator: ConditionOperator;
  readonly value: unknown;
}

const ComplianceRuleSpecSchema = z
  .object({
    rule_id: z.string(),
    clause_ref: z.string(),
    field: z.string(),
    operator: z.enum([
      "required",
      "eq",
      "neq",
      "lte",
      "gte",
      "in",
      "not_in",
      "regex_forbid",
      "judged_field",
      "field_eq",
      "field_neq",
      "field_lte",
      "field_gte",
    ]),
    value: z.unknown().optional(),
    severity: z.enum(["blocker", "warning"]).optional().default("blocker"),
    description: z.string().optional().default(""),
    when: z.array(RuleConditionSchema).optional().default([]),
  })
  .strict();

const CompiledPolicyBundleSchema = z
  .object({
    policy_id: z.string(),
    version: z.string(),
    rules: z.array(ComplianceRuleSpecSchema),
    policy_sha256: z.string(),
  })
  .strict();

export interface ComplianceRuleSpec {
  readonly rule_id: string;
  readonly clause_ref: string;
  readonly field: string;
  readonly operator: RuleOperator;
  readonly value: unknown;
  readonly severity: "blocker" | "warning";
  readonly description: string;
  readonly when: readonly RuleCondition[];
}

export interface CompiledPolicyBundle {
  readonly policy_id: string;
  readonly version: string;
  readonly rules: readonly ComplianceRuleSpec[];
  readonly policy_sha256: string;
}

export interface RuleAssertionOutcome {
  readonly rule_id: string;
  readonly clause_ref: string;
  readonly field: string;
  readonly status:
    | "pass"
    | "fail"
    | "missing_field"
    | "needs_human_judgment"
    | "not_applicable";
  readonly observed_value: unknown;
  readonly detail: string;
}

export interface ComplianceEvaluationResult {
  readonly policy_id: string;
  readonly policy_version: string;
  readonly policy_sha256: string;
  readonly verdict: "pass" | "reject" | "needs_review";
  readonly llm_calls_used: number;
  readonly assertions: readonly RuleAssertionOutcome[];
}

export interface UncompilableClause {
  readonly clause_ref: string;
  readonly source_text: string;
  readonly reason: string;
}

export interface PolicyCompilationOutcome {
  readonly bundle: CompiledPolicyBundle;
  readonly judged_fields: readonly string[];
  readonly uncompilable_clauses: readonly UncompilableClause[];
  readonly warnings: readonly string[];
}

export type NaturalLanguageCompilerFn = (
  policyText: string,
) => Promise<Record<string, unknown>>;

function toComparableRational(val: unknown): Rational {
  if (val === null || val === undefined || typeof val === "boolean" || typeof val === "symbol") {
    throw new Error("Non-numeric value cannot be converted to Rational");
  }
  if (val instanceof Rational) {
    return val;
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new Error("Non-finite number cannot be converted to Rational");
    }
    return Rational.fromString(String(val));
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) {
      throw new Error("Empty string cannot be converted to Rational");
    }
    return Rational.fromString(trimmed);
  }
  throw new Error("Unsupported type for numeric comparison");
}

function strictEqual(a: unknown, b: unknown): boolean {
  if (typeof a === "boolean" || typeof b === "boolean") {
    return typeof a === typeof b && a === b;
  }
  return a === b;
}

function computeBundleDigest(
  policyId: string,
  version: string,
  rules: readonly ComplianceRuleSpec[],
): string {
  return sha256Hex({
    policy_id: policyId,
    version,
    rules,
  });
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortKeysDeep((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

const NL_CLAUSE_LINE_RE = /^(?:(§[0-9A-Za-z._-]+|R[0-9A-Za-z._-]+)\s*[:：]\s*)?(.+)$/;
const NL_REQUIRED_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s+required$/i;
const NL_JUDGED_RE = /^(?:subjective\s+)?([A-Za-z_][A-Za-z0-9_]*)\s+judged(?:\s*[:：]\s*(.+))?$/i;
const NL_CMP_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*(<=|>=|==|!=)\s*(.+)$/;
const NL_FORBID_REGEX_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s+forbid\s+regex\s+["'](.+)["']$/i;
const NL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function parseDeterministicNlPolicy(policyText: string): Record<string, unknown> {
  const rules: Array<Record<string, unknown>> = [];
  const uncompilable: Array<Record<string, string>> = [];
  let idx = 0;

  for (const rawLine of policyText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    idx += 1;
    const m = NL_CLAUSE_LINE_RE.exec(line);
    const clauseRef = (m && m[1] ? m[1] : `§${idx}`).trim();
    const body = (m && m[2] ? m[2] : line).trim();
    const ruleId = `R${String(idx).padStart(2, "0")}`;

    const rm = NL_REQUIRED_RE.exec(body);
    if (rm) {
      rules.push({
        rule_id: ruleId,
        clause_ref: clauseRef,
        field: rm[1]!,
        operator: "required",
      });
      continue;
    }

    const jm = NL_JUDGED_RE.exec(body);
    if (jm) {
      rules.push({
        rule_id: ruleId,
        clause_ref: clauseRef,
        field: jm[1]!,
        operator: "judged_field",
        description: (jm[2] ?? body).trim(),
      });
      continue;
    }

    const fm = NL_FORBID_REGEX_RE.exec(body);
    if (fm) {
      rules.push({
        rule_id: ruleId,
        clause_ref: clauseRef,
        field: fm[1]!,
        operator: "regex_forbid",
        value: fm[2]!,
      });
      continue;
    }

    const cm = NL_CMP_RE.exec(body);
    if (cm) {
      const fld = cm[1]!;
      const opSym = cm[2]!;
      const rhs = cm[3]!.trim();

      if (
        (rhs.startsWith('"') && rhs.endsWith('"')) ||
        (rhs.startsWith("'") && rhs.endsWith("'"))
      ) {
        const strVal = rhs.slice(1, -1);
        if (opSym === "==" || opSym === "!=") {
          rules.push({
            rule_id: ruleId,
            clause_ref: clauseRef,
            field: fld,
            operator: opSym === "==" ? "eq" : "neq",
            value: strVal,
          });
          continue;
        }
      }

      if (NL_IDENT_RE.test(rhs) && rhs.toLowerCase() !== "true" && rhs.toLowerCase() !== "false") {
        const opMap: Record<string, RuleOperator> = {
          "<=": "field_lte",
          ">=": "field_gte",
          "==": "field_eq",
          "!=": "field_neq",
        };
        rules.push({
          rule_id: ruleId,
          clause_ref: clauseRef,
          field: fld,
          operator: opMap[opSym]!,
          value: rhs,
        });
        continue;
      }

      try {
        toComparableRational(rhs);
        const opMap: Record<string, RuleOperator> = {
          "<=": "lte",
          ">=": "gte",
          "==": "eq",
          "!=": "neq",
        };
        rules.push({
          rule_id: ruleId,
          clause_ref: clauseRef,
          field: fld,
          operator: opMap[opSym]!,
          value: rhs,
        });
        continue;
      } catch {
        // fall through to uncompilable
      }
    }

    uncompilable.push({
      clause_ref: clauseRef,
      source_text: body,
      reason:
        "Ambiguous or non-formalized policy wording; clarify threshold/field or mark as judged_field.",
    });
  }

  return { rules, uncompilable_clauses: uncompilable };
}

export class OfflinePolicyCompiler {
  /**
   * Compiles policy specs offline into validated, immutable, hash-pinned JSON rule bundles.
   */
  public compile(options: {
    policyId: string;
    version: string;
    rawRules: ReadonlyArray<Record<string, unknown>>;
  }): CompiledPolicyBundle {
    if (options.rawRules.length === 0) {
      throw new TerminalBusinessError("Policy bundle cannot have 0 rules.", {
        errorCode: "EMPTY_POLICY",
      });
    }
    const compiled: ComplianceRuleSpec[] = [];
    const seenIds = new Set<string>();
    const unconditionalLower = new Map<string, Rational>();
    const unconditionalUpper = new Map<string, Rational>();

    for (const raw of options.rawRules) {
      const parsed = ComplianceRuleSpecSchema.safeParse(raw);
      if (!parsed.success) {
        const msg = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
        throw new TerminalBusinessError(`Invalid policy rule spec: ${msg}`, {
          errorCode: "INVALID_RULE_SPEC",
        });
      }
      const data = parsed.data;
      const spec: ComplianceRuleSpec = Object.freeze({
        rule_id: data.rule_id,
        clause_ref: data.clause_ref,
        field: data.field,
        operator: data.operator,
        value: data.value !== undefined ? data.value : null,
        severity: data.severity,
        description: data.description,
        when: Object.freeze(
          data.when.map((c) =>
            Object.freeze({
              field: c.field,
              operator: c.operator,
              value: c.value !== undefined ? c.value : null,
            }),
          ),
        ),
      });
      if (seenIds.has(spec.rule_id)) {
        throw new TerminalBusinessError(
          `Duplicate rule_id '${spec.rule_id}' in policy '${options.policyId}'.`,
          { errorCode: "DUPLICATE_RULE_ID" },
        );
      }
      OfflinePolicyCompiler.validateRuleStatic(spec);

      if (spec.when.length === 0 && spec.severity === "blocker") {
        if (spec.operator === "gte") {
          const r = toComparableRational(spec.value);
          const prev = unconditionalLower.get(spec.field);
          unconditionalLower.set(spec.field, prev === undefined || r.gt(prev) ? r : prev);
        } else if (spec.operator === "lte") {
          const r = toComparableRational(spec.value);
          const prev = unconditionalUpper.get(spec.field);
          unconditionalUpper.set(spec.field, prev === undefined || r.lt(prev) ? r : prev);
        }
      }

      seenIds.add(spec.rule_id);
      compiled.push(spec);
    }

    for (const [fld, lo] of unconditionalLower.entries()) {
      const hi = unconditionalUpper.get(fld);
      if (hi !== undefined && lo.gt(hi)) {
        throw new TerminalBusinessError(
          `Contradictory policy bounds on field '${fld}': requires >= ${lo.toString()} AND <= ${hi.toString()}.`,
          { errorCode: "CONTRADICTORY_POLICY_RULES" },
        );
      }
    }

    const digest = computeBundleDigest(options.policyId, options.version, compiled);
    return Object.freeze({
      policy_id: options.policyId,
      version: options.version,
      rules: Object.freeze(compiled),
      policy_sha256: digest,
    });
  }

  private static validateRuleStatic(spec: ComplianceRuleSpec): void {
    if (spec.operator === "regex_forbid") {
      if (typeof spec.value !== "string" || !spec.value) {
        throw new TerminalBusinessError(
          `Rule '${spec.rule_id}' requires non-empty regex pattern.`,
          { errorCode: "INVALID_RULE_REGEX" },
        );
      }
      try {
        new RegExp(spec.value);
      } catch (err) {
        throw new TerminalBusinessError(
          `Uncompilable regex in rule '${spec.rule_id}': ${err instanceof Error ? err.message : String(err)}`,
          { errorCode: "INVALID_RULE_REGEX" },
        );
      }
    } else if (spec.operator === "lte" || spec.operator === "gte") {
      try {
        toComparableRational(spec.value);
      } catch (err) {
        throw new TerminalBusinessError(
          `Rule '${spec.rule_id}' requires a valid finite numeric threshold for '${spec.operator}': ${err instanceof Error ? err.message : String(err)}`,
          { errorCode: "INVALID_RULE_THRESHOLD" },
        );
      }
    } else if (spec.operator === "in" || spec.operator === "not_in") {
      if (!Array.isArray(spec.value) || spec.value.length === 0) {
        throw new TerminalBusinessError(
          `Rule '${spec.rule_id}' requires a non-empty list for '${spec.operator}'.`,
          { errorCode: "INVALID_RULE_LIST" },
        );
      }
    } else if (
      spec.operator === "field_eq" ||
      spec.operator === "field_neq" ||
      spec.operator === "field_lte" ||
      spec.operator === "field_gte"
    ) {
      const target = typeof spec.value === "string" ? spec.value.trim() : "";
      if (!target) {
        throw new TerminalBusinessError(
          `Rule '${spec.rule_id}' requires a non-empty target field name for '${spec.operator}'.`,
          { errorCode: "INVALID_CROSS_FIELD_TARGET" },
        );
      }
      if (target === spec.field) {
        throw new TerminalBusinessError(
          `Rule '${spec.rule_id}' cannot compare field '${spec.field}' against itself.`,
          { errorCode: "SELF_REFERENTIAL_RULE" },
        );
      }
    }

    for (const cond of spec.when) {
      if (cond.operator === "lte" || cond.operator === "gte") {
        try {
          toComparableRational(cond.value);
        } catch (err) {
          throw new TerminalBusinessError(
            `Condition on rule '${spec.rule_id}' requires numeric value for '${cond.operator}': ${err instanceof Error ? err.message : String(err)}`,
            { errorCode: "INVALID_CONDITION_THRESHOLD" },
          );
        }
      } else if (
        (cond.operator === "in" || cond.operator === "not_in") &&
        (!Array.isArray(cond.value) || cond.value.length === 0)
      ) {
        throw new TerminalBusinessError(
          `Condition on rule '${spec.rule_id}' requires non-empty list for '${cond.operator}'.`,
          { errorCode: "INVALID_CONDITION_LIST" },
        );
      }
    }
  }

  public async compileFromNaturalLanguage(options: {
    policyId: string;
    version: string;
    policyText: string;
    nlCompilerFn?: NaturalLanguageCompilerFn | null;
    strictRejectUncompilable?: boolean;
  }): Promise<PolicyCompilationOutcome> {
    const rawOut = options.nlCompilerFn
      ? await options.nlCompilerFn(options.policyText)
      : parseDeterministicNlPolicy(options.policyText);

    const rawRules = Array.isArray(rawOut["rules"])
      ? (rawOut["rules"] as Array<Record<string, unknown>>)
      : [];
    const rawUncomp = Array.isArray(rawOut["uncompilable_clauses"])
      ? (rawOut["uncompilable_clauses"] as Array<Record<string, unknown>>)
      : [];

    const uncompilable: UncompilableClause[] = rawUncomp
      .filter((c) => c !== null && typeof c === "object")
      .map((c) =>
        Object.freeze({
          clause_ref: String(c["clause_ref"] ?? "?"),
          source_text: String(c["source_text"] ?? ""),
          reason: String(c["reason"] ?? "Uncompilable policy clause"),
        }),
      );

    if (options.strictRejectUncompilable && uncompilable.length > 0) {
      const refs = uncompilable.map((c) => c.clause_ref).join(", ");
      throw new TerminalBusinessError(
        `Policy '${options.policyId}@${options.version}' contains uncompilable clauses (${refs}); revise policy wording.`,
        { errorCode: "UNCOMPILABLE_POLICY_CLAUSES" },
      );
    }

    const bundle = this.compile({
      policyId: options.policyId,
      version: options.version,
      rawRules,
    });
    const judgedFields = Object.freeze(
      bundle.rules.filter((r) => r.operator === "judged_field").map((r) => r.field),
    );
    const warnings = Object.freeze(
      uncompilable.map((c) => `Uncompilable clause ${c.clause_ref}: ${c.reason}`),
    );
    return Object.freeze({
      bundle,
      judged_fields: judgedFields,
      uncompilable_clauses: Object.freeze(uncompilable),
      warnings,
    });
  }

  public static saveCanonicalJson(bundle: CompiledPolicyBundle, filePath: string): void {
    const sortedRules = [...bundle.rules].sort((a, b) => a.rule_id.localeCompare(b.rule_id));
    const canonicalDigest = computeBundleDigest(bundle.policy_id, bundle.version, sortedRules);
    const payload = sortKeysDeep({
      policy_id: bundle.policy_id,
      version: bundle.version,
      policy_sha256: canonicalDigest,
      rules: sortedRules,
    });
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmpPath = `${filePath}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
    fs.renameSync(tmpPath, filePath);
  }

  public static loadCanonicalJson(filePath: string): CompiledPolicyBundle {
    const raw: unknown = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const parsed = CompiledPolicyBundleSchema.safeParse(raw);
    if (!parsed.success) {
      const msg = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
      throw new TerminalBusinessError(`Invalid policy bundle JSON: ${msg}`, {
        errorCode: "INVALID_POLICY_BUNDLE",
      });
    }
    const rules: ComplianceRuleSpec[] = parsed.data.rules.map((data) =>
      Object.freeze({
        rule_id: data.rule_id,
        clause_ref: data.clause_ref,
        field: data.field,
        operator: data.operator,
        value: data.value !== undefined ? data.value : null,
        severity: data.severity,
        description: data.description,
        when: Object.freeze(
          data.when.map((c) =>
            Object.freeze({
              field: c.field,
              operator: c.operator,
              value: c.value !== undefined ? c.value : null,
            }),
          ),
        ),
      }),
    );
    const expected = computeBundleDigest(parsed.data.policy_id, parsed.data.version, rules);
    if (expected !== parsed.data.policy_sha256) {
      throw new TerminalBusinessError(
        `Policy bundle SHA-256 mismatch for '${parsed.data.policy_id}@${parsed.data.version}': file may have been tampered.`,
        { errorCode: "POLICY_INTEGRITY_MISMATCH" },
      );
    }
    return Object.freeze({
      policy_id: parsed.data.policy_id,
      version: parsed.data.version,
      rules: Object.freeze(rules),
      policy_sha256: parsed.data.policy_sha256,
    });
  }

  public static diffPolicyBundles(
    oldBundle: CompiledPolicyBundle,
    newBundle: CompiledPolicyBundle,
  ): Record<string, unknown> {
    const oldMap = new Map(oldBundle.rules.map((r) => [r.rule_id, r]));
    const newMap = new Map(newBundle.rules.map((r) => [r.rule_id, r]));
    const added = [...newMap.keys()]
      .filter((k) => !oldMap.has(k))
      .sort()
      .map((k) => newMap.get(k)!);
    const removed = [...oldMap.keys()]
      .filter((k) => !newMap.has(k))
      .sort()
      .map((k) => oldMap.get(k)!);
    const modified = [...oldMap.keys()]
      .filter((k) => newMap.has(k))
      .sort()
      .filter(
        (k) =>
          JSON.stringify(sortKeysDeep(oldMap.get(k))) !==
          JSON.stringify(sortKeysDeep(newMap.get(k))),
      )
      .map((k) => ({ rule_id: k, old: oldMap.get(k)!, new: newMap.get(k)! }));
    return {
      policy_id: newBundle.policy_id,
      old_version: oldBundle.version,
      new_version: newBundle.version,
      added,
      removed,
      modified,
      has_changes: added.length > 0 || removed.length > 0 || modified.length > 0,
    };
  }
}

export class ZeroLlmComplianceEngine {
  /**
   * 0-LLM deterministic rule evaluator: 100% auditable, $0 historical re-audit, missing field -> needs_review.
   */
  public evaluate(options: {
    record: Record<string, unknown>;
    bundle: CompiledPolicyBundle;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
  }): ComplianceEvaluationResult {
    const outcomes: RuleAssertionOutcome[] = [];
    let hasBlockerFail = false;
    let hasNeedsReview = false;
    const overrides = options.judgedOverrides ?? {};

    for (const rule of options.bundle.rules) {
      if (
        rule.when.length > 0 &&
        !ZeroLlmComplianceEngine.conditionsMet(rule.when, options.record)
      ) {
        outcomes.push(
          Object.freeze({
            rule_id: rule.rule_id,
            clause_ref: rule.clause_ref,
            field: rule.field,
            status: "not_applicable",
            observed_value: Object.prototype.hasOwnProperty.call(options.record, rule.field)
              ? options.record[rule.field]
              : null,
            detail: "Rule preconditions (`when`) not matched; skipped deterministically.",
          }),
        );
        continue;
      }

      const hasOwn = Object.prototype.hasOwnProperty.call(options.record, rule.field);
      const val = hasOwn ? options.record[rule.field] : undefined;
      const present = hasOwn && val !== null && val !== undefined;

      if (rule.operator === "judged_field") {
        const overrideKey = Object.prototype.hasOwnProperty.call(overrides, rule.rule_id)
          ? rule.rule_id
          : Object.prototype.hasOwnProperty.call(overrides, rule.field)
            ? rule.field
            : null;
        if (overrideKey !== null) {
          const passedJ = Boolean(overrides[overrideKey]);
          if (passedJ) {
            outcomes.push(
              Object.freeze({
                rule_id: rule.rule_id,
                clause_ref: rule.clause_ref,
                field: rule.field,
                status: "pass",
                observed_value: val !== undefined ? val : null,
                detail: `Subjective clause resolved as PASS via judged_override '${overrideKey}'.`,
              }),
            );
          } else {
            if (rule.severity === "blocker") {
              hasBlockerFail = true;
            } else {
              hasNeedsReview = true;
            }
            outcomes.push(
              Object.freeze({
                rule_id: rule.rule_id,
                clause_ref: rule.clause_ref,
                field: rule.field,
                status: "fail",
                observed_value: val !== undefined ? val : null,
                detail: `Subjective clause resolved as FAIL via judged_override '${overrideKey}'.`,
              }),
            );
          }
          continue;
        }

        hasNeedsReview = true;
        outcomes.push(
          Object.freeze({
            rule_id: rule.rule_id,
            clause_ref: rule.clause_ref,
            field: rule.field,
            status: "needs_human_judgment",
            observed_value: val !== undefined ? val : null,
            detail: `Subjective clause requires reviewer/System-1 verification: ${rule.description}`,
          }),
        );
        continue;
      }

      let passed: boolean;
      let detail: string;
      if (
        rule.operator === "field_eq" ||
        rule.operator === "field_neq" ||
        rule.operator === "field_lte" ||
        rule.operator === "field_gte"
      ) {
        const otherField = typeof rule.value === "string" ? rule.value.trim() : "";
        const otherHasOwn =
          otherField !== "" && Object.prototype.hasOwnProperty.call(options.record, otherField);
        const otherVal = otherHasOwn ? options.record[otherField] : undefined;
        const otherPresent = otherHasOwn && otherVal !== null && otherVal !== undefined;
        if (!present || !otherPresent) {
          hasNeedsReview = true;
          outcomes.push(
            Object.freeze({
              rule_id: rule.rule_id,
              clause_ref: rule.clause_ref,
              field: rule.field,
              status: "missing_field",
              observed_value: val !== undefined ? val : null,
              detail: `Cross-field rule requires both '${rule.field}' and '${otherField}'; escalating.`,
            }),
          );
          continue;
        }
        [passed, detail] = ZeroLlmComplianceEngine.evalCrossFieldOperator(rule, val, otherVal);
      } else {
        if (!present || (typeof val === "string" && !val.trim())) {
          hasNeedsReview = true;
          outcomes.push(
            Object.freeze({
              rule_id: rule.rule_id,
              clause_ref: rule.clause_ref,
              field: rule.field,
              status: "missing_field",
              observed_value: val !== undefined ? val : null,
              detail: `Field '${rule.field}' missing; never fabricate — escalate to human review.`,
            }),
          );
          continue;
        }
        [passed, detail] = ZeroLlmComplianceEngine.evalOperator(rule, val);
      }

      if (passed) {
        outcomes.push(
          Object.freeze({
            rule_id: rule.rule_id,
            clause_ref: rule.clause_ref,
            field: rule.field,
            status: "pass",
            observed_value: val,
            detail,
          }),
        );
      } else {
        if (rule.severity === "blocker") {
          hasBlockerFail = true;
        } else {
          hasNeedsReview = true;
        }
        outcomes.push(
          Object.freeze({
            rule_id: rule.rule_id,
            clause_ref: rule.clause_ref,
            field: rule.field,
            status: "fail",
            observed_value: val,
            detail,
          }),
        );
      }
    }

    const verdict: "pass" | "reject" | "needs_review" = hasBlockerFail
      ? "reject"
      : hasNeedsReview
        ? "needs_review"
        : "pass";
    return Object.freeze({
      policy_id: options.bundle.policy_id,
      policy_version: options.bundle.version,
      policy_sha256: options.bundle.policy_sha256,
      verdict,
      llm_calls_used: 0,
      assertions: Object.freeze(outcomes),
    });
  }

  public reauditBatch(options: {
    records: ReadonlyArray<Record<string, unknown>>;
    bundle: CompiledPolicyBundle;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
  }): ComplianceEvaluationResult[] {
    return options.records.map((record) =>
      this.evaluate({
        record,
        bundle: options.bundle,
        judgedOverrides: options.judgedOverrides,
      }),
    );
  }

  public reauditDiff(options: {
    records: ReadonlyArray<Record<string, unknown>>;
    oldBundle: CompiledPolicyBundle;
    newBundle: CompiledPolicyBundle;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
  }): Record<string, unknown> {
    const oldResults = this.reauditBatch({
      records: options.records,
      bundle: options.oldBundle,
      judgedOverrides: options.judgedOverrides,
    });
    const newResults = this.reauditBatch({
      records: options.records,
      bundle: options.newBundle,
      judgedOverrides: options.judgedOverrides,
    });
    const changes: Array<Record<string, unknown>> = [];
    for (let i = 0; i < options.records.length; i += 1) {
      const oRes = oldResults[i]!;
      const nRes = newResults[i]!;
      if (oRes.verdict !== nRes.verdict) {
        changes.push({
          record_index: i,
          old_verdict: oRes.verdict,
          new_verdict: nRes.verdict,
          old_policy_version: options.oldBundle.version,
          new_policy_version: options.newBundle.version,
        });
      }
    }
    return {
      total_records: options.records.length,
      changed_count: changes.length,
      unchanged_count: options.records.length - changes.length,
      llm_calls_used: 0,
      changes,
    };
  }

  private static conditionsMet(
    conditions: readonly RuleCondition[],
    record: Record<string, unknown>,
  ): boolean {
    for (const cond of conditions) {
      if (!Object.prototype.hasOwnProperty.call(record, cond.field)) return false;
      const val = record[cond.field];
      if (val === null || val === undefined) return false;
      if (cond.operator === "eq" && !strictEqual(val, cond.value)) return false;
      if (cond.operator === "neq" && strictEqual(val, cond.value)) return false;
      if (cond.operator === "lte") {
        try {
          if (!toComparableRational(val).lte(toComparableRational(cond.value))) return false;
        } catch {
          return false;
        }
      }
      if (cond.operator === "gte") {
        try {
          if (!toComparableRational(val).gte(toComparableRational(cond.value))) return false;
        } catch {
          return false;
        }
      }
      if (cond.operator === "in") {
        const list = Array.isArray(cond.value) ? cond.value : [];
        if (!list.some((item) => strictEqual(val, item))) return false;
      }
      if (cond.operator === "not_in") {
        const list = Array.isArray(cond.value) ? cond.value : [];
        if (list.some((item) => strictEqual(val, item))) return false;
      }
    }
    return true;
  }

  private static evalCrossFieldOperator(
    rule: ComplianceRuleSpec,
    val: unknown,
    otherVal: unknown,
  ): [boolean, string] {
    const op = rule.operator;
    const otherName = String(rule.value);
    if (op === "field_eq") {
      return [
        strictEqual(val, otherVal),
        `${rule.field}(${JSON.stringify(val)}) == ${otherName}(${JSON.stringify(otherVal)})`,
      ];
    }
    if (op === "field_neq") {
      return [
        !strictEqual(val, otherVal),
        `${rule.field}(${JSON.stringify(val)}) != ${otherName}(${JSON.stringify(otherVal)})`,
      ];
    }
    try {
      const r1 = toComparableRational(val);
      const r2 = toComparableRational(otherVal);
      const ok = op === "field_lte" ? r1.lte(r2) : r1.gte(r2);
      const sym = op === "field_lte" ? "<=" : ">=";
      return [ok, `${rule.field}(${String(val)}) ${sym} ${otherName}(${String(otherVal)})`];
    } catch {
      if (typeof val === "string" && typeof otherVal === "string") {
        const ok = op === "field_lte" ? val <= otherVal : val >= otherVal;
        const sym = op === "field_lte" ? "<=" : ">=";
        return [
          ok,
          `${rule.field}(${JSON.stringify(val)}) ${sym} ${otherName}(${JSON.stringify(otherVal)})`,
        ];
      }
      return [
        false,
        `Incomparable cross-field values: ${rule.field}=${JSON.stringify(val)}, ${otherName}=${JSON.stringify(otherVal)}`,
      ];
    }
  }

  private static evalOperator(rule: ComplianceRuleSpec, val: unknown): [boolean, string] {
    const op = rule.operator;
    if (op === "required") {
      return [true, `Field '${rule.field}' present.`];
    }
    if (op === "eq") {
      const ok = strictEqual(val, rule.value);
      return [ok, `${JSON.stringify(val)} == ${JSON.stringify(rule.value)}`];
    }
    if (op === "neq") {
      const ok = !strictEqual(val, rule.value);
      return [ok, `${JSON.stringify(val)} != ${JSON.stringify(rule.value)}`];
    }
    if (op === "lte") {
      try {
        const ok = toComparableRational(val).lte(toComparableRational(rule.value));
        return [ok, `${String(val)} <= ${String(rule.value)}`];
      } catch {
        return [
          false,
          `Non-numeric value ${JSON.stringify(val)} cannot satisfy <= ${String(rule.value)}`,
        ];
      }
    }
    if (op === "gte") {
      try {
        const ok = toComparableRational(val).gte(toComparableRational(rule.value));
        return [ok, `${String(val)} >= ${String(rule.value)}`];
      } catch {
        return [
          false,
          `Non-numeric value ${JSON.stringify(val)} cannot satisfy >= ${String(rule.value)}`,
        ];
      }
    }
    if (op === "in") {
      const allowed = Array.isArray(rule.value) ? rule.value : [];
      const ok = allowed.some((item) => strictEqual(val, item));
      return [ok, `${JSON.stringify(val)} in ${JSON.stringify(allowed)}`];
    }
    if (op === "not_in") {
      const forbidden = Array.isArray(rule.value) ? rule.value : [];
      const ok = !forbidden.some((item) => strictEqual(val, item));
      return [ok, `${JSON.stringify(val)} not in ${JSON.stringify(forbidden)}`];
    }
    if (op === "regex_forbid") {
      const text = Array.isArray(val) ? val.map(String).join(" ") : String(val);
      const re = new RegExp(String(rule.value), "i");
      const m = re.exec(text);
      if (m !== null) {
        return [false, `Forbidden clause matched: ${JSON.stringify(m[0])}`];
      }
      return [true, "No forbidden clause pattern matched."];
    }
    return [false, `Unsupported operator '${String(op)}'`];
  }
}
