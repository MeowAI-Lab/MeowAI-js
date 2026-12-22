/**
 * Engine 1B: Offline Policy Compiler + Pure-TS 0-LLM Deterministic Compliance Rule Engine.
 */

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
  | "judged_field";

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
    ]),
    value: z.unknown().optional(),
    severity: z.enum(["blocker", "warning"]).optional().default("blocker"),
    description: z.string().optional().default(""),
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
  readonly status: "pass" | "fail" | "missing_field" | "needs_human_judgment";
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
      });
      if (seenIds.has(spec.rule_id)) {
        throw new TerminalBusinessError(
          `Duplicate rule_id '${spec.rule_id}' in policy '${options.policyId}'.`,
          { errorCode: "DUPLICATE_RULE_ID" },
        );
      }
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
      }
      if (spec.operator === "lte" || spec.operator === "gte") {
        try {
          toComparableRational(spec.value);
        } catch (err) {
          throw new TerminalBusinessError(
            `Rule '${spec.rule_id}' requires a valid numeric threshold for '${spec.operator}': ${err instanceof Error ? err.message : String(err)}`,
            { errorCode: "INVALID_RULE_THRESHOLD" },
          );
        }
      }
      seenIds.add(spec.rule_id);
      compiled.push(spec);
    }

    const digest = sha256Hex({
      policy_id: options.policyId,
      version: options.version,
      rules: compiled,
    });
    return Object.freeze({
      policy_id: options.policyId,
      version: options.version,
      rules: Object.freeze(compiled),
      policy_sha256: digest,
    });
  }
}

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

export class ZeroLlmComplianceEngine {
  /**
   * 0-LLM deterministic rule evaluator: 100% auditable, $0 historical re-audit, missing field -> needs_review.
   */
  public evaluate(options: {
    record: Record<string, unknown>;
    bundle: CompiledPolicyBundle;
  }): ComplianceEvaluationResult {
    const outcomes: RuleAssertionOutcome[] = [];
    let hasBlockerFail = false;
    let hasNeedsReview = false;

    for (const rule of options.bundle.rules) {
      const hasOwn = Object.prototype.hasOwnProperty.call(options.record, rule.field);
      const val = hasOwn ? options.record[rule.field] : undefined;
      const present = hasOwn && val !== null && val !== undefined;

      if (rule.operator === "judged_field") {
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

      // HARD INVARIANT: Missing required field NEVER guesses -> routes to needs_review!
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

      const [passed, detail] = ZeroLlmComplianceEngine.evalOperator(rule, val);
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
  }): ComplianceEvaluationResult[] {
    return options.records.map((record) => this.evaluate({ record, bundle: options.bundle }));
  }

  private static evalOperator(rule: ComplianceRuleSpec, val: unknown): [boolean, string] {
    const op = rule.operator;
    if (op === "required") {
      return [true, `Field '${rule.field}' present.`];
    }
    if (op === "eq") {
      const ok = val === rule.value;
      return [ok, `${JSON.stringify(val)} == ${JSON.stringify(rule.value)}`];
    }
    if (op === "neq") {
      const ok = val !== rule.value;
      return [ok, `${JSON.stringify(val)} != ${JSON.stringify(rule.value)}`];
    }
    if (op === "lte") {
      try {
        const ok = toComparableRational(val).lte(toComparableRational(rule.value));
        return [ok, `${String(val)} <= ${String(rule.value)}`];
      } catch {
        return [false, `Non-numeric value ${JSON.stringify(val)} cannot satisfy <= ${String(rule.value)}`];
      }
    }
    if (op === "gte") {
      try {
        const ok = toComparableRational(val).gte(toComparableRational(rule.value));
        return [ok, `${String(val)} >= ${String(rule.value)}`];
      } catch {
        return [false, `Non-numeric value ${JSON.stringify(val)} cannot satisfy >= ${String(rule.value)}`];
      }
    }
    if (op === "in") {
      const allowed = Array.isArray(rule.value)
        ? rule.value
        : rule.value instanceof Set
          ? [...rule.value]
          : [];
      const ok = allowed.includes(val);
      return [ok, `${JSON.stringify(val)} in ${JSON.stringify(allowed)}`];
    }
    if (op === "not_in") {
      const forbidden = Array.isArray(rule.value)
        ? rule.value
        : rule.value instanceof Set
          ? [...rule.value]
          : [];
      const ok = !forbidden.includes(val);
      return [ok, `${JSON.stringify(val)} not in ${JSON.stringify(forbidden)}`];
    }
    if (op === "regex_forbid") {
      const text = Array.isArray(val) ? val.map((x) => String(x)).join(" ") : String(val);
      const re = new RegExp(String(rule.value), "i");
      const m = re.exec(text);
      if (m !== null) {
        return [false, `Forbidden clause matched: ${JSON.stringify(m[0])}`];
      }
      return [true, "No forbidden clause pattern matched."];
    }
    return [false, `Unsupported operator '${op}'`];
  }
}
