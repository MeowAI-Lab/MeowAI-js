/**
 * Slot 7: Structured Output Schema, SchemaFlow Post-Guards & Deterministic Read-After-Write Verifier Gate.
 */

import {
  type GoalStopEvaluator,
  GoalStopStatus,
  ReflectionLessonLedger,
  type SchemaFlowPostGuards,
  formatLinterPrompt,
  rejectBoolAsNumber,
  safeJsonParseAndRepair,
} from "@meowai/core";
import type { ZodType } from "zod";

import type { Message, ModelResponse } from "../../domain/models.js";
import { BaseCapability } from "../bus.js";
import {
  type AgentRunOutcome,
  type RunContext,
  type StopGateDecision,
  createStopGateDecision,
} from "../context.js";

export type ReadAfterWriteVerifierResult =
  | boolean
  | {
      readonly ok: boolean;
      readonly hint?: string;
      readonly reason?: string;
      readonly fix?: string;
      readonly doc?: string;
    };

export type ReadAfterWriteVerifierFn = (
  ctx: RunContext<unknown>,
  messages: readonly Message[],
  response: ModelResponse,
) => Promise<ReadAfterWriteVerifierResult> | ReadAfterWriteVerifierResult;

export class StructuredVerifierCapability extends BaseCapability {
  public override readonly capability_id = "verifier_gate";
  public override readonly capability_role = "guardrail" as const;
  public override readonly runs_after = [
    "observability",
    "budget_and_loop",
    "security_guardrails",
    "context_compaction",
    "gateway_resilience",
    "policy_authz",
  ] as const;

  public readonly response_format: ZodType<Record<string, unknown>> | null;
  public readonly read_after_write_verifier: ReadAfterWriteVerifierFn | null;
  public readonly post_guards: SchemaFlowPostGuards | null;
  public readonly goal_evaluator: GoalStopEvaluator | null;
  public readonly strict_numeric_fields: ReadonlySet<string> | null;
  public readonly allow_single_quoted_literal_fallback: boolean;
  public readonly max_rework_attempts: number;
  public readonly max_same_failure: number;
  public readonly doc_ref: string;
  private readonly attemptsByRun = new Map<string, number>();
  private readonly ledgersByRun = new Map<string, ReflectionLessonLedger>();
  private readonly goalEvaluatorsByRun = new Map<string, GoalStopEvaluator>();

  public constructor(
    options: {
      responseFormat?: ZodType<Record<string, unknown>> | null;
      readAfterWriteVerifier?: ReadAfterWriteVerifierFn | null;
      postGuards?: SchemaFlowPostGuards | null;
      goalEvaluator?: GoalStopEvaluator | null;
      strictNumericFields?: ReadonlySet<string> | null;
      allowSingleQuotedLiteralFallback?: boolean;
      maxReworkAttempts?: number;
      maxSameFailure?: number;
      docRef?: string;
    } = {},
  ) {
    super();
    this.response_format = options.responseFormat ?? null;
    this.read_after_write_verifier = options.readAfterWriteVerifier ?? null;
    this.post_guards = options.postGuards ?? null;
    this.goal_evaluator = options.goalEvaluator ?? null;
    this.strict_numeric_fields = options.strictNumericFields ?? null;
    this.allow_single_quoted_literal_fallback = options.allowSingleQuotedLiteralFallback ?? false;
    this.max_rework_attempts = Math.max(1, options.maxReworkAttempts ?? 2);
    this.max_same_failure = Math.max(1, Math.min(5, Math.trunc(options.maxSameFailure ?? 3)));
    this.doc_ref = options.docRef ?? "";
  }

  private getLedger(runKey: string): ReflectionLessonLedger {
    let ledger = this.ledgersByRun.get(runKey);
    if (!ledger) {
      ledger = new ReflectionLessonLedger({ maxSameFailure: this.max_same_failure });
      this.ledgersByRun.set(runKey, ledger);
    }
    return ledger;
  }

  private getGoalEvaluator(runKey: string): GoalStopEvaluator | null {
    if (this.goal_evaluator === null) return null;
    let evaluator = this.goalEvaluatorsByRun.get(runKey);
    if (!evaluator) {
      evaluator = this.goal_evaluator.spawnForRun();
      this.goalEvaluatorsByRun.set(runKey, evaluator);
    }
    return evaluator;
  }

  public verifyOutput(options: {
    text: string;
    responseFormat?: ZodType<Record<string, unknown>> | null;
  }): { ok: boolean; parsed: Record<string, unknown> | null; errors: string[] } {
    const schema = options.responseFormat ?? this.response_format;
    if (!schema) {
      return { ok: true, parsed: null, errors: [] };
    }
    let parsedJson: unknown;
    try {
      const [obj] = safeJsonParseAndRepair(options.text, {
        allowSingleQuotedLiteralFallback: this.allow_single_quoted_literal_fallback,
      });
      parsedJson = obj;
    } catch (err) {
      return {
        ok: false,
        parsed: null,
        errors: [`Invalid JSON output: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
    if (
      this.strict_numeric_fields &&
      parsedJson !== null &&
      typeof parsedJson === "object" &&
      !Array.isArray(parsedJson)
    ) {
      const boolErrs = rejectBoolAsNumber(parsedJson as Record<string, unknown>, {
        numericFields: this.strict_numeric_fields,
      });
      if (boolErrs.length > 0) {
        return { ok: false, parsed: null, errors: boolErrs };
      }
    }
    const checked = schema.safeParse(parsedJson);
    if (!checked.success) {
      const errs = checked.error.issues.map(
        (iss) => `${iss.path.join(".") || "root"}: ${iss.message}`,
      );
      return { ok: false, parsed: null, errors: errs };
    }
    if (this.post_guards) {
      const pgErrs = this.post_guards.check(checked.data);
      if (pgErrs.length > 0) {
        return { ok: false, parsed: null, errors: pgErrs };
      }
    }
    return { ok: true, parsed: checked.data, errors: [] };
  }

  public override async onRunStart(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    const key = `${ctx.thread_id}:${ctx.run_id}`;
    this.attemptsByRun.delete(key);
    this.ledgersByRun.delete(key);
    this.goalEvaluatorsByRun.delete(key);
    return messages;
  }

  public override async onRunEnd(
    ctx: RunContext<unknown>,
    _outcome: AgentRunOutcome | null,
  ): Promise<void> {
    const key = `${ctx.thread_id}:${ctx.run_id}`;
    this.attemptsByRun.delete(key);
    this.ledgersByRun.delete(key);
    this.goalEvaluatorsByRun.delete(key);
  }

  public override async onStopGate(
    ctx: RunContext<unknown>,
    messages: Message[],
    response: ModelResponse,
  ): Promise<StopGateDecision> {
    const runKey = `${ctx.thread_id}:${ctx.run_id}`;
    const usedAttempts = this.attemptsByRun.get(runKey) ?? 0;
    const ledger = this.getLedger(runKey);

    if (this.response_format !== null) {
      const check = this.verifyOutput({ text: response.message.content });
      if (!check.ok) {
        const nextAttempts = usedAttempts + 1;
        this.attemptsByRun.set(runKey, nextAttempts);
        const violation = check.errors.join("; ");
        const fix = "Return ONLY valid JSON conforming strictly to the required schema.";
        const rec = ledger.recordFailure({ stage: "schema", violation, fix });
        ctx.emitEvent("verifier_schema_failed", {
          attempt: nextAttempts,
          errors: check.errors,
          same_failure_streak: rec.same_failure_streak,
          cap_reached: rec.cap_reached,
        });
        if (nextAttempts > this.max_rework_attempts || rec.cap_reached) {
          return createStopGateDecision({
            action: "limit",
            reason: rec.cap_reached
              ? "verifier_same_failure_cap:schema"
              : "verifier_rework_exhausted:schema",
            condensed_lessons: rec.condensed_lessons,
          });
        }
        return createStopGateDecision({
          action: "continue",
          reason: "verifier_rework:schema",
          nudge_message: formatLinterPrompt({
            violation: `Schema verification failed: ${violation}`,
            fix,
            doc: this.doc_ref || "SCHEMA.md",
          }),
          condensed_lessons: rec.condensed_lessons,
        });
      }
      ctx.metadata["verified_structured_output"] = check.parsed;
    }

    if (this.read_after_write_verifier !== null) {
      const rawRes = await this.read_after_write_verifier(ctx, messages, response);
      const ok = typeof rawRes === "boolean" ? rawRes : rawRes.ok;
      if (!ok) {
        const nextAttempts = usedAttempts + 1;
        this.attemptsByRun.set(runKey, nextAttempts);
        const hint =
          typeof rawRes === "object" && rawRes !== null
            ? (rawRes.hint ?? rawRes.reason ?? "Read-after-write verification failed.")
            : "Read-after-write verification failed.";
        const fix =
          typeof rawRes === "object" && rawRes !== null && rawRes.fix
            ? rawRes.fix
            : "Inspect persisted state, fix the discrepancy, and re-verify before completing.";
        const doc =
          typeof rawRes === "object" && rawRes !== null && rawRes.doc
            ? rawRes.doc
            : this.doc_ref || "VERIFICATION.md";
        const rec = ledger.recordFailure({ stage: "read_after_write", violation: hint, fix });
        ctx.emitEvent("verifier_read_after_write_failed", {
          attempt: nextAttempts,
          hint,
          same_failure_streak: rec.same_failure_streak,
          cap_reached: rec.cap_reached,
        });
        if (nextAttempts > this.max_rework_attempts || rec.cap_reached) {
          return createStopGateDecision({
            action: "limit",
            reason: rec.cap_reached
              ? "verifier_same_failure_cap:read_after_write"
              : "verifier_rework_exhausted:read_after_write",
            condensed_lessons: rec.condensed_lessons,
          });
        }
        return createStopGateDecision({
          action: "continue",
          reason: "verifier_rework:read_after_write",
          nudge_message: formatLinterPrompt({
            violation: `Read-after-write verifier rejected the draft: ${hint}`,
            fix,
            doc,
          }),
          condensed_lessons: rec.condensed_lessons,
        });
      }
    }

    const goalEval = this.getGoalEvaluator(runKey);
    if (goalEval !== null) {
      const transcript = [
        ...messages.slice(-8).map((m) => `[${m.role}] ${m.content}`),
        `[candidate_final] ${response.message.content}`,
      ].join("\n");
      const g = await goalEval.evaluate({ transcript });
      ctx.emitEvent("verifier_goal_evaluated", {
        status: g.status,
        passed: g.passed,
        consecutive_blocks: g.consecutive_blocks,
        block_cap: g.block_cap,
        handoff_to_human: g.handoff_to_human,
        tool_free_verified: g.tool_free_verified,
      });
      if (g.status === GoalStopStatus.DEFER) {
        return createStopGateDecision({
          action: "defer",
          reason: g.summary,
          goal_status: g.status,
        });
      }
      if (g.status === GoalStopStatus.FAILED) {
        return createStopGateDecision({
          action: "failed",
          reason: g.summary,
          goal_status: g.status,
        });
      }
      if (g.status === GoalStopStatus.ERROR) {
        return createStopGateDecision({
          action: "error",
          reason: g.summary,
          goal_status: g.status,
        });
      }
      if (g.status === GoalStopStatus.LIMIT) {
        return createStopGateDecision({
          action: "limit",
          reason: g.summary,
          goal_status: g.status,
        });
      }
      if (g.status === GoalStopStatus.BLOCK) {
        const rec = ledger.recordFailure({
          stage: "goal",
          violation: g.summary,
          fix: g.feedback_prompt,
        });
        if (rec.cap_reached) {
          return createStopGateDecision({
            action: "limit",
            reason: `verifier_same_failure_cap:goal (${g.summary})`,
            goal_status: GoalStopStatus.LIMIT,
            condensed_lessons: rec.condensed_lessons,
          });
        }
        return createStopGateDecision({
          action: "continue",
          reason: "verifier_rework:goal",
          nudge_message: g.feedback_prompt,
          goal_status: g.status,
          condensed_lessons: rec.condensed_lessons,
        });
      }
      this.attemptsByRun.delete(runKey);
      ctx.emitEvent("verifier_gate_passed", { step: ctx.step, goal_status: g.status });
      return createStopGateDecision({ action: "allow", goal_status: g.status });
    }

    this.attemptsByRun.delete(runKey);
    ctx.emitEvent("verifier_gate_passed", { step: ctx.step });
    return createStopGateDecision({ action: "allow" });
  }
}
