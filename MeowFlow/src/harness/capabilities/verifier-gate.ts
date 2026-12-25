/**
 * Slot 7: Structured Output Schema & Deterministic Read-After-Write Verifier Gate.
 */

import type { ZodType } from "zod";

import type { Message, ModelResponse } from "../../domain/models.js";
import { BaseCapability } from "../bus.js";
import {
  type RunContext,
  type StopGateDecision,
  createStopGateDecision,
} from "../context.js";

export type ReadAfterWriteVerifierResult =
  | boolean
  | { readonly ok: boolean; readonly hint?: string; readonly reason?: string };

export type ReadAfterWriteVerifierFn = (
  ctx: RunContext<unknown>,
  messages: readonly Message[],
  response: ModelResponse,
) => Promise<ReadAfterWriteVerifierResult> | ReadAfterWriteVerifierResult;

function extractJsonObject(rawText: string): unknown {
  const trimmed = rawText.trim();
  const fence = /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(trimmed);
  const candidate = fence ? (fence[1] ?? "").trim() : trimmed;
  return JSON.parse(candidate) as unknown;
}

export class StructuredVerifierCapability extends BaseCapability {
  public override readonly capability_id = "verifier_gate";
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
  public readonly max_rework_attempts: number;
  private readonly attemptsByRun = new Map<string, number>();

  public constructor(
    options: {
      responseFormat?: ZodType<Record<string, unknown>> | null;
      readAfterWriteVerifier?: ReadAfterWriteVerifierFn | null;
      maxReworkAttempts?: number;
    } = {},
  ) {
    super();
    this.response_format = options.responseFormat ?? null;
    this.read_after_write_verifier = options.readAfterWriteVerifier ?? null;
    this.max_rework_attempts = Math.max(1, options.maxReworkAttempts ?? 2);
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
      parsedJson = extractJsonObject(options.text);
    } catch (err) {
      return {
        ok: false,
        parsed: null,
        errors: [`Invalid JSON output: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
    const checked = schema.safeParse(parsedJson);
    if (!checked.success) {
      const errs = checked.error.issues.map(
        (iss) => `${iss.path.join(".") || "root"}: ${iss.message}`,
      );
      return { ok: false, parsed: null, errors: errs };
    }
    return { ok: true, parsed: checked.data, errors: [] };
  }

  public override async onStopGate(
    ctx: RunContext<unknown>,
    messages: Message[],
    response: ModelResponse,
  ): Promise<StopGateDecision> {
    const runKey = `${ctx.thread_id}:${ctx.run_id}`;
    const usedAttempts = this.attemptsByRun.get(runKey) ?? 0;

    if (this.response_format !== null) {
      const check = this.verifyOutput({ text: response.message.content });
      if (!check.ok) {
        const nextAttempts = usedAttempts + 1;
        this.attemptsByRun.set(runKey, nextAttempts);
        ctx.emitEvent("verifier_schema_failed", {
          attempt: nextAttempts,
          errors: check.errors,
        });
        if (nextAttempts > this.max_rework_attempts) {
          return createStopGateDecision({
            action: "limit",
            reason: "verifier_rework_exhausted:schema",
          });
        }
        return createStopGateDecision({
          action: "continue",
          reason: "verifier_rework:schema",
          nudge_message:
            `Your final answer failed strict schema verification: ${check.errors.join("; ")}. ` +
            "Return ONLY valid JSON conforming strictly to the required schema.",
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
        ctx.emitEvent("verifier_read_after_write_failed", {
          attempt: nextAttempts,
          hint,
        });
        if (nextAttempts > this.max_rework_attempts) {
          return createStopGateDecision({
            action: "limit",
            reason: "verifier_rework_exhausted:read_after_write",
          });
        }
        return createStopGateDecision({
          action: "continue",
          reason: "verifier_rework:read_after_write",
          nudge_message: `Read-after-write verifier rejected the draft: ${hint}. Please fix and verify before completing.`,
        });
      }
    }

    this.attemptsByRun.delete(runKey);
    ctx.emitEvent("verifier_gate_passed", { step: ctx.step });
    return createStopGateDecision({ action: "allow" });
  }
}
