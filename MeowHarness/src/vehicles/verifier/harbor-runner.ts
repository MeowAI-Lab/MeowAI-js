/**
 * Vehicle 6B: HarborIsolatedVerifier (missing-report & anti-tamper = fail-closed)
 * & Layered MultiStageStopVerifier (Stages + Harbor + SchemaFlowPostGuards + RAW + L4 `/goal`).
 */

import path from "node:path";

import {
  type GoalStopEvaluator,
  type GoalStopStatus,
  type IsolatedVerifierOutcome,
  ReflectionLessonLedger,
  type SchemaFlowPostGuards,
  formatLinterPrompt,
  runIsolatedScriptVerifier,
} from "@meowai/core";

import { type Message, VerifierStatus } from "../../domain/models.js";
import {
  type VerifierProtocol,
  type VerifierResult,
  createVerifierResult,
} from "../../domain/protocols.js";
import { runEntropyDocGardeningCheck } from "../extensibility/scaffolding.js";

/**
 * Isolated separate-process verifier delegating to @meowai/core `runIsolatedScriptVerifier`.
 * Missing/corrupt JSON report or tampered readonly files ALWAYS fail closed.
 */
export class HarborIsolatedVerifier implements VerifierProtocol {
  public readonly verifier_script: string;
  public readonly workdir: string;
  public readonly report_path: string;
  public readonly timeout_seconds: number;
  public readonly readonly_guard_paths: readonly string[];

  public constructor(options: {
    verifierScript: string;
    workdir: string;
    reportPath?: string;
    timeoutSeconds?: number;
    readonlyGuardPaths?: readonly string[];
  }) {
    this.verifier_script = path.resolve(options.verifierScript);
    this.workdir = path.resolve(options.workdir);
    this.report_path = path.resolve(
      options.reportPath ?? path.join(this.workdir, ".verifier_report.json"),
    );
    this.timeout_seconds = options.timeoutSeconds ?? 30.0;
    this.readonly_guard_paths = [...(options.readonlyGuardPaths ?? [])];
  }

  public runOnce(): IsolatedVerifierOutcome {
    return runIsolatedScriptVerifier(this.verifier_script, {
      workdir: this.workdir,
      reportPath: this.report_path,
      timeoutSeconds: this.timeout_seconds,
      readonlyGuardPaths: this.readonly_guard_paths,
    });
  }

  public async verify(_options: {
    workspaceMutated: boolean;
    messages: readonly Message[];
    context: Record<string, unknown>;
  }): Promise<VerifierResult> {
    const out = this.runOnce();
    if (out.passed) {
      return createVerifierResult({
        status: VerifierStatus.ACHIEVED,
        passed: true,
        summary: "Isolated Harbor verifier passed with valid JSON report.",
        evidence: { ...out },
      });
    }
    return createVerifierResult({
      status: out.reward_valid ? VerifierStatus.FAILED : VerifierStatus.ERROR,
      passed: false,
      summary: `Isolated verifier failed (${out.reason}, exit=${out.exit_code}).`,
      feedback_prompt: formatLinterPrompt({
        violation: `${out.reason}: ${out.stderr || "verifier assertions failed"}`,
        fix: "Inspect verifier report assertions, fix code, and re-verify.",
        doc: "AGENTS.md#verifier",
      }),
      evidence: { ...out },
    });
  }
}

export interface VerificationStage {
  readonly name: string;
  readonly check: (
    context: Record<string, unknown>,
  ) => Promise<readonly [boolean, string, string]> | readonly [boolean, string, string];
}

export type ReadAfterWriteCheckFn = (
  context: Record<string, unknown>,
  messages: readonly Message[],
) => Promise<readonly [boolean, string, string]> | readonly [boolean, string, string];

function mapGoalStatus(status: GoalStopStatus): VerifierStatus {
  return status as unknown as VerifierStatus;
}

function extractStructuredPayload(
  messages: readonly Message[],
  context: Record<string, unknown>,
): Record<string, unknown> | null {
  const rawCtx = context["parsed_output"];
  if (rawCtx && typeof rawCtx === "object" && !Array.isArray(rawCtx)) {
    return rawCtx as Record<string, unknown>;
  }
  const lastAns =
    [...messages].reverse().find((m) => m.role === "assistant")?.content.trim() ?? "";
  if (lastAns.startsWith("{") && lastAns.endsWith("}")) {
    try {
      const parsed: unknown = JSON.parse(lastAns);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Multi-Stage Stop Verifier combining deterministic stages, Harbor isolated verifier,
 * SchemaFlow anti-hallucination post-guards, Read-after-Write checks, doc-gardening & L4 `/goal`.
 */
export class MultiStageStopVerifier implements VerifierProtocol {
  private readonly stages: VerificationStage[];
  private readonly harborVerifier: HarborIsolatedVerifier | null;
  private readonly postGuards: SchemaFlowPostGuards | null;
  private readonly readAfterWriteVerifier: ReadAfterWriteCheckFn | null;
  private readonly goalEvaluator: GoalStopEvaluator | null;
  private readonly workspaceRoot: string | null;
  private readonly checkDocGardening: boolean;
  public readonly max_reflections: number;
  public readonly max_same_failure: number;
  public readonly require_only_when_mutated: boolean;
  public attempts = 0;
  public same_failure_streak = 0;
  public readonly ledger: ReflectionLessonLedger;

  public constructor(
    options: {
      stages?: readonly VerificationStage[];
      harborVerifier?: HarborIsolatedVerifier | null;
      postGuards?: SchemaFlowPostGuards | null;
      readAfterWriteVerifier?: ReadAfterWriteCheckFn | null;
      goalEvaluator?: GoalStopEvaluator | null;
      workspaceRoot?: string | null;
      checkDocGardening?: boolean;
      maxReflections?: number;
      maxSameFailure?: number;
      requireOnlyWhenMutated?: boolean;
    } = {},
  ) {
    this.stages = [...(options.stages ?? [])];
    this.harborVerifier = options.harborVerifier ?? null;
    this.postGuards = options.postGuards ?? null;
    this.readAfterWriteVerifier = options.readAfterWriteVerifier ?? null;
    this.goalEvaluator = options.goalEvaluator ?? null;
    this.workspaceRoot = options.workspaceRoot ? path.resolve(options.workspaceRoot) : null;
    this.checkDocGardening = options.checkDocGardening ?? false;
    this.max_reflections = options.maxReflections ?? 3;
    this.max_same_failure = Math.max(1, Math.trunc(options.maxSameFailure ?? 3));
    this.require_only_when_mutated = options.requireOnlyWhenMutated ?? true;
    this.ledger = new ReflectionLessonLedger({ maxSameFailure: this.max_same_failure });
  }

  public resetRunState(): void {
    this.attempts = 0;
    this.same_failure_streak = 0;
    this.ledger.reset();
    this.goalEvaluator?.resetForRun();
  }

  public spawnForRun(): MultiStageStopVerifier {
    return new MultiStageStopVerifier({
      stages: this.stages,
      harborVerifier: this.harborVerifier,
      postGuards: this.postGuards,
      readAfterWriteVerifier: this.readAfterWriteVerifier,
      goalEvaluator: this.goalEvaluator ? this.goalEvaluator.spawnForRun() : null,
      workspaceRoot: this.workspaceRoot,
      checkDocGardening: this.checkDocGardening,
      maxReflections: this.max_reflections,
      maxSameFailure: this.max_same_failure,
      requireOnlyWhenMutated: this.require_only_when_mutated,
    });
  }

  private failStage(
    stage: string,
    detail: string,
    fix: string,
    stageResults: Array<Record<string, unknown>>,
  ): VerifierResult {
    const rec = this.ledger.recordFailure({ stage, violation: detail, fix });
    this.same_failure_streak = rec.same_failure_streak;
    if (this.attempts > this.max_reflections || rec.cap_reached) {
      const prefix = rec.cap_reached
        ? `Repeated identical failure cap (${this.max_same_failure}x) reached at '${stage}'`
        : `MultiStageStopVerifier hit reflection cap (${this.max_reflections}) at stage '${stage}'`;
      return createVerifierResult({
        status: VerifierStatus.LIMIT,
        passed: false,
        summary: `${prefix}: ${detail}`,
        evidence: {
          stages: stageResults,
          attempts: this.attempts,
          same_failure_streak: rec.same_failure_streak,
          same_failure_cap_reached: rec.cap_reached,
          condensed_lessons: [...rec.condensed_lessons],
        },
      });
    }
    return createVerifierResult({
      status: VerifierStatus.BLOCK,
      passed: false,
      summary: `Stage '${stage}' failed: ${detail}`,
      feedback_prompt: formatLinterPrompt({
        violation: `[${stage}] ${detail}`,
        fix,
        doc: "AGENTS.md#verifier",
      }),
      evidence: {
        stages: stageResults,
        attempts: this.attempts,
        same_failure_streak: rec.same_failure_streak,
        condensed_lessons: [...rec.condensed_lessons],
      },
    });
  }

  public async verify(options: {
    workspaceMutated: boolean;
    messages: readonly Message[];
    context: Record<string, unknown>;
  }): Promise<VerifierResult> {
    const hasGoalOrGuard =
      this.goalEvaluator !== null ||
      this.postGuards !== null ||
      this.readAfterWriteVerifier !== null;
    if (this.require_only_when_mutated && !options.workspaceMutated && !hasGoalOrGuard) {
      return createVerifierResult({
        status: VerifierStatus.ALLOW,
        passed: true,
        summary: "Read-only turn; no workspace mutation requires verification.",
      });
    }

    const stageResults: Array<Record<string, unknown>> = [];
    if (options.workspaceMutated || !this.require_only_when_mutated) {
      this.attempts += 1;
      for (const stage of this.stages) {
        const [passed, summary, fix] = await stage.check({ ...options.context });
        stageResults.push({ stage: stage.name, passed, summary });
        if (!passed) {
          return this.failStage(stage.name, summary, fix, stageResults);
        }
      }

      if (this.harborVerifier !== null) {
        const hRes = await this.harborVerifier.verify(options);
        stageResults.push({
          stage: "harbor_isolated",
          passed: hRes.passed,
          summary: hRes.summary,
        });
        if (!hRes.passed) {
          return this.failStage(
            "harbor_isolated",
            hRes.summary,
            "Fix failing isolated verifier assertions without modifying tests.",
            stageResults,
          );
        }
      }

      if (this.checkDocGardening && this.workspaceRoot) {
        const docRep = runEntropyDocGardeningCheck(this.workspaceRoot);
        stageResults.push({
          stage: "doc_gardening",
          passed: docRep.healthy,
          findings: docRep.findings,
        });
        if (!docRep.healthy) {
          return this.failStage(
            "doc_gardening",
            docRep.findings.join(", "),
            "Ensure AGENTS.md <= 100 lines, GOALS.md & PROMPTS.md exist, PLANS.md has 4 sections, and fix broken links.",
            stageResults,
          );
        }
      }
    }

    if (this.postGuards !== null) {
      const payload = extractStructuredPayload(options.messages, options.context);
      if (payload !== null) {
        const pgViols = this.postGuards.check(payload);
        stageResults.push({ stage: "post_guards", passed: pgViols.length === 0 });
        if (pgViols.length > 0) {
          return this.failStage(
            "post_guards",
            pgViols.join("; "),
            "Correct all entity ID, arithmetic, sequence, or verbatim evidence violations.",
            stageResults,
          );
        }
      }
    }

    if (this.readAfterWriteVerifier !== null) {
      const [rwOk, rwViol, rwFix] = await this.readAfterWriteVerifier(
        { ...options.context },
        options.messages,
      );
      stageResults.push({ stage: "read_after_write", passed: rwOk });
      if (!rwOk) {
        return this.failStage("read_after_write", rwViol, rwFix, stageResults);
      }
    }

    if (this.goalEvaluator !== null) {
      const transcript = options.messages
        .slice(-12)
        .map((m) => `[${m.role}] ${m.content}`)
        .join("\n");
      const dec = await this.goalEvaluator.evaluate({ transcript });
      const mapped = mapGoalStatus(dec.status);
      if (dec.passed) {
        return createVerifierResult({
          status: mapped,
          passed: true,
          summary: dec.summary,
          evidence: {
            stages: stageResults,
            attempts: this.attempts,
            consecutive_blocks: dec.consecutive_blocks,
            tool_free_verified: dec.tool_free_verified,
          },
        });
      }
      if (mapped === VerifierStatus.BLOCK) {
        const rec = this.ledger.recordFailure({
          stage: "goal_evaluator",
          violation: dec.summary,
          fix: dec.feedback_prompt,
        });
        this.same_failure_streak = rec.same_failure_streak;
        if (rec.cap_reached) {
          return createVerifierResult({
            status: VerifierStatus.LIMIT,
            passed: false,
            summary: `[goal_evaluator] Repeated identical goal failure cap (${this.max_same_failure}x) reached: ${dec.summary}`,
            evidence: {
              stages: stageResults,
              same_failure_streak: rec.same_failure_streak,
              condensed_lessons: [...rec.condensed_lessons],
              handoff_to_human: true,
            },
          });
        }
        return createVerifierResult({
          status: VerifierStatus.BLOCK,
          passed: false,
          summary: dec.summary,
          feedback_prompt: dec.feedback_prompt,
          evidence: {
            stages: stageResults,
            consecutive_blocks: dec.consecutive_blocks,
            block_cap: dec.block_cap,
            condensed_lessons: [...rec.condensed_lessons],
          },
        });
      }
      return createVerifierResult({
        status: mapped,
        passed: false,
        summary: dec.summary,
        feedback_prompt: dec.feedback_prompt,
        evidence: {
          stages: stageResults,
          consecutive_blocks: dec.consecutive_blocks,
          block_cap: dec.block_cap,
          handoff_to_human: dec.handoff_to_human,
        },
      });
    }

    return createVerifierResult({
      status: VerifierStatus.ACHIEVED,
      passed: true,
      summary: `All ${stageResults.length} verification stage(s) passed.`,
      evidence: { stages: stageResults, attempts: this.attempts },
    });
  }
}
