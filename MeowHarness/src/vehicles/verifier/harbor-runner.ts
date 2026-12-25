/**
 * Vehicle 6B: HarborIsolatedVerifier (missing-report = fail-closed) & MultiStageStopVerifier.
 */

import path from "node:path";

import {
  type IsolatedVerifierOutcome,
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
 * Missing or corrupt JSON report ALWAYS fails closed.
 */
export class HarborIsolatedVerifier implements VerifierProtocol {
  public readonly verifier_script: string;
  public readonly workdir: string;
  public readonly report_path: string;
  public readonly timeout_seconds: number;

  public constructor(options: {
    verifierScript: string;
    workdir: string;
    reportPath?: string;
    timeoutSeconds?: number;
  }) {
    this.verifier_script = path.resolve(options.verifierScript);
    this.workdir = path.resolve(options.workdir);
    this.report_path = path.resolve(
      options.reportPath ?? path.join(this.workdir, ".verifier_report.json"),
    );
    this.timeout_seconds = options.timeoutSeconds ?? 30.0;
  }

  public runOnce(): IsolatedVerifierOutcome {
    return runIsolatedScriptVerifier(this.verifier_script, {
      workdir: this.workdir,
      reportPath: this.report_path,
      timeoutSeconds: this.timeout_seconds,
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
  readonly check: (context: Record<string, unknown>) => Promise<readonly [boolean, string, string]> | readonly [boolean, string, string];
}

/**
 * Default-mounted Multi-Stage Stop Verifier combining custom ground-truth stages,
 * optional isolated script verifier, and optional entropy doc-gardening check.
 */
export class MultiStageStopVerifier implements VerifierProtocol {
  private readonly stages: VerificationStage[];
  private readonly harborVerifier: HarborIsolatedVerifier | null;
  private readonly workspaceRoot: string | null;
  private readonly checkDocGardening: boolean;
  public readonly max_reflections: number;
  public readonly require_only_when_mutated: boolean;
  public attempts = 0;

  public constructor(
    options: {
      stages?: readonly VerificationStage[];
      harborVerifier?: HarborIsolatedVerifier | null;
      workspaceRoot?: string | null;
      checkDocGardening?: boolean;
      maxReflections?: number;
      requireOnlyWhenMutated?: boolean;
    } = {},
  ) {
    this.stages = [...(options.stages ?? [])];
    this.harborVerifier = options.harborVerifier ?? null;
    this.workspaceRoot = options.workspaceRoot ? path.resolve(options.workspaceRoot) : null;
    this.checkDocGardening = options.checkDocGardening ?? false;
    this.max_reflections = options.maxReflections ?? 3;
    this.require_only_when_mutated = options.requireOnlyWhenMutated ?? true;
  }

  public resetRunState(): void {
    this.attempts = 0;
  }

  public async verify(options: {
    workspaceMutated: boolean;
    messages: readonly Message[];
    context: Record<string, unknown>;
  }): Promise<VerifierResult> {
    if (this.require_only_when_mutated && !options.workspaceMutated) {
      return createVerifierResult({
        status: VerifierStatus.ALLOW,
        passed: true,
        summary: "Read-only turn; no workspace mutation requires verification.",
      });
    }

    this.attempts += 1;
    const stageResults: Array<Record<string, unknown>> = [];

    for (const stage of this.stages) {
      const [passed, summary, fix] = await stage.check({ ...options.context });
      stageResults.push({ stage: stage.name, passed, summary });
      if (!passed) {
        if (this.attempts > this.max_reflections) {
          return createVerifierResult({
            status: VerifierStatus.LIMIT,
            passed: false,
            summary: `MultiStageStopVerifier hit reflection cap (${this.max_reflections}) at stage '${stage.name}': ${summary}`,
            evidence: { stages: stageResults, attempts: this.attempts },
          });
        }
        return createVerifierResult({
          status: VerifierStatus.BLOCK,
          passed: false,
          summary: `Stage '${stage.name}' failed: ${summary}`,
          feedback_prompt: formatLinterPrompt({
            violation: `[${stage.name}] ${summary}`,
            fix,
            doc: "AGENTS.md#verifier",
          }),
          evidence: { stages: stageResults, attempts: this.attempts },
        });
      }
    }

    if (this.harborVerifier !== null) {
      const hRes = await this.harborVerifier.verify(options);
      stageResults.push({ stage: "harbor_isolated", passed: hRes.passed, summary: hRes.summary });
      if (!hRes.passed) {
        return createVerifierResult({
          status: this.attempts > this.max_reflections ? VerifierStatus.LIMIT : hRes.status,
          passed: false,
          summary: hRes.summary,
          feedback_prompt: hRes.feedback_prompt,
          evidence: { stages: stageResults, attempts: this.attempts },
        });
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
        return createVerifierResult({
          status: this.attempts > this.max_reflections ? VerifierStatus.LIMIT : VerifierStatus.BLOCK,
          passed: false,
          summary: `Doc gardening failed: ${docRep.findings.join(", ")}`,
          feedback_prompt: formatLinterPrompt({
            violation: `Doc gardening violations: ${docRep.findings.join(", ")}`,
            fix: "Ensure AGENTS.md <= 100 lines, GOALS.md & PROMPTS.md exist, and fix broken links.",
            doc: "AGENTS.md",
          }),
          evidence: { stages: stageResults, attempts: this.attempts },
        });
      }
    }

    return createVerifierResult({
      status: VerifierStatus.ACHIEVED,
      passed: true,
      summary: `All ${stageResults.length} verification stage(s) passed.`,
      evidence: { stages: stageResults, attempts: this.attempts },
    });
  }
}
