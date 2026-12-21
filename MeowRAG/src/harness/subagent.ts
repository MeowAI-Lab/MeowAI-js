/**
 * Single-Depth Read-Only Research Subagent with `disallowedTools` Isolation (Ch 11 / Ch 19).
 */

import { MeowRAGError } from "../domain/errors.js";
import { QueryRequestSchema, type Citation } from "../domain/models.js";
import type { RunBudgetController } from "../gateway/budget.js";
import type { AgenticRAGHarness } from "./loop.js";

export class SubagentDepthExceededError extends MeowRAGError {
  public override readonly code = "SUBAGENT_MAX_DEPTH_EXCEEDED";

  public constructor(depth: number, maxDepth: number) {
    super(`Subagent recursion depth ${depth} exceeds max_depth=${maxDepth}.`, {
      safePublicMessage: "Nested subagent spawning is forbidden.",
    });
  }
}

export interface SubagentReport {
  readonly topic: string;
  readonly summary: string;
  readonly citations: Citation[];
  readonly refused: boolean;
  readonly turns_used: number;
  readonly cost_usd_exact: string;
}

export const DEFAULT_DISALLOWED_WRITE_TOOLS: ReadonlySet<string> = new Set([
  "kb_propose_update",
  "kb_delete_document",
  "approval_execute",
  "write_memory_app",
]);

export class ReadOnlySubagentRunner {
  private readonly harness: AgenticRAGHarness;
  private readonly disallowedTools: ReadonlySet<string>;
  private readonly maxDepth: number;

  public constructor(
    harness: AgenticRAGHarness,
    options: { disallowedTools?: ReadonlySet<string>; maxDepth?: number } = {},
  ) {
    this.harness = harness;
    this.disallowedTools = options.disallowedTools ?? DEFAULT_DISALLOWED_WRITE_TOOLS;
    this.maxDepth = options.maxDepth ?? 1;
  }

  public async research(options: {
    topic: string;
    question: string;
    currentDepth?: number;
    budget?: RunBudgetController | null;
  }): Promise<SubagentReport> {
    const currentDepth = options.currentDepth ?? 0;
    if (currentDepth >= this.maxDepth) {
      throw new SubagentDepthExceededError(currentDepth + 1, this.maxDepth);
    }

    const addedShed: string[] = [];
    for (const tool of this.disallowedTools) {
      if (!this.harness.sheddedTools.has(tool)) {
        this.harness.sheddedTools.add(tool);
        addedShed.push(tool);
      }
    }

    try {
      const resp = await this.harness.run(
        QueryRequestSchema.parse({ question: options.question, mode: "deep" }),
        { budget: options.budget ?? null },
      );
      return {
        topic: options.topic,
        summary: resp.answer,
        citations: resp.citations,
        refused: resp.refused,
        turns_used: resp.turns_used,
        cost_usd_exact: resp.cost_usd_exact,
      };
    } finally {
      for (const tool of addedShed) {
        this.harness.sheddedTools.delete(tool);
      }
    }
  }
}
