/**
 * Stage 7 Shared Foundation: 6-Primitive Script `WorkflowRuntime`, `WorkflowRegistry`,
 * Subagent Attribution & Dirty-Context Compression (`<900B`), and `ThinControllerGuard`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { CoreWorkflowJournal } from "./journal.js";
import { Rational } from "./rational.js";
import { estimateCjkAwareTokens } from "./text-search.js";
import { ToolArgumentValidator, safeJsonParseAndRepair } from "./tool-validation.js";

export class WorkflowLimitExceededError extends Error {
  public readonly error_code: string;

  public constructor(message: string, options: { errorCode: string }) {
    super(message);
    this.name = "WorkflowLimitExceededError";
    this.error_code = options.errorCode;
  }
}

export interface WorkflowLimits {
  readonly agent_cap: number;
  readonly concurrency: number;
  readonly max_budget_usd: Rational | null;
}

export function createWorkflowLimits(
  input: {
    agentCap?: number;
    concurrency?: number;
    maxBudgetUsd?: Rational | null;
  } = {},
): WorkflowLimits {
  const agentCap = Math.trunc(input.agentCap ?? 20);
  const concurrency = Math.trunc(input.concurrency ?? 5);
  const maxBudget = input.maxBudgetUsd ?? null;
  if (agentCap < 1) throw new Error("WorkflowLimits.agentCap must be >= 1");
  if (concurrency < 1) throw new Error("WorkflowLimits.concurrency must be >= 1");
  if (maxBudget !== null && maxBudget.lt(Rational.ZERO)) {
    throw new Error("WorkflowLimits.maxBudgetUsd must be >= 0");
  }
  return Object.freeze({
    agent_cap: agentCap,
    concurrency,
    max_budget_usd: maxBudget,
  });
}

export interface WorkflowPhaseRecord {
  readonly name: string;
  readonly elapsed_ms: number;
  readonly status: "completed" | "failed";
}

export interface WorkflowLogRecord {
  readonly message: string;
  readonly phase: string | null;
  readonly fields: Record<string, unknown>;
}

export interface ParallelBranchResult {
  readonly branch_id: string;
  readonly ok: boolean;
  readonly value?: unknown;
  readonly error?: string;
}

export interface ParallelBatchResult {
  readonly results: Record<string, unknown>;
  readonly errors: Record<string, string>;
  readonly branches: readonly ParallelBranchResult[];
  readonly all_succeeded: boolean;
}

export type WorkflowAgentExecutor = (
  executorId: string,
  prompt: string,
  schema: Record<string, unknown> | null,
) => Promise<unknown | readonly [unknown, Rational]>;

class AsyncSemaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];

  public constructor(limit: number) {
    this.available = Math.max(1, limit);
  }

  public async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.available <= 0) {
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
    this.available -= 1;
    try {
      return await fn();
    } finally {
      this.available += 1;
      const next = this.waiters.shift();
      if (next) next();
    }
  }
}

export class WorkflowRuntime {
  private readonly agentExecutor: WorkflowAgentExecutor | null;
  private readonly journal: CoreWorkflowJournal | null;
  private readonly replayed: Map<string, Record<string, unknown>>;
  public readonly limits: WorkflowLimits;
  private readonly branchSem: AsyncSemaphore;
  private readonly agentSem: AsyncSemaphore;
  private agentCallsUsed = 0;
  private spentUsd: Rational = Rational.ZERO;
  private readonly phaseStack: string[] = [];
  public readonly phases: WorkflowPhaseRecord[] = [];
  public readonly logs: WorkflowLogRecord[] = [];
  private readonly maxLogs = 10_000;
  private readonly maxPhases = 2_000;

  public constructor(
    options: {
      agentExecutor?: WorkflowAgentExecutor | null;
      journalDir?: string | null;
      runId?: string;
      limits?: WorkflowLimits | null;
    } = {},
  ) {
    this.agentExecutor = options.agentExecutor ?? null;
    this.journal = options.journalDir
      ? new CoreWorkflowJournal(options.journalDir, {
          filename: `${options.runId ?? "workflow"}.journal.jsonl`,
        })
      : null;
    this.replayed = this.journal ? this.journal.loadAll() : new Map();
    this.limits = options.limits ?? createWorkflowLimits();
    this.branchSem = new AsyncSemaphore(this.limits.concurrency);
    this.agentSem = new AsyncSemaphore(this.limits.concurrency);
  }

  public get agent_calls_used(): number {
    return this.agentCallsUsed;
  }

  public get spent_usd(): Rational {
    return this.spentUsd;
  }

  public log(message: string, fields: Record<string, unknown> = {}): WorkflowLogRecord {
    const rec: WorkflowLogRecord = Object.freeze({
      message,
      phase: this.phaseStack.length > 0 ? this.phaseStack[this.phaseStack.length - 1]! : null,
      fields: { ...fields },
    });
    if (this.logs.length >= this.maxLogs) {
      this.logs.shift();
    }
    this.logs.push(rec);
    return rec;
  }

  public async phase<T>(name: string, fn: () => Promise<T> | T): Promise<T> {
    this.phaseStack.push(name);
    const t0 = performance.now();
    let status: "completed" | "failed" = "completed";
    try {
      return await fn();
    } catch (err) {
      status = "failed";
      throw err;
    } finally {
      const elapsedMs = Math.round((performance.now() - t0) * 1000) / 1000;
      this.phaseStack.pop();
      if (this.phases.length >= this.maxPhases) {
        this.phases.shift();
      }
      this.phases.push(Object.freeze({ name, elapsed_ms: elapsedMs, status }));
    }
  }

  public async agent(
    name: string,
    prompt: string,
    options: {
      schema?: Record<string, unknown> | null;
      executorId?: string | null;
      estimatedCostUsd?: Rational;
      journalKey?: string | null;
    } = {},
  ): Promise<unknown> {
    const execId = options.executorId ?? name;
    const skey =
      options.journalKey ??
      CoreWorkflowJournal.semanticKey("workflow_agent", {
        name,
        prompt,
        executor_id: execId,
      });
    const prior = this.replayed.get(skey);
    if (prior !== undefined) {
      this.log("workflow_agent_replayed", { name, executor_id: execId });
      return prior["value"];
    }

    if (this.agentExecutor === null) {
      throw new Error("WorkflowRuntime requires `agentExecutor` to invoke `agent()`.");
    }
    if (this.agentCallsUsed >= this.limits.agent_cap) {
      throw new WorkflowLimitExceededError(
        `Workflow AGENT_CAP (${this.limits.agent_cap}) reached at step '${name}'.`,
        { errorCode: "AGENT_CAP_EXCEEDED" },
      );
    }
    const estCost = options.estimatedCostUsd ?? Rational.ZERO;
    if (
      this.limits.max_budget_usd !== null &&
      this.spentUsd.add(estCost).gt(this.limits.max_budget_usd)
    ) {
      throw new WorkflowLimitExceededError(
        `Workflow USD budget (${this.limits.max_budget_usd.toString()}) would be exceeded at step '${name}'.`,
        { errorCode: "WORKFLOW_BUDGET_EXCEEDED" },
      );
    }

    this.agentCallsUsed += 1;
    const rawOut = await this.agentSem.run(() =>
      this.agentExecutor!(execId, prompt, options.schema ?? null),
    );

    let value: unknown = rawOut;
    let stepCost = estCost;
    if (Array.isArray(rawOut) && rawOut.length === 2 && rawOut[1] instanceof Rational) {
      value = rawOut[0];
      stepCost = rawOut[1];
    }

    this.spentUsd = this.spentUsd.add(stepCost);
    if (
      this.limits.max_budget_usd !== null &&
      this.spentUsd.gt(this.limits.max_budget_usd)
    ) {
      throw new WorkflowLimitExceededError(
        `Workflow USD budget (${this.limits.max_budget_usd.toString()}) exceeded after step '${name}'.`,
        { errorCode: "WORKFLOW_BUDGET_EXCEEDED" },
      );
    }

    if (options.schema) {
      if (typeof value === "string") {
        const [parsed] = safeJsonParseAndRepair(value);
        value = parsed;
      }
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        throw new Error(
          `Workflow agent '${name}' returned non-object output for JSON schema validation.`,
        );
      }
      const val = ToolArgumentValidator.validate(options.schema, value as Record<string, unknown>);
      if (!val.ok) {
        throw new Error(
          `Workflow agent '${name}' schema validation failed (${val.error_code}): ${val.hint}`,
        );
      }
      value = val.arguments;
    }

    if (this.journal !== null) {
      const recPayload = { name, executor_id: execId, value };
      this.journal.append(skey, recPayload);
      this.replayed.set(skey, recPayload);
    }
    return value;
  }

  public async parallel(
    thunks: ReadonlyArray<
      readonly [string, () => Promise<unknown> | unknown] | (() => Promise<unknown> | unknown)
    >,
    options: { failFast?: boolean } = {},
  ): Promise<ParallelBatchResult> {
    const normalized: Array<readonly [string, () => Promise<unknown> | unknown]> = [];
    for (let idx = 0; idx < thunks.length; idx += 1) {
      const item = thunks[idx]!;
      const [bid, fn] = Array.isArray(item)
        ? [String(item[0]), item[1] as () => Promise<unknown> | unknown]
        : [`branch_${idx}`, item as () => Promise<unknown> | unknown];
      if (typeof fn !== "function") {
        throw new TypeError(
          `PARALLEL_REQUIRES_THUNK_CALLABLE: branch '${bid}' must be a zero-arg callable thunk.`,
        );
      }
      normalized.push([bid, fn]);
    }

    const settled = await Promise.allSettled(
      normalized.map(([, fn]) => this.branchSem.run(async () => await fn())),
    );

    const results: Record<string, unknown> = {};
    const errors: Record<string, string> = {};
    const branches: ParallelBranchResult[] = [];
    let firstErr: unknown = null;

    for (let i = 0; i < normalized.length; i += 1) {
      const [bid] = normalized[i]!;
      const outcome = settled[i]!;
      if (outcome.status === "rejected") {
        if (firstErr === null) firstErr = outcome.reason;
        const msg =
          outcome.reason instanceof Error
            ? `${outcome.reason.name}: ${outcome.reason.message}`
            : String(outcome.reason);
        errors[bid] = msg;
        branches.push(Object.freeze({ branch_id: bid, ok: false, error: msg }));
        this.log("parallel_branch_failed", { branch_id: bid, error: msg });
      } else {
        results[bid] = outcome.value;
        branches.push(Object.freeze({ branch_id: bid, ok: true, value: outcome.value }));
      }
    }

    const batch: ParallelBatchResult = Object.freeze({
      results,
      errors,
      branches: Object.freeze(branches),
      all_succeeded: Object.keys(errors).length === 0,
    });
    if (options.failFast && firstErr !== null) {
      throw firstErr;
    }
    return batch;
  }

  public async pipeline<T = unknown>(
    initial: unknown,
    stages: ReadonlyArray<readonly [string, (val: unknown) => Promise<unknown> | unknown]>,
  ): Promise<T> {
    let cur = initial;
    for (const [stageName, fn] of stages) {
      cur = await this.phase(stageName, () => fn(cur));
    }
    return cur as T;
  }
}

export type WorkflowFn = (
  runtime: WorkflowRuntime,
  payload: Record<string, unknown>,
) => Promise<unknown>;

export class WorkflowRegistry {
  private readonly workflows = new Map<string, WorkflowFn>();

  public register(name: string, fn: WorkflowFn): void {
    const clean = name.trim();
    if (!clean) throw new Error("Workflow name must be non-empty.");
    if (this.workflows.has(clean)) {
      throw new Error(`DUPLICATE_WORKFLOW_NAME:${clean}`);
    }
    this.workflows.set(clean, fn);
  }

  public has(name: string): boolean {
    return this.workflows.has(name);
  }

  public listWorkflows(): string[] {
    return [...this.workflows.keys()].sort();
  }

  public async run(
    name: string,
    options: { runtime: WorkflowRuntime; payload?: Record<string, unknown> },
  ): Promise<unknown> {
    const fn = this.workflows.get(name);
    if (!fn) {
      throw new Error(`UNREGISTERED_WORKFLOW:${name}`);
    }
    return await fn(options.runtime, { ...(options.payload ?? {}) });
  }
}

// ---------------------------------------------------------------------------
// Subagent Attribution, Dirty-Context Compression (<900B) & ThinControllerGuard
// ---------------------------------------------------------------------------

export function escapeSubagentBriefText(rawText: string): string {
  return rawText
    .replace(/&/g, "&amp;")
    .replace(/<subagent_brief>/gi, "&lt;subagent_brief&gt;")
    .replace(/<\/subagent_brief>/gi, "&lt;/subagent_brief&gt;");
}

export interface SubagentResult {
  readonly executor_id: string;
  readonly task_id: string;
  readonly status: "ok" | "error";
  readonly summary: string;
  readonly raw_bytes: number;
  readonly compressed: boolean;
  readonly artifact_path: string | null;
  readonly error: string | null;
}

export function compressSubagentOutput(
  rawText: string,
  options: { executorId: string; maxBytes?: number; spillDir?: string | null },
): { summary: string; raw_bytes: number; compressed: boolean; artifact_path: string | null } {
  const maxBytes = Math.max(128, Math.trunc(options.maxBytes ?? 900));
  const encoded = Buffer.from(rawText, "utf8");
  const rawBytes = encoded.byteLength;
  if (rawBytes <= maxBytes) {
    return { summary: rawText, raw_bytes: rawBytes, compressed: false, artifact_path: null };
  }

  let artifactPath: string | null = null;
  if (options.spillDir) {
    fs.mkdirSync(options.spillDir, { recursive: true });
    const digest = crypto.createHash("sha256").update(encoded).digest("hex").slice(0, 12);
    const safeExec = options.executorId.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 32) || "sub";
    const outFile = path.resolve(options.spillDir, `subagent_${safeExec}_${digest}.txt`);
    fs.writeFileSync(outFile, encoded);
    artifactPath = outFile;
  }

  let note = `\n...[compressed ${rawBytes}B -> <=${maxBytes}B`;
  if (artifactPath) {
    note += `; full=${path.basename(artifactPath)}`;
  }
  note += "]";
  const noteBytes = Buffer.byteLength(note, "utf8");
  const budget = Math.max(64, maxBytes - noteBytes);
  const headBudget = Math.floor(budget * 0.7);
  const tailBudget = Math.max(16, budget - headBudget - 5);
  let head = encoded.subarray(0, headBudget).toString("utf8").trimEnd();
  const tail = encoded.subarray(encoded.byteLength - tailBudget).toString("utf8").trimStart();
  let summary = `${head}\n...\n${tail}${note}`;
  while (Buffer.byteLength(summary, "utf8") > maxBytes && head.length > 16) {
    head = head.slice(0, -16);
    summary = `${head}\n...\n${tail}${note}`;
  }
  return { summary, raw_bytes: rawBytes, compressed: true, artifact_path: artifactPath };
}

export class ThinControllerGuard {
  public readonly max_controller_tokens: number;
  public readonly max_direct_read_bytes: number;

  public constructor(
    options: { maxControllerTokens?: number; maxDirectReadBytes?: number } = {},
  ) {
    this.max_controller_tokens = Math.max(512, Math.trunc(options.maxControllerTokens ?? 8000));
    this.max_direct_read_bytes = Math.max(256, Math.trunc(options.maxDirectReadBytes ?? 4096));
  }

  public checkContextBudget(texts: readonly string[]): readonly [boolean, number] {
    const est = texts.reduce((acc, t) => acc + estimateCjkAwareTokens(t), 0);
    return [est <= this.max_controller_tokens, est];
  }

  public checkArtifactReadAllowed(options: {
    byteSize: number;
    artifactRef?: string;
  }): readonly [boolean, string] {
    if (options.byteSize > this.max_direct_read_bytes) {
      return [
        false,
        `THIN_CONTROLLER_LARGE_ARTIFACT_BLOCKED: '${options.artifactRef || "artifact"}' (${options.byteSize}B > ${this.max_direct_read_bytes}B); delegate inspection to a read-only subagent or read summary.`,
      ];
    }
    return [true, "ok"];
  }

  public static assertDistinctActorAndVerifier(options: {
    actorId: string;
    verifierId: string;
  }): void {
    const a = options.actorId.trim();
    const v = options.verifierId.trim();
    if (!a || !v || a === v) {
      throw new Error(
        `ACTOR_VERIFIER_SEPARATION_VIOLATION: actor '${a}' and verifier '${v}' must be distinct identities.`,
      );
    }
  }
}
