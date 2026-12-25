/**
 * Vehicle 5: Subagent Isolation (Isolated + KV-Fork), TaskDag, WorktreeManager, HostMailbox & BlindReview.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { CoreWorkflowJournal } from "@meowai/core";

import { PolicyDeniedError } from "../../domain/errors.js";
import {
  type Message,
  PermissionMode,
  type Principal,
  createMessage,
} from "../../domain/models.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import type { ToolSpec } from "../../domain/protocols.js";
import { type HookEngine, HookEvent } from "../governance/hooks-and-plan.js";
import { assertPathContained, assertSafeStorageId } from "../workspace/fs-and-repomap.js";

export function escapeSubagentBrief(rawText: string): string {
  return rawText
    .replace(/&/g, "&amp;")
    .replace(/<subagent_brief>/gi, "&lt;subagent_brief&gt;")
    .replace(/<\/subagent_brief>/gi, "&lt;/subagent_brief&gt;");
}

export interface SubagentLaunchContext {
  readonly mode: "isolated" | "fork";
  readonly child_principal: Principal;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly recursion_locked: boolean;
}

/**
 * Spawns isolated (disallowedTools preserving MCP) or KV-cache-preserving fork subagents.
 */
export class SubagentIsolator {
  public static spawnIsolated(options: {
    parentPrincipal: Principal;
    availableTools: readonly ToolSpec[];
    brief: string;
    disallowedTools?: ReadonlySet<string>;
    allowedScopes?: readonly string[];
    maxDepth?: number;
  }): SubagentLaunchContext {
    const maxDepth = options.maxDepth ?? 2;
    const disallowed =
      options.disallowedTools ?? new Set(["spawn_subagent", "remove_worktree"]);
    const allowedScopes = options.allowedScopes ?? ["read"];

    if (options.parentPrincipal.delegation_depth >= maxDepth) {
      throw new PolicyDeniedError(`Subagent depth limit ${maxDepth} reached.`, {
        ruleId: "SUBAGENT_DEPTH_CAP",
      });
    }
    const child = options.parentPrincipal.narrowForSubagent({
      allowedScopes,
      maxDepth,
    });
    const filtered = options.availableTools.filter((t) => !disallowed.has(t.name));
    return Object.freeze({
      mode: "isolated",
      child_principal: child,
      messages: Object.freeze([
        createMessage({ message_id: "sub_brief", role: "user", content: options.brief }),
      ]),
      tools: Object.freeze(filtered),
      recursion_locked: true,
    });
  }

  public static spawnKvFork(options: {
    parentPrincipal: Principal;
    parentMessages: readonly Message[];
    parentTools: readonly ToolSpec[];
    brief: string;
    disallowedTools?: ReadonlySet<string>;
    allowedScopes?: readonly string[] | null;
    maxDepth?: number;
  }): SubagentLaunchContext {
    const maxDepth = options.maxDepth ?? 2;
    const disallowed =
      options.disallowedTools ?? new Set(["spawn_subagent", "remove_worktree"]);
    if (options.parentPrincipal.delegation_depth >= maxDepth) {
      throw new PolicyDeniedError(`Fork depth limit ${maxDepth} reached.`, {
        ruleId: "SUBAGENT_DEPTH_CAP",
      });
    }
    const child = options.parentPrincipal.narrowForSubagent({
      allowedScopes: options.allowedScopes ?? null,
      maxDepth,
    });
    const clonedMsgs = options.parentMessages.map((m) =>
      createMessage({
        message_id: m.message_id,
        role: m.role,
        content: m.content,
        reasoning_blocks: m.reasoning_blocks,
        tool_calls: m.tool_calls,
        tool_result: m.tool_result,
        taint: m.taint,
        pinned: m.pinned,
      }),
    );
    const filteredTools = options.parentTools.filter((t) => !disallowed.has(t.name));
    return Object.freeze({
      mode: "fork",
      child_principal: child,
      messages: Object.freeze([
        ...clonedMsgs,
        createMessage({
          message_id: "fork_brief",
          role: "user",
          content: `<subagent_brief>${escapeSubagentBrief(options.brief)}</subagent_brief>`,
        }),
      ]),
      tools: Object.freeze(filteredTools),
      recursion_locked: true,
    });
  }
}

export type TaskStatus = "pending" | "in_progress" | "completed" | "failed";

export interface TaskNode {
  readonly task_id: string;
  readonly title: string;
  status: TaskStatus;
  blocked_by: readonly string[];
}

export class TaskDag {
  private readonly tasks = new Map<string, TaskNode>();

  private hasCycle(taskId: string, deps: readonly string[]): boolean {
    const visited = new Set<string>();
    const stack = [...deps];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur === taskId) return true;
      if (!visited.has(cur)) {
        visited.add(cur);
        const node = this.tasks.get(cur);
        if (node) {
          for (const d of node.blocked_by) stack.push(d);
        }
      }
    }
    return false;
  }

  public create(options: {
    taskId: string;
    title: string;
    blockedBy?: readonly string[];
  }): TaskNode {
    const blockedBy = options.blockedBy ?? [];
    if (this.hasCycle(options.taskId, blockedBy)) {
      throw new Error(`Cycle detected adding task '${options.taskId}'`);
    }
    const node: TaskNode = {
      task_id: options.taskId,
      title: options.title,
      status: "pending",
      blocked_by: [...blockedBy],
    };
    this.tasks.set(options.taskId, node);
    return node;
  }

  public addDep(options: { taskId: string; depId: string }): void {
    if (this.hasCycle(options.taskId, [options.depId])) {
      throw new Error(`Cycle detected: ${options.taskId} -> ${options.depId}`);
    }
    const node = this.tasks.get(options.taskId);
    if (!node) {
      throw new Error(`Unknown task '${options.taskId}'`);
    }
    if (!node.blocked_by.includes(options.depId)) {
      node.blocked_by = [...node.blocked_by, options.depId];
    }
  }

  public complete(taskId: string): string[] {
    const target = this.tasks.get(taskId);
    if (!target) {
      throw new Error(`Unknown task '${taskId}'`);
    }
    target.status = "completed";
    const unblocked: string[] = [];
    for (const t of this.tasks.values()) {
      if (
        t.status === "pending" &&
        t.blocked_by.includes(taskId) &&
        t.blocked_by.every((d) => this.tasks.get(d)?.status === "completed")
      ) {
        unblocked.push(t.task_id);
      }
    }
    return unblocked.sort();
  }
}

export interface WorktreeBinding {
  readonly thread_id: string;
  readonly branch: string;
  readonly path: string;
  active: boolean;
}

/**
 * Parallel branch isolator (explicitly NOT a security sandbox; host-only remove; Fail-Closed on broken binding).
 */
export class WorktreeManager {
  private readonly baseDir: string;
  private readonly repoRoot: string | null;
  private readonly useRealGitWorktree: boolean;
  private readonly bindings = new Map<string, WorktreeBinding>();

  public constructor(
    baseDir: string,
    options: { repoRoot?: string | null; useRealGitWorktree?: boolean } = {},
  ) {
    this.baseDir = path.resolve(baseDir);
    this.repoRoot = options.repoRoot ? path.resolve(options.repoRoot) : null;
    this.useRealGitWorktree = options.useRealGitWorktree ?? false;
  }

  public createBinding(options: { threadId: string; branch: string }): WorktreeBinding {
    const safeId = assertSafeStorageId(options.threadId, "thread_id");
    fs.mkdirSync(this.baseDir, { recursive: true });
    const wtPath = assertPathContained(this.baseDir, path.join(this.baseDir, `wt_${safeId}`));
    if (this.useRealGitWorktree && this.repoRoot && fs.existsSync(path.join(this.repoRoot, ".git"))) {
      execFileSync("git", ["worktree", "add", "-b", options.branch, wtPath], {
        cwd: this.repoRoot,
        stdio: "pipe",
      });
    } else {
      fs.mkdirSync(wtPath, { recursive: true });
    }
    const binding: WorktreeBinding = {
      thread_id: safeId,
      branch: options.branch,
      path: wtPath,
      active: true,
    };
    this.bindings.set(safeId, binding);
    return binding;
  }

  public assertHealthyBinding(threadId: string): WorktreeBinding {
    const binding = this.bindings.get(threadId);
    if (!binding || !binding.active || !fs.existsSync(binding.path)) {
      throw new PolicyDeniedError(
        `Broken worktree binding for '${threadId}' (fail-closed; refusing main-tree fallback).`,
        { ruleId: "WORKTREE_BROKEN_BINDING" },
      );
    }
    return binding;
  }

  public removeWorktree(options: { threadId: string; callerIsHost: boolean }): boolean {
    if (!options.callerIsHost) {
      throw new PolicyDeniedError("remove_worktree is restricted to host runtime only.", {
        ruleId: "HOST_ONLY_OP",
      });
    }
    const binding = this.bindings.get(options.threadId);
    if (!binding) return false;
    this.bindings.delete(options.threadId);
    binding.active = false;
    const contained = assertPathContained(this.baseDir, binding.path);
    if (this.useRealGitWorktree && this.repoRoot && fs.existsSync(path.join(this.repoRoot, ".git"))) {
      try {
        execFileSync("git", ["worktree", "remove", "--force", contained], {
          cwd: this.repoRoot,
          stdio: "pipe",
        });
      } catch {
        fs.rmSync(contained, { recursive: true, force: true });
      }
    } else {
      fs.rmSync(contained, { recursive: true, force: true });
    }
    return true;
  }
}

/**
 * Host-exclusively-consumed mailbox (never exposed as check_inbox tool) + TeamClock tail.
 */
export class HostOwnedMailbox {
  public readonly clock: ClockPort;
  private readonly queues = new Map<string, Array<Record<string, string>>>();

  public constructor(options: { clock?: ClockPort | null } = {}) {
    this.clock = options.clock ?? new SystemClock();
  }

  public post(options: { recipient: string; sender: string; message: string }): void {
    const list = this.queues.get(options.recipient) ?? [];
    list.push({
      sender: options.sender,
      message: options.message,
      ts: this.clock.nowUtc().toISOString(),
    });
    this.queues.set(options.recipient, list);
  }

  public drainForHost(recipient: string): Array<Record<string, string>> {
    const list = this.queues.get(recipient) ?? [];
    this.queues.delete(recipient);
    return list;
  }

  public static teamClockTail(elapsedS: number, deadlineS: number): string {
    return `[TeamClock elapsed=${elapsedS.toFixed(1)}s / deadline=${deadlineS.toFixed(1)}s]`;
  }
}

export type BlindReviewVerdict = "UPHOLD" | "REJECT" | "CONCEDE" | "MISSED";

export interface BlindReviewPosition {
  readonly reviewer: string;
  readonly verdict: BlindReviewVerdict;
  readonly rationale: string;
}

export function adjudicateBlindPanel(
  positions: readonly BlindReviewPosition[],
): Record<string, unknown> {
  const verdicts = new Set(positions.map((p) => p.verdict));
  if (verdicts.size === 1 && verdicts.has("UPHOLD")) {
    return { status: "CONSENSUS_UPHOLD", disputes: [] };
  }
  if (verdicts.size === 1 && verdicts.has("REJECT")) {
    return { status: "CONSENSUS_REJECT", disputes: [] };
  }
  return {
    status: "CONTESTED",
    disputes: positions.map((p) => `${p.reviewer}(${p.verdict}): ${p.rationale}`),
  };
}

/**
 * Structured 4-part delegation brief preventing ambiguous subagent drift.
 */
export class FourPartSubagentBrief {
  public readonly objective: string;
  public readonly output_format: string;
  public readonly tool_guidance: string;
  public readonly boundaries: string;

  public constructor(options: {
    objective: string;
    outputFormat: string;
    toolGuidance: string;
    boundaries: string;
  }) {
    this.objective = options.objective.trim();
    this.output_format = options.outputFormat.trim();
    this.tool_guidance = options.toolGuidance.trim();
    this.boundaries = options.boundaries.trim();
    Object.freeze(this);
  }

  public render(): string {
    return [
      `## Objective\n${this.objective}`,
      `## Output Format\n${this.output_format}`,
      `## Tool Guidance\n${this.tool_guidance}`,
      `## Boundaries\n${this.boundaries}`,
    ].join("\n\n");
  }
}

const SUBAGENT_FORBIDDEN_TOOLS = new Set(["check_inbox", "spawn_subagent", "remove_worktree"]);

export interface SubagentRunResult {
  readonly subagent_id: string;
  readonly mode: "isolated" | "fork";
  readonly permission_mode: PermissionMode;
  readonly delegation_depth: number;
  readonly output: Record<string, unknown>;
}

export type SubagentExecutorFn = (
  ctx: SubagentLaunchContext,
  effectiveMode: PermissionMode,
) => Promise<Record<string, unknown>>;

/**
 * Runnable depth-capped SubagentRunner stripping bypassPermissions & host-only tools,
 * supporting foreground/background execution and SubagentStart/SubagentStop lifecycle hooks.
 */
export class SubagentRunner {
  private readonly hooks: HookEngine | null;
  private readonly executor: SubagentExecutorFn;
  private counter = 0;

  public constructor(options: {
    executor: SubagentExecutorFn;
    hooks?: HookEngine | null;
  }) {
    this.executor = options.executor;
    this.hooks = options.hooks ?? null;
  }

  public async run(options: {
    parentPrincipal: Principal;
    availableTools: readonly ToolSpec[];
    brief: string | FourPartSubagentBrief;
    mode?: "isolated" | "fork";
    parentMessages?: readonly Message[];
    requestedPermissionMode?: PermissionMode;
    allowedScopes?: readonly string[];
    background?: boolean;
  }): Promise<SubagentRunResult | { subagent_id: string; promise: Promise<SubagentRunResult> }> {
    this.counter += 1;
    const subId = `sub_${this.counter}`;
    const renderedBrief =
      options.brief instanceof FourPartSubagentBrief ? options.brief.render() : options.brief;
    // Strip bypassPermissions unconditionally for subagents
    const effectivePermMode =
      options.requestedPermissionMode === PermissionMode.BYPASS_PERMISSIONS ||
      !options.requestedPermissionMode
        ? PermissionMode.DONT_ASK
        : options.requestedPermissionMode;
    const runMode = options.mode ?? "isolated";
    const launchCtx =
      runMode === "fork"
        ? SubagentIsolator.spawnKvFork({
            parentPrincipal: options.parentPrincipal,
            parentMessages: options.parentMessages ?? [],
            parentTools: options.availableTools,
            brief: renderedBrief,
            disallowedTools: SUBAGENT_FORBIDDEN_TOOLS,
            allowedScopes: options.allowedScopes ?? ["read"],
            maxDepth: 1,
          })
        : SubagentIsolator.spawnIsolated({
            parentPrincipal: options.parentPrincipal,
            availableTools: options.availableTools,
            brief: renderedBrief,
            disallowedTools: SUBAGENT_FORBIDDEN_TOOLS,
            allowedScopes: options.allowedScopes ?? ["read"],
            maxDepth: 1,
          });

    const executeTask = async (): Promise<SubagentRunResult> => {
      if (this.hooks) {
        await this.hooks.dispatch(HookEvent.SUBAGENT_START, {
          subagent_id: subId,
          mode: runMode,
          depth: launchCtx.child_principal.delegation_depth,
        });
      }
      let output: Record<string, unknown>;
      try {
        output = await this.executor(launchCtx, effectivePermMode);
      } finally {
        if (this.hooks) {
          await this.hooks.dispatch(HookEvent.SUBAGENT_STOP, {
            subagent_id: subId,
            mode: runMode,
          });
        }
      }
      return {
        subagent_id: subId,
        mode: runMode,
        permission_mode: effectivePermMode,
        delegation_depth: launchCtx.child_principal.delegation_depth,
        output,
      };
    };

    if (options.background) {
      return { subagent_id: subId, promise: executeTask() };
    }
    return await executeTask();
  }
}

export interface DynamicWorkflowStep {
  readonly step_id: string;
  readonly run: (priorResults: Record<string, Record<string, unknown>>) => Promise<Record<string, unknown>>;
}

/**
 * Crash-safe DynamicWorkflowRunner backed by @meowai/core CoreWorkflowJournal.
 */
export class DynamicWorkflowRunner {
  private readonly journal: CoreWorkflowJournal;

  public constructor(journalDir: string, options: { filename?: string } = {}) {
    this.journal = new CoreWorkflowJournal(journalDir, options);
  }

  public async runSteps(
    workflowId: string,
    steps: readonly DynamicWorkflowStep[],
  ): Promise<Record<string, Record<string, unknown>>> {
    const prior = this.journal.loadAll();
    const results: Record<string, Record<string, unknown>> = {};
    for (const step of steps) {
      const key = CoreWorkflowJournal.semanticKey(workflowId, { step_id: step.step_id });
      const cached = prior.get(key);
      if (cached !== undefined) {
        results[step.step_id] = cached;
        continue;
      }
      const out = await step.run({ ...results });
      this.journal.append(key, out);
      results[step.step_id] = out;
    }
    return results;
  }
}

export type DispatcherLifecycleState = "idle" | "running" | "draining" | "stopped";

export class DispatcherStateController {
  public state: DispatcherLifecycleState = "idle";
  public readonly max_concurrency: number;
  private readonly activeJobs = new Set<string>();

  public constructor(options: { maxConcurrency?: number } = {}) {
    this.max_concurrency = Math.max(1, options.maxConcurrency ?? 4);
  }

  public start(): void {
    this.state = "running";
  }

  public beginDrain(): void {
    this.state = "draining";
  }

  public stop(): void {
    this.state = "stopped";
  }

  public canAccept(): boolean {
    return this.state === "running" && this.activeJobs.size < this.max_concurrency;
  }

  public acquireJob(jobId: string): boolean {
    if (!this.canAccept()) return false;
    this.activeJobs.add(jobId);
    return true;
  }

  public releaseJob(jobId: string): void {
    this.activeJobs.delete(jobId);
    if (this.state === "draining" && this.activeJobs.size === 0) {
      this.state = "stopped";
    }
  }

  public get active_count(): number {
    return this.activeJobs.size;
  }
}
