/**
 * Vehicle 5: Subagent Isolation (Isolated + KV-Fork), TaskDag, WorktreeManager, HostMailbox & BlindReview.
 */

import fs from "node:fs";
import path from "node:path";

import { PolicyDeniedError } from "../../domain/errors.js";
import { type Message, type Principal, createMessage } from "../../domain/models.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import type { ToolSpec } from "../../domain/protocols.js";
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
  private readonly bindings = new Map<string, WorktreeBinding>();

  public constructor(baseDir: string) {
    this.baseDir = path.resolve(baseDir);
  }

  public createBinding(options: { threadId: string; branch: string }): WorktreeBinding {
    const safeId = assertSafeStorageId(options.threadId, "thread_id");
    fs.mkdirSync(this.baseDir, { recursive: true });
    const wtPath = assertPathContained(this.baseDir, path.join(this.baseDir, `wt_${safeId}`));
    fs.mkdirSync(wtPath, { recursive: true });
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
    fs.rmSync(contained, { recursive: true, force: true });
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
