/**
 * Extension Slot 3: KV-Preserving Fork Subagent, Task DAG (Cycle Check), Blind Review & Host Mailbox.
 */

import { PolicyDeniedError } from "../../domain/errors.js";
import { type Message, type Principal, createMessage } from "../../domain/models.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import type { ToolSpec } from "../../domain/protocols.js";

export interface TaskNode {
  task_id: string;
  title: string;
  status: "pending" | "in_progress" | "completed" | "failed";
  blocked_by: readonly string[];
  owner: string | null;
}

export class TaskDag {
  private readonly tasks = new Map<string, TaskNode>();

  private createsCycle(taskId: string, deps: readonly string[]): boolean {
    const visited = new Set<string>();
    const stack = [...deps];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur === taskId) return true;
      if (visited.has(cur)) continue;
      visited.add(cur);
      const node = this.tasks.get(cur);
      if (node) {
        stack.push(...node.blocked_by);
      }
    }
    return false;
  }

  public createTask(options: {
    taskId: string;
    title: string;
    blockedBy?: readonly string[];
    owner?: string | null;
  }): TaskNode {
    if (this.tasks.has(options.taskId)) {
      throw new Error(`Duplicate task_id '${options.taskId}'`);
    }
    const deps = options.blockedBy ?? [];
    for (const dep of deps) {
      if (!this.tasks.has(dep)) {
        throw new Error(`Unknown dependency task '${dep}'`);
      }
    }
    if (this.createsCycle(options.taskId, deps)) {
      throw new Error(`Task '${options.taskId}' introduces a cycle in TaskDag`);
    }
    const node: TaskNode = {
      task_id: options.taskId,
      title: options.title,
      status: "pending",
      blocked_by: Object.freeze([...deps]),
      owner: options.owner ?? null,
    };
    this.tasks.set(options.taskId, node);
    return node;
  }

  public addDependency(options: { taskId: string; blockedById: string }): TaskNode {
    const node = this.tasks.get(options.taskId);
    if (!node || !this.tasks.has(options.blockedById)) {
      throw new Error("Both task_id and blocked_by_id must exist");
    }
    if (this.createsCycle(options.taskId, [options.blockedById])) {
      throw new Error(
        `Adding dependency ${options.taskId} -> ${options.blockedById} creates a cycle`,
      );
    }
    if (!node.blocked_by.includes(options.blockedById)) {
      node.blocked_by = Object.freeze([...node.blocked_by, options.blockedById]);
    }
    return node;
  }

  public completeTask(taskId: string): string[] {
    const node = this.tasks.get(taskId);
    if (!node) throw new Error(`Unknown task_id '${taskId}'`);
    node.status = "completed";
    const unblocked: string[] = [];
    for (const other of this.tasks.values()) {
      if (
        other.status === "pending" &&
        other.blocked_by.includes(taskId) &&
        other.blocked_by.every((d) => this.tasks.get(d)?.status === "completed")
      ) {
        unblocked.push(other.task_id);
      }
    }
    return unblocked.sort();
  }

  public readyTasks(): TaskNode[] {
    return [...this.tasks.values()].filter(
      (t) =>
        t.status === "pending" &&
        t.blocked_by.every((d) => this.tasks.get(d)?.status === "completed"),
    );
  }
}

export interface ForkedSubagentContext {
  readonly child_principal: Principal;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly forked_recursion_locked: boolean;
}

export class KvPreservingForkSubagent {
  public static fork(options: {
    parentPrincipal: Principal;
    parentMessages: readonly Message[];
    parentTools: readonly ToolSpec[];
    taskInstruction: string;
    allowedRoles?: readonly string[] | null;
    allowedScopes?: readonly string[] | null;
    maxDepth?: number;
  }): ForkedSubagentContext {
    const maxDepth = options.maxDepth ?? 2;
    if (options.parentPrincipal.delegation_depth >= maxDepth) {
      throw new PolicyDeniedError(
        `Subagent fork depth limit (${maxDepth}) reached; recursive fork blocked.`,
        { ruleId: "SUBAGENT_DEPTH_CAP" },
      );
    }
    const childPrincipal = options.parentPrincipal.narrowForSubagent({
      allowedRoles: options.allowedRoles,
      allowedScopes: options.allowedScopes,
      maxDepth,
    });
    const frozenTools = Object.freeze([...options.parentTools]);
    const childMessages = Object.freeze([
      ...options.parentMessages.map((m) => createMessage({ ...m })),
      createMessage({
        message_id: `fork_task_${childPrincipal.delegation_depth}`,
        role: "user",
        content: `<subagent_brief>${options.taskInstruction}</subagent_brief>`,
      }),
    ]);
    return Object.freeze({
      child_principal: childPrincipal,
      messages: childMessages,
      tools: frozenTools,
      forked_recursion_locked: true,
    });
  }
}

export interface ReviewerPosition {
  readonly reviewer_id: string;
  readonly verdict: "UPHOLD" | "REJECT" | "CONCEDE" | "MISSED";
  readonly rationale: string;
}

export interface BlindPanelOutcome {
  readonly status: "CONSENSUS_UPHOLD" | "CONSENSUS_REJECT" | "CONTESTED";
  readonly dispute_points: readonly string[];
  readonly positions: readonly ReviewerPosition[];
}

export class BlindReviewPanel {
  public static adjudicate(positions: readonly ReviewerPosition[]): BlindPanelOutcome {
    if (positions.length === 0) {
      throw new Error("BlindReviewPanel requires at least one reviewer position");
    }
    const verdicts = new Set(positions.map((p) => p.verdict));
    if (verdicts.size === 1 && verdicts.has("UPHOLD")) {
      return Object.freeze({
        status: "CONSENSUS_UPHOLD",
        dispute_points: Object.freeze([]),
        positions: Object.freeze([...positions]),
      });
    }
    if (verdicts.size === 1 && verdicts.has("REJECT")) {
      return Object.freeze({
        status: "CONSENSUS_REJECT",
        dispute_points: Object.freeze([]),
        positions: Object.freeze([...positions]),
      });
    }
    const disputes = Object.freeze(
      positions.map((p) => `${p.reviewer_id}(${p.verdict}): ${p.rationale}`),
    );
    return Object.freeze({
      status: "CONTESTED",
      dispute_points: disputes,
      positions: Object.freeze([...positions]),
    });
  }
}

export class HostOwnedMailbox {
  private readonly clock: ClockPort;
  private readonly inboxes = new Map<string, Array<Record<string, unknown>>>();

  public constructor(options: { clock?: ClockPort } = {}) {
    this.clock = options.clock ?? new SystemClock();
  }

  public post(options: { recipient: string; sender: string; content: string }): void {
    let inbox = this.inboxes.get(options.recipient);
    if (!inbox) {
      inbox = [];
      this.inboxes.set(options.recipient, inbox);
    }
    inbox.push({
      sender: options.sender,
      content: options.content,
      sent_at_utc: this.clock.nowUtc().toISOString(),
    });
  }

  public drainForHost(recipient: string): Array<Record<string, unknown>> {
    const items = this.inboxes.get(recipient) ?? [];
    this.inboxes.delete(recipient);
    return items;
  }

  public formatTeamClockTail(options: {
    elapsedSeconds: number;
    deadlineSeconds: number;
  }): string {
    return `[TeamClock elapsed=${options.elapsedSeconds.toFixed(1)}s / deadline=${options.deadlineSeconds.toFixed(1)}s]`;
  }
}
