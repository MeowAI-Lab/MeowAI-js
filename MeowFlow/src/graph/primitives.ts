/**
 * Pure Pregel graph value objects, dynamic routing primitives, and static lint types.
 */

import type { RunEvent } from "../domain/models.js";
import type { ResumeCommand } from "./hitl.js";

export const START = "__start__";
export const END = "__end__";

export enum DoubleTextingStrategy {
  REJECT = "reject",
  INTERRUPT = "interrupt",
  ROLLBACK = "rollback",
  ROLLBACK_MERGE = "rollback_merge",
  ENQUEUE = "enqueue",
}

export class Send {
  public readonly node: string;
  public readonly payload: Record<string, unknown>;
  public readonly task_id: string | null;

  public constructor(node: string, payload: Record<string, unknown>, taskId?: string | null) {
    this.node = node;
    this.payload = { ...payload };
    this.task_id = taskId ?? null;
    Object.freeze(this);
  }
}

export class Command {
  public static readonly PARENT = "parent" as const;

  public readonly update: Record<string, unknown>;
  public readonly goto: string | readonly (string | Send)[] | null;
  public readonly graph: "current" | "parent";
  public readonly resume: ResumeCommand | null;

  public constructor(
    options: {
      update?: Record<string, unknown>;
      goto?: string | Send | readonly (string | Send)[] | null;
      graph?: "current" | "parent";
      resume?: ResumeCommand | null;
    } = {},
  ) {
    this.update = { ...(options.update ?? {}) };
    if (options.goto instanceof Send) {
      this.goto = Object.freeze([options.goto]);
    } else if (Array.isArray(options.goto)) {
      this.goto = Object.freeze([...options.goto]);
    } else if (typeof options.goto === "string") {
      this.goto = options.goto;
    } else {
      this.goto = null;
    }
    this.graph = options.graph ?? "current";
    this.resume = options.resume ?? null;
    Object.freeze(this);
  }

  public static fromResume(resumeCommand: ResumeCommand): Command {
    return new Command({ resume: resumeCommand });
  }
}

export class ParentCommandSignal extends Error {
  public readonly update: Record<string, unknown>;
  public readonly goto: Array<string | Send>;
  public readonly child_state: Record<string, unknown>;

  public constructor(options: {
    update: Record<string, unknown>;
    goto: Array<string | Send>;
    childState: Record<string, unknown>;
  }) {
    super("ParentCommandSignal");
    this.name = "ParentCommandSignal";
    this.update = { ...options.update };
    this.goto = [...options.goto];
    this.child_state = structuredClone(options.childState);
  }
}

export interface GraphRunResult {
  readonly thread_id: string;
  readonly run_id: string;
  readonly status: "completed" | "interrupted" | "aborted";
  readonly step: number;
  readonly checkpoint_id: string;
  readonly state: Record<string, unknown>;
  readonly pending_interrupt: Record<string, unknown> | null;
  readonly events: RunEvent[];
}

export interface GraphLintIssue {
  readonly code: string;
  readonly severity: "error" | "warning";
  readonly node: string | null;
  readonly message: string;
}

export type RouterFn = (
  state: Record<string, unknown>,
) => string | Send | readonly (string | Send)[];
