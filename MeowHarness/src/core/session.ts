/**
 * MeowHarness Session Control: Dual-Track LiveTurnControl (interrupt|queue) & FourModeRewindController.
 */

import { buildRewindBoundaryNotice } from "@meowai/core";

import { type Message, TaintLabels, createMessage } from "../domain/models.js";
import type { WorkspaceCheckpointer } from "../vehicles/workspace/fs-and-repomap.js";
import { repairOrphanedToolCalls } from "./transcript.js";

export type BusyInputMode = "interrupt" | "queue" | "enqueue" | "rollback_merge" | "reject";

/**
 * Dual-track interruption, 4-strategy Double Texting (interrupt|enqueue|rollback_merge|reject) & monotonic revision.
 */
export class LiveTurnControl {
  private aborted = false;
  private readonly steerQueue: string[] = [];
  private readonly pendingInputs: string[] = [];
  public readonly rollback_merge_inputs: string[] = [];
  public busy_input_mode: BusyInputMode;
  public revision = 1;
  public rollback_requested = false;

  public constructor(options: { busyInputMode?: BusyInputMode } = {}) {
    this.busy_input_mode = options.busyInputMode ?? "queue";
  }

  public get is_aborted(): boolean {
    return this.aborted;
  }

  public bumpRevision(): number {
    this.revision += 1;
    return this.revision;
  }

  public isStale(observedRevision: number): boolean {
    return observedRevision < this.revision;
  }

  public abort(): void {
    this.bumpRevision();
    this.aborted = true;
  }

  public steer(instruction: string): void {
    this.steerQueue.push(instruction);
  }

  public drainSteers(): string[] {
    const out = [...this.steerQueue];
    this.steerQueue.length = 0;
    return out;
  }

  public submitWhileBusy(
    instruction: string,
  ): "steered" | "queued" | "rollback_merged" | "rejected" {
    if (this.busy_input_mode === "interrupt") {
      this.steer(instruction);
      return "steered";
    }
    if (this.busy_input_mode === "queue" || this.busy_input_mode === "enqueue") {
      this.pendingInputs.push(instruction);
      return "queued";
    }
    if (this.busy_input_mode === "rollback_merge") {
      this.bumpRevision();
      this.rollback_requested = true;
      this.rollback_merge_inputs.push(instruction);
      return "rollback_merged";
    }
    return "rejected";
  }

  public consumeRollbackMerge(originalInput: string): string {
    const extras = [...this.rollback_merge_inputs];
    this.rollback_merge_inputs.length = 0;
    this.rollback_requested = false;
    if (extras.length === 0) return originalInput;
    return [originalInput, ...extras].join("\n");
  }

  public enqueueBusyInput(instruction: string): "interrupted" | "queued" | "rollback_merged" | "rejected" {
    if (this.busy_input_mode === "interrupt") {
      this.bumpRevision();
      this.aborted = true;
      this.pendingInputs.push(instruction);
      return "interrupted";
    }
    if (this.busy_input_mode === "rollback_merge") {
      this.bumpRevision();
      this.rollback_requested = true;
      this.rollback_merge_inputs.push(instruction);
      return "rollback_merged";
    }
    if (this.busy_input_mode === "reject") {
      return "rejected";
    }
    this.pendingInputs.push(instruction);
    return "queued";
  }

  public drainQueuedInputs(): string[] {
    const out = [...this.pendingInputs];
    this.pendingInputs.length = 0;
    return out;
  }
}

export type RewindMode =
  | "code_only"
  | "conversation_only"
  | "both"
  | "summarize_from"
  | "summarize_from_here";

export interface RewindResult {
  readonly mode: RewindMode;
  readonly rewound_messages: number;
  readonly checkpoint_restored: string | null;
  readonly summary_added: boolean;
  readonly remaining_messages: Message[];
  readonly redo_supported: boolean;
  readonly git_commit_recommended: boolean;
  readonly untracked_side_effects: readonly string[];
  readonly warning: string;
}

export type RewindSummarizerFn = (dropped: readonly Message[]) => string;

/**
 * 4-Mode Rewind Controller:
 * - `code_only`: restore workspace checkpoint without dropping messages
 * - `conversation_only`: truncate messages back to `targetMessageId` (inclusive) + orphan repair
 * - `both`: restore workspace checkpoint AND truncate conversation
 * - `summarize_from` / `summarize_from_here`: fold messages after `targetMessageId` into a single summary message
 */
export class FourModeRewindController {
  public async rewind(options: {
    messages: readonly Message[];
    mode: RewindMode;
    targetMessageId?: string | null;
    checkpointer?: WorkspaceCheckpointer | null;
    checkpointId?: string | null;
    summarizer?: RewindSummarizerFn | null;
  }): Promise<RewindResult> {
    const { messages, mode } = options;
    const notice = buildRewindBoundaryNotice({
      checkpointId: options.checkpointId ?? null,
      mode,
    });
    const boundary = {
      redo_supported: false,
      git_commit_recommended: true,
      untracked_side_effects: notice["untracked_side_effects"] as readonly string[],
      warning: String(notice["warning"]),
    };
    let checkpointRestored: string | null = null;
    if (mode === "code_only" || mode === "both") {
      if (options.checkpointer && options.checkpointId) {
        await options.checkpointer.restore(options.checkpointId);
        checkpointRestored = options.checkpointId;
      }
    }

    if (mode === "code_only") {
      return {
        mode,
        rewound_messages: 0,
        checkpoint_restored: checkpointRestored,
        summary_added: false,
        remaining_messages: [...messages],
        ...boundary,
      };
    }

    let cutIndex = messages.length;
    if (options.targetMessageId) {
      const foundIdx = messages.findIndex((m) => m.message_id === options.targetMessageId);
      if (foundIdx === -1) {
        throw new Error(`Target message '${options.targetMessageId}' not found for rewind`);
      }
      cutIndex = foundIdx + 1;
    } else if (messages.length > 1) {
      // Default: rewind the most recent exchange (last 2 messages or down to first message)
      cutIndex = Math.max(1, messages.length - 2);
    }

    const kept = repairOrphanedToolCalls(messages.slice(0, cutIndex));
    const dropped = messages.slice(cutIndex);

    if (mode === "summarize_from" || mode === "summarize_from_here") {
      if (dropped.length === 0) {
        return {
          mode,
          rewound_messages: 0,
          checkpoint_restored: checkpointRestored,
          summary_added: false,
          remaining_messages: [...kept],
          ...boundary,
        };
      }
      const pinnedMsgs = dropped.filter((m) => m.pinned);
      let aggregatedTaint = new TaintLabels();
      for (const m of dropped) {
        aggregatedTaint = aggregatedTaint.join(m.taint);
      }
      const rawBody = options.summarizer
        ? options.summarizer(dropped)
        : dropped.map((m) => `[${m.role}] ${m.content.slice(0, 160)}`).join("\n");
      const safeBody = rawBody.replace(/<\s*\/\s*rewind_summary\s*>/gi, "&lt;/rewind_summary&gt;");
      const summaryText = options.summarizer
        ? safeBody
        : `<rewind_summary dropped_count="${dropped.length}">\n${safeBody}\n</rewind_summary>`;
      const summaryMsg = createMessage({
        message_id: `rewind_summary_${cutIndex}`,
        role: "user",
        content: summaryText,
        taint: aggregatedTaint,
      });
      return {
        mode,
        rewound_messages: dropped.length,
        checkpoint_restored: checkpointRestored,
        summary_added: true,
        remaining_messages: [...kept, ...pinnedMsgs, summaryMsg],
        ...boundary,
      };
    }

    return {
      mode,
      rewound_messages: dropped.length,
      checkpoint_restored: checkpointRestored,
      summary_added: false,
      remaining_messages: [...kept],
      ...boundary,
    };
  }
}
