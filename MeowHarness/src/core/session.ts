/**
 * MeowHarness Session Control: Dual-Track LiveTurnControl (interrupt|queue) & FourModeRewindController.
 */

import { type Message, createMessage } from "../domain/models.js";
import type { WorkspaceCheckpointer } from "../vehicles/workspace/fs-and-repomap.js";

export type BusyInputMode = "interrupt" | "queue";

/**
 * Dual-track interruption: Hard abort() vs Mid-Reasoning interactive steer() + busy-input policy (interrupt|queue).
 */
export class LiveTurnControl {
  private aborted = false;
  private readonly steerQueue: string[] = [];
  private readonly pendingInputs: string[] = [];
  public busy_input_mode: BusyInputMode;

  public constructor(options: { busyInputMode?: BusyInputMode } = {}) {
    this.busy_input_mode = options.busyInputMode ?? "queue";
  }

  public get is_aborted(): boolean {
    return this.aborted;
  }

  public abort(): void {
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

  public enqueueBusyInput(instruction: string): "interrupted" | "queued" {
    if (this.busy_input_mode === "interrupt") {
      this.aborted = true;
      this.pendingInputs.push(instruction);
      return "interrupted";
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

export type RewindMode = "code_only" | "conversation_only" | "both" | "summarize_from";

export interface RewindResult {
  readonly mode: RewindMode;
  readonly rewound_messages: number;
  readonly checkpoint_restored: string | null;
  readonly summary_added: boolean;
  readonly remaining_messages: Message[];
}

export type RewindSummarizerFn = (dropped: readonly Message[]) => string;

/**
 * 4-Mode Rewind Controller:
 * - `code_only`: restore workspace checkpoint without dropping messages
 * - `conversation_only`: truncate messages back to `targetMessageId` (inclusive) without touching disk
 * - `both`: restore workspace checkpoint AND truncate conversation
 * - `summarize_from`: fold messages after `targetMessageId` into a single developer summary message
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

    const kept = messages.slice(0, cutIndex);
    const dropped = messages.slice(cutIndex);

    if (mode === "summarize_from") {
      if (dropped.length === 0) {
        return {
          mode,
          rewound_messages: 0,
          checkpoint_restored: checkpointRestored,
          summary_added: false,
          remaining_messages: [...kept],
        };
      }
      const summaryText = options.summarizer
        ? options.summarizer(dropped)
        : `<rewind_summary dropped_count="${dropped.length}">\n${dropped
            .map((m) => `[${m.role}] ${m.content.slice(0, 160)}`)
            .join("\n")}\n</rewind_summary>`;
      const summaryMsg = createMessage({
        message_id: `rewind_summary_${cutIndex}`,
        role: "developer",
        content: summaryText,
      });
      return {
        mode,
        rewound_messages: dropped.length,
        checkpoint_restored: checkpointRestored,
        summary_added: true,
        remaining_messages: [...kept, summaryMsg],
      };
    }

    return {
      mode,
      rewound_messages: dropped.length,
      checkpoint_restored: checkpointRestored,
      summary_added: false,
      remaining_messages: [...kept],
    };
  }
}
