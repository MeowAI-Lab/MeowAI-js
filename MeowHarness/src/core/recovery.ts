/**
 * MeowHarness Reactive Recovery: prompt_too_long Emergency Compaction & Stage-2 Continuation State.
 */

import { MeowHarnessError, TransientInfraError } from "../domain/errors.js";
import type { Message } from "../domain/models.js";
import {
  type ContextCompactionEngine,
  projectToolPairClosure,
} from "../vehicles/context/compaction.js";

export const CONTINUATION_PROMPT =
  "Your previous response was truncated due to max_tokens. Continue seamlessly from where you stopped without repeating prior content.";

export interface RecoveryState {
  prompt_too_long_recoveries: number;
  max_tokens_continuations: number;
  fallback_switches: number;
  loop_warnings: number;
}

export function createRecoveryState(): RecoveryState {
  return {
    prompt_too_long_recoveries: 0,
    max_tokens_continuations: 0,
    fallback_switches: 0,
    loop_warnings: 0,
  };
}

const PROMPT_TOO_LONG_RE =
  /prompt[\s_-]*too[\s_-]*long|context[\s_-]*length[\s_-]*exceeded|maximum[\s_-]*context[\s_-]*length|input[\s_-]*is[\s_-]*too[\s_-]*long/i;

export function isPromptTooLongError(err: unknown): boolean {
  if (err instanceof TransientInfraError) {
    if (err.status_code === 413 || err.error_code === "PROMPT_TOO_LONG") {
      return true;
    }
  }
  if (err instanceof MeowHarnessError && err.error_code === "PROMPT_TOO_LONG") {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return PROMPT_TOO_LONG_RE.test(msg);
}

/**
 * Reactive emergency compaction invoked when upstream LLM rejects a prompt with prompt_too_long / 413.
 */
export function reactiveEmergencyCompact(
  messages: readonly Message[],
  compaction: ContextCompactionEngine,
  summaryId: string,
): Message[] {
  if (messages.length <= 2) {
    return [...messages];
  }
  const compacted = compaction.compactHistorySidecar(messages, {
    summaryId: `emergency_${summaryId}`,
  });
  if (compacted.length < messages.length) {
    return compacted;
  }
  const target = Math.max(2, Math.floor(messages.length / 2));
  return projectToolPairClosure(messages, { targetCount: target });
}
