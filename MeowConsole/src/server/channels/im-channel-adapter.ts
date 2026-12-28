/**
 * Multi-IM Channel Production Pitfall Adapter (Stage 5):
 * Supports Slack, WeCom (企微), Feishu (飞书), WeChat Official Account (公众号),
 * and WeChat MiniProgram (小程序) with built-in platform guardrails:
 *
 * 1. `< 3s` fast `ack()` response builder (prevents webhook duplicate retries across IM platforms)
 * 2. Feishu mandatory outbound email/PII stripping via `redactPiiFailClosed()` (prevents silent drop)
 * 3. `< 90s` progressive multimodal chunking (prevents 2-minute silent platform timeout)
 * 4. WeChat Official Account button -> numeric text menu fallback
 * 5. WeChat MiniProgram starter prompt hard cap (`<= 3`)
 */

import { redactPiiFailClosed } from "@/server/crypto/pii-gateway";

export type ImChannelKind =
  | "slack"
  | "wecom"
  | "feishu"
  | "wechat_official"
  | "wechat_miniprogram";

export const MAX_IM_ACK_DEADLINE_MS = 2500;
export const MAX_PROGRESSIVE_CHUNK_WINDOW_SECONDS = 85;
export const MAX_MINIPROGRAM_STARTER_PROMPTS = 3;

export interface ImActionButton {
  readonly id: string;
  readonly label: string;
}

export interface ImOutgoingMessageInput {
  readonly text: string;
  readonly buttons?: readonly ImActionButton[];
  readonly starterPrompts?: readonly string[];
  readonly mediaUrls?: readonly string[];
}

export interface ImFormattedReply {
  readonly channel: ImChannelKind;
  readonly text: string;
  readonly buttons: readonly ImActionButton[];
  readonly starterPrompts: readonly string[];
  readonly piiRedactedLabels: readonly string[];
  readonly numericMenuConverted: boolean;
  readonly starterPromptsTruncated: boolean;
}

/** Build a fast `< 3s` platform acknowledgement payload before running async agent work. */
export function buildImmediateAckResponse(
  channel: ImChannelKind,
  options?: { readonly challenge?: string; readonly requestId?: string },
): {
  readonly status: number;
  readonly ackDeadlineMs: number;
  readonly body: Record<string, unknown>;
} {
  if ((channel === "slack" || channel === "feishu") && options?.challenge) {
    return {
      status: 200,
      ackDeadlineMs: MAX_IM_ACK_DEADLINE_MS,
      body: { challenge: options.challenge },
    };
  }
  return {
    status: 200,
    ackDeadlineMs: MAX_IM_ACK_DEADLINE_MS,
    body: {
      ok: true,
      ack: true,
      channel,
      async_dispatched: true,
      ...(options?.requestId ? { request_id: options.requestId } : {}),
    },
  };
}

/** Format an outbound IM reply applying each channel's strict production rules. */
export function formatOutgoingImMessage(
  channel: ImChannelKind,
  input: ImOutgoingMessageInput,
): ImFormattedReply {
  let text = input.text;
  let piiRedactedLabels: string[] = [];
  let buttons: ImActionButton[] = [...(input.buttons ?? [])];
  let numericMenuConverted = false;
  let starterPrompts: string[] = [...(input.starterPrompts ?? [])];
  let starterPromptsTruncated = false;

  // Feishu strictly strips emails & PII on outbound messages to avoid silent delivery drop!
  if (channel === "feishu") {
    const red = redactPiiFailClosed(text);
    text = red.redactedText;
    piiRedactedLabels = red.triggeredLabels;
  }

  // WeChat Official Account does not support interactive action cards -> convert buttons to numeric menu
  if (channel === "wechat_official" && buttons.length > 0) {
    const menuLines = buttons.map((btn, idx) => `${idx + 1}. ${btn.label}`);
    text = `${text.trimEnd()}\n\n请回复数字序号选择操作：\n${menuLines.join("\n")}`;
    buttons = [];
    numericMenuConverted = true;
  }

  // WeChat MiniProgram hard caps starter prompts at <= 3 items
  if (channel === "wechat_miniprogram" && starterPrompts.length > MAX_MINIPROGRAM_STARTER_PROMPTS) {
    starterPrompts = starterPrompts.slice(0, MAX_MINIPROGRAM_STARTER_PROMPTS);
    starterPromptsTruncated = true;
  }

  return {
    channel,
    text,
    buttons,
    starterPrompts,
    piiRedactedLabels,
    numericMenuConverted,
    starterPromptsTruncated,
  };
}

export interface ProgressiveChunk {
  readonly chunkIndex: number;
  readonly flushAtSeconds: number;
  readonly content: string;
}

/**
 * Splits a long-running multimodal or multi-step reply into progressive flush windows
 * strictly below 90s (`default 75s`) so IM platforms never time out after 2 minutes of silence.
 */
export function chunkProgressiveReply(
  segments: readonly { readonly elapsedSeconds: number; readonly content: string }[],
  options?: { readonly maxWindowSeconds?: number },
): ProgressiveChunk[] {
  const maxWindow = Math.min(
    MAX_PROGRESSIVE_CHUNK_WINDOW_SECONDS,
    Math.max(10, options?.maxWindowSeconds ?? 75),
  );
  if (segments.length === 0) return [];

  const chunks: ProgressiveChunk[] = [];
  let buffer: string[] = [];
  let windowStart = 0;

  for (const seg of segments) {
    if (buffer.length > 0 && seg.elapsedSeconds - windowStart >= maxWindow) {
      chunks.push({
        chunkIndex: chunks.length,
        flushAtSeconds: Math.min(seg.elapsedSeconds, windowStart + maxWindow),
        content: buffer.join("\n"),
      });
      buffer = [];
      windowStart = seg.elapsedSeconds;
    }
    buffer.push(seg.content);
  }
  if (buffer.length > 0) {
    const lastElapsed = segments[segments.length - 1]!.elapsedSeconds;
    chunks.push({
      chunkIndex: chunks.length,
      flushAtSeconds: lastElapsed,
      content: buffer.join("\n"),
    });
  }
  return chunks;
}
