// @vitest-environment jsdom

import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { classifyUiError } from "@/shared/error-taxonomy";
import { collapseAndFilterNotifications, isInDndWindow } from "@/shared/notification-policy";
import { normalizeCitationRecord } from "@/client/store/stream-reducer";
import { createFrameBatcher } from "@/client/transport/frame-batcher";
import { CitationDrawer } from "@/components/provenance/CitationDrawer";
import { ErrorRecoveryCard } from "@/components/stream/ErrorRecoveryCard";
import { ThinkingBlockCard } from "@/components/stream/ThinkingAndToolCards";
import { NotificationCenter } from "@/components/workspace/NotificationCenter";
import {
  buildImmediateAckResponse,
  chunkProgressiveReply,
  formatOutgoingImMessage,
  MAX_IM_ACK_DEADLINE_MS,
  MAX_MINIPROGRAM_STARTER_PROMPTS,
} from "@/server/channels/im-channel-adapter";

describe("Stage 5: Trust Calibration, 4-Class Error Recovery, FrameBatcher, A11y, Notifications & IM Channels", () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("classifies 4 error categories and renders actionable ErrorRecoveryCard buttons & field highlights", () => {
    const transient = classifyUiError({ status: 429, code: "RATE_LIMIT", message: "Too many requests" });
    expect(transient.category).toBe("transient_retryable");
    const onRetry = vi.fn();
    render(<ErrorRecoveryCard error={transient} onRetryFromStep={onRetry} />);
    fireEvent.click(screen.getByTestId("error-action-retry"));
    expect(onRetry).toHaveBeenCalledTimes(1);
    cleanup();

    const denied = classifyUiError({ status: 403, code: "DENIED_APPROVER_ROLE", message: "Forbidden" });
    expect(denied.category).toBe("permission_denied");
    const onReadOnly = vi.fn();
    render(<ErrorRecoveryCard error={denied} onSwitchReadOnly={onReadOnly} />);
    fireEvent.click(screen.getByTestId("error-action-readonly"));
    expect(onReadOnly).toHaveBeenCalledTimes(1);
    cleanup();

    const validation = classifyUiError({
      status: 422,
      code: "EDITED_ARGS_VERIFIER_REJECTED",
      message: "Invalid fields",
      fieldErrors: [{ field: "amount", message: "exceeds limit" }],
    });
    expect(validation.category).toBe("validation_failed");
    render(<ErrorRecoveryCard error={validation} />);
    expect(screen.getByTestId("error-recovery-field-list").textContent).toContain("amount");
    cleanup();

    const interrupted = classifyUiError({
      code: "STREAM_INTERRUPTED",
      message: "Socket dropped",
      hasPartialOutput: true,
    });
    expect(interrupted.category).toBe("stream_interrupted");
    const onResume = vi.fn();
    render(<ErrorRecoveryCard error={interrupted} onResumePartial={onResume} />);
    fireEvent.click(screen.getByTestId("error-action-resume-partial"));
    expect(onResume).toHaveBeenCalledTimes(1);
  });

  it("coalesces 200+ high-frequency frames into bounded batches via FrameBatcher", () => {
    vi.useFakeTimers();
    const flushes: number[][] = [];
    const batcher = createFrameBatcher<number>((batch) => flushes.push(batch), { sliceMs: 50 });

    for (let i = 0; i < 200; i += 1) {
      batcher.push(i);
    }
    expect(flushes).toHaveLength(0);

    vi.advanceTimersByTime(60);
    batcher.flushNow();

    const metrics = batcher.getMetrics();
    expect(metrics.receivedFrames).toBe(200);
    expect(metrics.committedFlushes).toBeLessThanOrEqual(2);
    expect(flushes.flat()).toHaveLength(200);
  });

  it("normalizes char_location / page_location / content_block_location and highlights char range with <mark> & stale warning", () => {
    const c1 = normalizeCitationRecord(
      {
        handle: "chunk://1",
        doc_id: "doc_policy",
        title: "Refund Policy",
        type: "char_location",
        start_char_index: 7,
        end_char_index: 19,
        cited_text: "within 14 days",
        source_content: "Refund within 14 days of purchase.",
        pre_boost_score: 0.45,
        stale_warning: true,
      },
      1,
    );
    expect(c1?.locationType).toBe("char_location");
    expect(c1?.charStart).toBe(7);
    expect(c1?.charEnd).toBe(19);

    const c2 = normalizeCitationRecord(
      {
        handle: "chunk://2",
        doc_id: "doc_blk",
        title: "Blocks",
        type: "content_block_location",
        start_block_index: 2,
        end_block_index: 4,
        verbatim_quote: "block excerpt",
      },
      2,
    );
    expect(c2?.locationType).toBe("content_block_location");
    expect(c2?.blockStart).toBe(2);

    render(
      <CitationDrawer
        open={true}
        onClose={() => undefined}
        citations={[c1!]}
        selectedHandle="chunk://1"
        onSelectHandle={() => undefined}
        conflicts={[]}
        memories={[]}
        spillPreview={null}
        csrfToken="csrf"
        onRefreshProvenance={() => undefined}
      />,
    );

    expect(screen.getByTestId("citation-location-type").textContent).toContain("char_location");
    expect(screen.getByTestId("citation-stale-or-low-confidence-alert").textContent).toContain("待人工复核");
    expect(screen.getByTestId("citation-char-highlight").textContent).toBe("within 14 da");
  });

  it("caps long CoT previews at 800 chars with explicit expand confirmation", () => {
    const longCot = "A".repeat(1200);
    render(
      <ThinkingBlockCard
        thinking={{
          blockId: "blk_1",
          summary: "Deep analysis",
          safeDisplayText: longCot,
          redacted: false,
          startedAtMs: 1000,
          endedAtMs: 2500,
        }}
      />,
    );

    fireEvent.click(screen.getByRole("button"));
    expect(screen.getByTestId("thinking-text-blk_1").textContent?.length).toBeLessThan(810);
    fireEvent.click(screen.getByTestId("thinking-expand-full-blk_1"));
    expect(screen.getByTestId("thinking-text-blk_1").textContent?.length).toBe(1200);
  });

  it("batches background completions and honors DND quiet hours while keeping L2 approvals穿透", () => {
    const items = [
      { id: "n1", kind: "background_completed" as const, title: "Job 1", createdAt: "2026-12-26T23:00:00Z" },
      { id: "n2", kind: "background_completed" as const, title: "Job 2", createdAt: "2026-12-26T23:01:00Z" },
      { id: "n3", kind: "l2_approval" as const, title: "L2 Refund Pending", createdAt: "2026-12-26T23:02:00Z" },
    ];
    const night = new Date(2026, 11, 26, 23, 30, 0);
    expect(isInDndWindow(night, { enabled: true, startHour: 22, endHour: 8 })).toBe(true);

    // Outside DND -> background completions collapsed into 1 batch row
    const activeDay = collapseAndFilterNotifications(
      items,
      { enabled: false, startHour: 22, endHour: 8 },
      night,
    );
    expect(activeDay.visible).toHaveLength(2);
    expect(activeDay.visible[1]?.title).toContain("2 个后台任务已完成");

    // Inside DND -> normal background items suppressed, L2 approval preserved
    const quiet = collapseAndFilterNotifications(
      items,
      { enabled: true, startHour: 22, endHour: 8 },
      night,
    );
    expect(quiet.visible).toHaveLength(1);
    expect(quiet.visible[0]?.kind).toBe("l2_approval");
    expect(quiet.suppressedCount).toBe(2);

    render(
      <NotificationCenter
        items={items}
        dnd={{ enabled: true, startHour: 22, endHour: 8 }}
        onChangeDnd={() => undefined}
        now={night}
      />,
    );
    fireEvent.click(screen.getByTestId("notification-toggle-btn"));
    expect(screen.getByTestId("notification-dnd-suppressed").textContent).toContain("2 条常规通知");
  });

  it("enforces IM channel guardrails: <3s ack, Feishu email redaction, Official Account numeric menu, MiniProgram <=3 starters, <90s chunks", () => {
    const ack = buildImmediateAckResponse("slack", { challenge: "chal_123" });
    expect(ack.status).toBe(200);
    expect(ack.ackDeadlineMs).toBeLessThan(3000);
    expect(ack.ackDeadlineMs).toBe(MAX_IM_ACK_DEADLINE_MS);
    expect(ack.body.challenge).toBe("chal_123");

    const feishu = formatOutgoingImMessage("feishu", {
      text: "Please contact ops-lead@example.com for invoice approval",
    });
    expect(feishu.text).not.toContain("ops-lead@example.com");
    expect(feishu.text).toContain("[REDACTED_EMAIL]");
    expect(feishu.piiRedactedLabels).toContain("email");

    const official = formatOutgoingImMessage("wechat_official", {
      text: "请确认操作",
      buttons: [
        { id: "approve", label: "批准" },
        { id: "reject", label: "拒绝" },
      ],
    });
    expect(official.numericMenuConverted).toBe(true);
    expect(official.buttons).toHaveLength(0);
    expect(official.text).toContain("1. 批准");
    expect(official.text).toContain("2. 拒绝");

    const mini = formatOutgoingImMessage("wechat_miniprogram", {
      text: "欢迎使用",
      starterPrompts: ["Q1", "Q2", "Q3", "Q4", "Q5"],
    });
    expect(mini.starterPromptsTruncated).toBe(true);
    expect(mini.starterPrompts).toHaveLength(MAX_MINIPROGRAM_STARTER_PROMPTS);

    const chunks = chunkProgressiveReply(
      [
        { elapsedSeconds: 20, content: "Step 1 ready" },
        { elapsedSeconds: 80, content: "Step 2 ready" },
        { elapsedSeconds: 150, content: "Final media ready" },
      ],
      { maxWindowSeconds: 70 },
    );
    expect(chunks.length).toBeGreaterThanOrEqual(2);
    expect(chunks[0]!.flushAtSeconds).toBeLessThan(90);
  });
});
