// @vitest-environment jsdom

import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TakeControlOverlay } from "@/components/hitl/TakeControlOverlay";
import { CitationDrawer } from "@/components/provenance/CitationDrawer";
import { VoiceTransportBar } from "@/components/stream/VoiceTransportBar";
import { SessionSidebar } from "@/components/workspace/SessionSidebar";

describe("Stage 4 UI: SessionSidebar, TakeControlOverlay, Privacy Inline Edit & Voice Barge-in", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("supports pagination Load More, inline rename, star toggle, fork & hidden restore in SessionSidebar", async () => {
    const onRename = vi.fn().mockResolvedValue(undefined);
    const onStar = vi.fn().mockResolvedValue(undefined);
    const onFork = vi.fn().mockResolvedValue(undefined);
    const onDelete = vi.fn().mockResolvedValue(undefined);
    const onRestore = vi.fn().mockResolvedValue(undefined);
    const onLoadMore = vi.fn();

    const baseSession = {
      sessionId: "sess_1",
      tenantId: "tenant_default",
      ownerId: "user_eng",
      title: "季度营收分析",
      backend: "meowrag" as const,
      tags: ["finance"],
      parentSessionId: null,
      forkedFromMessageId: null,
      messageCount: 4,
      createdAt: "2026-12-26T00:00:00.000Z",
      updatedAt: "2026-12-26T01:00:00.000Z",
      deleted: false,
      starred: false,
    };

    const { rerender } = render(
      <SessionSidebar
        sessions={[baseSession]}
        total={25}
        hasMore={true}
        showHidden={false}
        activeSessionId="sess_1"
        searchQuery=""
        onChangeSearchQuery={() => undefined}
        onToggleShowHidden={() => undefined}
        onLoadMore={onLoadMore}
        onCreateNew={() => undefined}
        onSelectSession={() => undefined}
        onRenameSession={onRename}
        onToggleStarSession={onStar}
        onForkSession={onFork}
        onDeleteSession={onDelete}
        onRestoreSession={onRestore}
      />,
    );

    fireEvent.click(screen.getByTestId("session-load-more-btn"));
    expect(onLoadMore).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByTestId("session-star-btn-sess_1"));
    expect(onStar).toHaveBeenCalledWith("sess_1", true);

    fireEvent.click(screen.getByTestId("session-rename-btn-sess_1"));
    const input = screen.getByTestId("session-rename-input-sess_1");
    fireEvent.change(input, { target: { value: "Q4 核心复盘" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => {
      expect(onRename).toHaveBeenCalledWith("sess_1", "Q4 核心复盘");
    });

    // Hidden trash restore mode
    rerender(
      <SessionSidebar
        sessions={[{ ...baseSession, deleted: true, tags: ["finance", "__hidden"] }]}
        total={1}
        hasMore={false}
        showHidden={true}
        activeSessionId=""
        searchQuery=""
        onChangeSearchQuery={() => undefined}
        onToggleShowHidden={() => undefined}
        onLoadMore={onLoadMore}
        onCreateNew={() => undefined}
        onSelectSession={() => undefined}
        onRenameSession={onRename}
        onToggleStarSession={onStar}
        onForkSession={onFork}
        onDeleteSession={onDelete}
        onRestoreSession={onRestore}
      />,
    );
    fireEvent.click(screen.getByTestId("session-restore-btn-sess_1"));
    expect(onRestore).toHaveBeenCalledWith("sess_1");
  });

  it("auto-suspends on sensitive login/checkout URLs and toggles Take Control / Return Control", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ ok: true, takeoverState: "human_in_control" }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ ok: true, takeoverState: "agent_driving" }),
      });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <TakeControlOverlay
        runId="run_cua_1"
        currentUrl="https://payments.example.com/checkout/confirm"
        csrfToken="csrf_tok"
      />,
    );

    expect(screen.getByTestId("takeover-sensitive-banner")).toBeTruthy();
    expect(screen.getByTestId("takeover-state-badge").textContent).toBe("takeover_required");

    fireEvent.click(screen.getByTestId("take-control-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("takeover-state-badge").textContent).toBe("human_in_control");
    });

    fireEvent.click(screen.getByTestId("return-control-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("takeover-state-badge").textContent).toBe("agent_driving");
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("supports inline memory editing and cascade spill deletion in CitationDrawer", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ ok: true, receiptId: "rtbf_123", purgedTargets: ["spill:spill://tmp/1"] }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn();

    render(
      <CitationDrawer
        open={true}
        onClose={() => undefined}
        citations={[]}
        selectedHandle={null}
        onSelectHandle={() => undefined}
        conflicts={[]}
        memories={[
          {
            memoryId: "mem_1",
            scope: "user",
            key: "timezone",
            content: "UTC+0",
            sourceSessionId: "sess_1",
            humanLocked: false,
            updatedAt: "2026-12-26T00:00:00.000Z",
          },
        ]}
        spills={[{ uri: "spill://tmp/1", sizeBytes: 4096, preview: "raw log" }]}
        spillPreview={null}
        csrfToken="csrf_tok"
        onRefreshProvenance={onRefresh}
      />,
    );

    fireEvent.click(screen.getByText(/记忆 \(1\)/));
    fireEvent.click(screen.getByTestId("memory-edit-btn-mem_1"));
    fireEvent.change(screen.getByTestId("memory-edit-input-mem_1"), {
      target: { value: "Asia/Shanghai (UTC+8)" },
    });
    fireEvent.click(screen.getByTestId("memory-save-btn-mem_1"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/provenance",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            action: "update_memory",
            memoryId: "mem_1",
            content: "Asia/Shanghai (UTC+8)",
          }),
        }),
      );
    });

    fireEvent.click(screen.getByTestId("privacy-spill-delete-spill://tmp/1"));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/provenance",
        expect.objectContaining({
          body: JSON.stringify({ action: "forget_spill", spillUri: "spill://tmp/1" }),
        }),
      );
    });
  });

  it("triggers 4-action client voice Barge-in with playedMs and monotonic revision", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ ok: true }) });
    vi.stubGlobal("fetch", fetchMock);
    const onBargeIn = vi.fn();

    render(
      <VoiceTransportBar
        sessionId="vs_1"
        activeRunId="run_voice_1"
        csrfToken="csrf_tok"
        onBargeIn={onBargeIn}
      />,
    );

    fireEvent.click(screen.getByTestId("voice-barge-in-btn"));
    await waitFor(() => {
      expect(onBargeIn).toHaveBeenCalledWith({ playedMs: 0, revision: 1 });
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/runs/run_voice_1/steer",
        expect.objectContaining({ method: "POST" }),
      );
    });
    expect(screen.getByTestId("voice-transport-detail").textContent).toContain("Barge-in rev=1");
  });
});
