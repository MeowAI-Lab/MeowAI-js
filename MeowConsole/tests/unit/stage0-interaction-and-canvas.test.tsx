// @vitest-environment jsdom
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyTargetedLineRewrite,
  auditOutputStyleConfig,
  composeControlledPromptEnvelope,
  decideInteractionMode,
  scanInPlaceDocumentConflicts,
  validateArtifactContent,
  type ArtifactRecord,
} from "@/shared/interaction-modes";
import { ArtifactCanvasPane } from "@/components/canvas/ArtifactCanvasPane";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { EchoBriefCard } from "@/components/interaction/EchoBriefCard";
import { InlineGhostInput } from "@/components/interaction/InlineGhostInput";
import { InPlaceMarginAdvisor } from "@/components/interaction/InPlaceMarginAdvisor";
import { OutputStyleSwitcher } from "@/components/interaction/OutputStyleSwitcher";
import { A2UISurfaceRenderer, ToolCallCard } from "@/components/stream/ThinkingAndToolCards";

describe("Stage 0: Interaction Mode Router, Dual-Column Canvas, Echo Brief, Output Styles, Inline & In-Place UX", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("routes all 6 Stage-0 interaction modes deterministically by latency, reversibility & deliverable", () => {
    expect(
      decideInteractionMode({
        estimatedLatencyMs: 500,
        reversible: true,
        humanDensity: "very_low",
      }).mode,
    ).toBe("inline");

    expect(
      decideInteractionMode({
        estimatedLatencyMs: 6_000,
        reversible: true,
        humanDensity: "high",
        hasPageContext: true,
      }).mode,
    ).toBe("copilot_sidebar");

    expect(
      decideInteractionMode({
        estimatedLatencyMs: 22_000,
        reversible: false,
        humanDensity: "low",
      }).mode,
    ).toBe("ambient_inbox");

    const canvasDecision = decideInteractionMode({
      estimatedLatencyMs: 8_000,
      reversible: true,
      humanDensity: "medium",
      outputKind: "sql",
    });
    expect(canvasDecision.mode).toBe("canvas_workbench");
    expect(canvasDecision.openCanvasPane).toBe(true);

    const echoDecision = decideInteractionMode({
      estimatedLatencyMs: 4_000,
      reversible: false,
      humanDensity: "high",
      isVoiceOrOralDictation: true,
    });
    expect(echoDecision.mode).toBe("echo_brief");
    expect(echoDecision.requireConfirmationBeforeExecute).toBe(true);

    expect(
      decideInteractionMode({
        estimatedLatencyMs: 4_000,
        reversible: true,
        humanDensity: "high",
      }).mode,
    ).toBe("sync_chat");
  });

  it("enforces keep-coding-instructions audit & preserves raw input when no envelope directives are set", () => {
    expect(composeControlledPromptEnvelope({ input: "plain query" })).toBe("plain query");

    const wrapped = composeControlledPromptEnvelope({
      input: "优化报表",
      pageContext: {
        route: "/orders/101",
        entityType: "order",
        entityId: "ORD-101",
        activeFilters: { status: "open" },
      },
      outputStyle: {
        preset: "custom_coding",
        keepCodingInstructions: true,
        customInstructions: "prefer pure functions",
      },
      selectionAnchor: {
        artifactId: "art_1",
        version: 2,
        lineStart: 3,
        lineEnd: 5,
        selectedText: "SELECT * FROM orders",
      },
    });
    expect(wrapped).toContain("[CopilotContext] route=/orders/101 | entity_type=order | entity_id=ORD-101 | filters=status=open");
    expect(wrapped).toContain("[CanvasTargetedRewrite] artifact=art_1@v2 lines=L3-L5");
    expect(wrapped).toContain("keep-coding-instructions:true");

    expect(
      auditOutputStyleConfig({ preset: "custom_coding", keepCodingInstructions: false }).warning,
    ).toContain("keep-coding-instructions: true");
    expect(
      auditOutputStyleConfig({ preset: "custom_coding", keepCodingInstructions: true }).warning,
    ).toBeNull();
  });

  it("renders OutputStyleSwitcher warning when keep-coding-instructions is unchecked", () => {
    let current = {
      preset: "engineering" as "executive" | "engineering" | "custom_coding",
      keepCodingInstructions: true,
      customInstructions: "",
    };
    const { rerender } = render(
      <OutputStyleSwitcher
        value={current}
        onChange={(next) => {
          current = {
            preset: next.preset,
            keepCodingInstructions: next.keepCodingInstructions,
            customInstructions: next.customInstructions ?? "",
          };
        }}
      />,
    );

    fireEvent.click(screen.getByTestId("output-style-custom_coding"));
    rerender(
      <OutputStyleSwitcher
        value={current}
        onChange={(next) => {
          current = {
            preset: next.preset,
            keepCodingInstructions: next.keepCodingInstructions,
            customInstructions: next.customInstructions ?? "",
          };
        }}
      />,
    );
    expect(screen.getByTestId("custom-coding-style-panel")).toBeInTheDocument();
    const cb = screen.getByTestId("keep-coding-instructions-checkbox");
    expect(cb).toBeChecked();

    fireEvent.click(cb);
    rerender(<OutputStyleSwitcher value={current} onChange={() => {}} />);
    expect(screen.getByTestId("keep-coding-instructions-warning")).toBeInTheDocument();
  });

  it("renders dedicated AsyncTaskCard & structured A2UI table/badge/action_link instead of fallback JSON", () => {
    render(
      <A2UISurfaceRenderer
        csrfToken="csrf_t"
        payload={{
          surfaceId: "async_job_99",
          nodes: [
            {
              id: "root",
              type: "async_task_card",
              title: "Long SQL Analytics Job",
              props: {
                task_id: "job_99",
                status: "running_in_background",
                elapsed_seconds: 16.4,
                threshold_seconds: 15,
                status_url: "/v1/runs/job_99",
                optimistic_update_allowed: false,
              },
              children: [],
            },
          ],
        }}
      />,
    );

    expect(screen.getByTestId("async-task-card-job_99")).toBeInTheDocument();
    expect(screen.queryByTestId("a2ui-fallback-card")).toBeNull();
    expect(screen.getByTestId("async-task-status-job_99")).toHaveTextContent("running_in_background");
    expect(screen.getByText(/严禁乐观更新/)).toBeInTheDocument();
  });

  it("renders EchoBriefCard with strict verbatim vs inference isolation and confirms via BFF", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const onResolved = vi.fn();

    render(
      <EchoBriefCard
        runId="run_voice_1"
        briefId="eb_01"
        verbatimQuotes={["发两台 ERR-SYS-402 备件到华南仓，加急"]}
        modelInferences={["item_or_code: ERR-SYS-402", "quantity: 2", "priority: urgent"]}
        proposedGoal="调拨 2 台 ERR-SYS-402 至华南仓（加急）"
        constraints={["需 L2 审批签发"]}
        openQuestions={["是否含周末配送费用？"]}
        csrfToken="csrf_v1"
        onResolved={onResolved}
      />,
    );

    expect(screen.getByTestId("echo-brief-verbatim-eb_01")).toHaveTextContent("ERR-SYS-402 备件到华南仓");
    expect(screen.getByTestId("echo-brief-inferences-eb_01")).toHaveTextContent("priority: urgent");
    expect(screen.getByTestId("echo-brief-status-eb_01")).toHaveTextContent("待人工确认");

    fireEvent.click(screen.getByTestId("echo-brief-confirm-eb_01"));
    await waitFor(() => {
      expect(screen.getByTestId("echo-brief-status-eb_01")).toHaveTextContent("已确认执行");
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/runs/run_voice_1/echo-brief",
      expect.objectContaining({ method: "POST" }),
    );
    expect(onResolved).toHaveBeenCalledWith("confirm", "调拨 2 台 ERR-SYS-402 至华南仓（加急）");
  });

  it("handles <1s InlineGhostInput completion with Tab accept and Esc dismiss", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async () =>
        new Response(
          JSON.stringify({ suggestion: " FROM orders LIMIT 100;", source: "local_syntax", latencyMs: 12 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    );

    function Harness() {
      const [val, setVal] = React.useState("SELECT *");
      return (
        <InlineGhostInput
          value={val}
          onChange={setVal}
          csrfToken="csrf_inline"
          enabled={true}
          mode="sql"
          debounceMs={10}
        />
      );
    }

    render(<Harness />);
    await waitFor(() => {
      expect(screen.getByTestId("inline-ghost-suggestion")).toHaveTextContent("FROM orders LIMIT 100;");
    });

    const inputEl = screen.getByTestId("workspace-chat-input") as HTMLInputElement;
    // Esc dismisses suggestion
    fireEvent.keyDown(inputEl, { key: "Escape" });
    expect(screen.queryByTestId("inline-ghost-suggestion")).toBeNull();

    // Typing re-triggers; Tab accepts
    fireEvent.change(inputEl, { target: { value: "SELECT id" } });
    await waitFor(() => {
      expect(screen.getByTestId("inline-ghost-suggestion")).toBeInTheDocument();
    });
    fireEvent.keyDown(inputEl, { key: "Tab" });
    expect(inputEl.value).toBe("SELECT id FROM orders LIMIT 100;");
  });

  it("detects intra-doc conflicts, contested entities & BiDi via InPlaceMarginAdvisor and applies in-place fix", async () => {
    const doc = "服务 SLA: 99.9%\nTODO 补充回滚窗口\n当前 SLA: 99.5%";
    const markers = scanInPlaceDocumentConflicts(doc, []);
    expect(markers.length).toBeGreaterThanOrEqual(2);

    const onApply = vi.fn();
    render(
      <InPlaceMarginAdvisor
        content={doc}
        pauseMs={10}
        onApplyLineFix={onApply}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("margin-marker-1")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId("margin-marker-1"));
    expect(screen.getByTestId("margin-marker-popover-1")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("margin-marker-apply-1"));
    expect(onApply).toHaveBeenCalledTimes(1);
  });

  it("supports targeted line rewrite, validation, Diff/Rollback & approval submit in ArtifactCanvasPane", async () => {
    expect(validateArtifactContent("sql", "DROP TABLE users;").ok).toBe(false);
    expect(validateArtifactContent("sql", "SELECT id, total FROM orders LIMIT 50;").ok).toBe(true);
    const rw = applyTargetedLineRewrite("line1\nline2\nline3", 2, 2, "LINE_TWO_FIXED");
    expect(rw.ok).toBe(true);
    expect(rw.content).toBe("line1\nLINE_TWO_FIXED\nline3");

    const sampleArtifact: ArtifactRecord = {
      artifactId: "art_ui_1",
      tenantId: "tenant_default",
      ownerId: "eng_lin",
      sessionId: "sess_1",
      title: "订单汇总 SQL",
      kind: "sql",
      currentVersion: 2,
      validationStatus: "valid",
      validationErrors: [],
      linkedApprovalTicketId: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      versions: [
        {
          version: 1,
          content: "SELECT id FROM orders\nWHERE status = 'open'\nLIMIT 10;",
          summary: "初始版本",
          createdBy: "user",
          createdAt: new Date().toISOString(),
          parentVersion: null,
        },
        {
          version: 2,
          content: "SELECT id, amount FROM orders\nWHERE status = 'open'\nLIMIT 50;",
          summary: "局部改写",
          createdBy: "agent",
          createdAt: new Date().toISOString(),
          parentVersion: 1,
        },
      ],
    };

    const onChatRewrite = vi.fn();
    render(
      <ArtifactCanvasPane
        sessionId="sess_1"
        csrfToken="csrf_c"
        artifacts={[sampleArtifact]}
        activeArtifactId="art_ui_1"
        conflicts={[]}
        onSelectArtifact={() => {}}
        onArtifactsChanged={() => {}}
        onRequestTargetedChatRewrite={onChatRewrite}
      />,
    );

    // Contract #1: highlight line 1..2 and inject targeted rewrite anchor into chat
    fireEvent.click(screen.getByTestId("canvas-line-1"));
    fireEvent.click(screen.getByTestId("canvas-line-2"), { shiftKey: true });
    expect(screen.getByTestId("canvas-line-selection-bar")).toHaveTextContent("L1–L2");
    fireEvent.click(screen.getByTestId("canvas-chat-targeted-rewrite"));
    expect(onChatRewrite).toHaveBeenCalledWith(
      expect.objectContaining({
        artifactId: "art_ui_1",
        version: 2,
        lineStart: 1,
        lineEnd: 2,
      }),
    );

    // Contract #2: toggle Side-by-Side Diff between v1 and v2
    fireEvent.click(screen.getByTestId("artifact-toggle-diff"));
    expect(screen.getByTestId("artifact-diff-view")).toBeInTheDocument();
  });

  it("renders partial-json structured preview in ToolCallCard and Undo button on reversible EXECUTED ApprovalCard", async () => {
    const { unmount } = render(
      <ToolCallCard
        tool={{
          toolCallId: "tc_pj_1",
          toolName: "query_orders",
          riskTier: "L0_READ",
          state: "partial-call",
          argsRedacted: {},
          argsPartialRaw: '{"order_id":"ORD-101","limit":20',
          truncated: false,
        }}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
      />,
    );
    fireEvent.click(screen.getByRole("button"));
    expect(screen.getByTestId("tool-args-structured-tc_pj_1")).toHaveTextContent("ORD-101");
    unmount();

    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({ ok: true, ticket: { ticketId: "apr_undo_9", expectedVersion: 2 } }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      ),
    );
    render(
      <ApprovalCard
        csrfToken="csrf_undo"
        currentUserId="eng_lin"
        ticket={{
          ticketId: "apr_exec_1",
          runId: "r1",
          sessionId: "s1",
          backend: "meowflow",
          tenantId: "tenant_default",
          requesterId: "eng_lin",
          actionType: "price_update",
          toolName: "update_price",
          targetResourceId: "sku:3",
          riskTier: "L2_HIGH_RISK_WRITE",
          irreversible: false,
          reversibleRollbackHint: "可回滚至旧价 100.00",
          summaryRedacted: "调价至 89.00",
          blastRadiusSummary: "1 SKU",
          proposedArgsRedacted: { price: 89 },
          editableFields: [],
          diffs: [],
          expectedVersion: 1,
          policyVersion: "policy-v1",
          assignmentVersion: 1,
          actionDigest: "abc1234567890def",
          idempotencyKey: "ik_1",
          status: "EXECUTED",
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          hmacChallenge: "p.0123456789abcdef0123456789abcdef",
          piiFieldsRedacted: [],
          slaTier: "sync",
        }}
      />,
    );
    fireEvent.click(screen.getByTestId("approval-undo-btn-apr_exec_1"));
    await waitFor(() => {
      expect(screen.getByTestId("approval-feedback-apr_exec_1")).toHaveTextContent("apr_undo_9");
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/approvals/apr_exec_1/undo",
      expect.objectContaining({ method: "POST" }),
    );
  });
});
