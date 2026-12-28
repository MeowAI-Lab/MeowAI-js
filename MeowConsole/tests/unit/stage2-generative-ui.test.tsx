// @vitest-environment jsdom
import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import { SafeMarkdown } from "@/components/stream/SafeMarkdown";
import { A2UISurfaceRenderer } from "@/components/stream/ThinkingAndToolCards";
import { normalizeBackendSseFrame } from "@/server/adapters/backend-adapters";
import {
  applyA2UIOperations,
  validateAndSanitizeA2UISurface,
} from "@/shared/a2ui-validator";
import { parseSafeEChartsOption } from "@/shared/echarts-safe";
import {
  buildExportBlobPayload,
  escapeCsvCell,
  sanitizeExportFilename,
  serializeTableToCsv,
} from "@/shared/safe-blob-export";
import {
  buildDefaultToolCardSummary,
  denormalizeArrayToDict,
  mergeSharedStatePatch,
  normalizeDictOrArray,
} from "@/shared/shared-state-bridge";

describe("Stage 2 Generative UI Engine: A2UI Fixed/Dynamic/Ops, Dict<->Array, ECharts SVG, Blob Export & MCP _meta", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("compiles Fixed Schema A2UI templates, degrades future v2.0 components, and applies incremental operations in place", () => {
    // 1. Fixed Schema: kpi_summary
    const fixedKpi = validateAndSanitizeA2UISurface({
      surfaceId: "surf_kpi_fixed",
      schemaMode: "fixed",
      templateId: "kpi_summary",
      data: {
        title: "核心 SLA 看板",
        metrics: [
          { label: "首字延迟", value: "320ms", status: "good", delta: "-18%" },
          { label: "错误率", value: "0.02%", status: "good" },
        ],
      },
    });
    expect(fixedKpi.ok).toBe(true);
    expect(fixedKpi.surface.nodes).toHaveLength(3);
    expect(fixedKpi.surface.nodes[0]?.type).toBe("stack");

    // 2. Future major version component gracefully degrades to fallback_readonly_card
    const futureNode = validateAndSanitizeA2UISurface({
      surfaceId: "surf_future",
      nodes: [
        {
          id: "root",
          component: "metric",
          version: "2.1",
          title: "Future KPI",
          props: { value: "99.9%" },
          children: [],
        },
      ],
    });
    expect(futureNode.ok).toBe(true);
    expect(futureNode.surface.nodes[0]?.type).toBe("fallback_readonly_card");
    expect(futureNode.warnings[0]).toContain("v2.1");

    // 3. Incremental operations update the SAME surfaceId in place without piling duplicate parts!
    let st = createInitialRunState({ runId: "r_ops", sessionId: "s_ops", backend: "meowflow" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_ops",
      sessionId: "s_ops",
      backend: "meowflow",
      textBytes: 0,
      type: "a2ui_surface",
      payload: {
        surfaceId: "surf_kpi_fixed",
        card: fixedKpi.surface,
      },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r_ops",
      sessionId: "s_ops",
      backend: "meowflow",
      textBytes: 0,
      type: "a2ui_surface",
      payload: {
        surfaceId: "surf_kpi_fixed",
        operations: [
          { op: "update_props", nodeId: "kpi_1", propsPatch: { value: "210ms", delta: "-42%" } },
          {
            op: "upsert_node",
            parentId: "root",
            node: { id: "kpi_3", type: "badge", title: "已验证", props: {}, children: [] },
          },
        ],
      },
    });
    const a2uiParts = st.message.parts.filter((p) => p.type === "a2ui");
    expect(a2uiParts).toHaveLength(1);
    const updatedSurface = (a2uiParts[0] as { type: "a2ui"; payload: { nodes: Array<{ id: string; props: Record<string, unknown> }> } }).payload;
    expect(updatedSurface.nodes.find((n) => n.id === "kpi_1")?.props.value).toBe("210ms");
    expect(updatedSurface.nodes.some((n) => n.id === "kpi_3")).toBe(true);

    // Direct applyA2UIOperations remove_node cleans parent children reference
    const removed = applyA2UIOperations(updatedSurface, [{ op: "remove_node", nodeId: "kpi_3" }]);
    expect(removed.ok).toBe(true);
    expect(removed.surface.nodes.some((n) => n.id === "kpi_3")).toBe(false);
  });

  it("bridges Python Dict <-> TypeScript Array losslessly and merges shared state safely", () => {
    const pyDict = {
      item_a: { sku: "SKU-1", qty: 3 },
      item_b: { sku: "SKU-2", qty: 5 },
    };
    const asArray = normalizeDictOrArray<{ sku: string; qty: number }>(pyDict);
    expect(asArray).toHaveLength(2);
    expect(asArray[0]?._key).toBe("item_a");
    expect(asArray[1]?.value.qty).toBe(5);

    const backToDict = denormalizeArrayToDict(asArray);
    expect(backToDict.item_a?.sku).toBe("SKU-1");
    expect(backToDict.item_b?.qty).toBe(5);

    const tsArray = [{ id: "row_9", label: "Check" }];
    expect(normalizeDictOrArray(tsArray)[0]?._key).toBe("row_9");

    const merged = mergeSharedStatePatch(
      { filter: "open" },
      JSON.parse('{"__proto__":{"polluted":true},"page":2}') as Record<string, unknown>,
    );
    expect(merged.page).toBe(2);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    const summary = buildDefaultToolCardSummary("query_orders", {
      status: "pending",
      items: pyDict,
      tags: ["urgent", "vip"],
    });
    expect(summary.paramCount).toBe(3);
    expect(summary.collectionPreviewCount).toBe(4);
  });

  it("renders zero-eval controlled echarts SVG bar/line/pie blocks and blocks JS functions/HTML", () => {
    const validBar = parseSafeEChartsOption(
      JSON.stringify({
        title: { text: "季度吞吐量" },
        xAxis: { data: ["Q1", "Q2", "Q3"] },
        series: [{ name: "吞吐", type: "bar", data: [120, 180, 240] }],
      }),
    );
    expect(validBar.ok).toBe(true);

    const evilChart = parseSafeEChartsOption(
      '{"title":"x","series":[{"type":"bar","data":[1],"label":{"formatter":"function(p){alert(1)}"}}]}',
    );
    expect(evilChart.ok).toBe(false);
    if (!evilChart.ok) {
      expect(evilChart.securityBlocked).toBe(true);
    }

    render(
      <SafeMarkdown
        markdown={
          "```echarts\n" +
          JSON.stringify({
            title: { text: "渠道分布" },
            series: [{ type: "pie", data: [{ name: "SSE", value: 80 }, { name: "WebRTC", value: 20 }] }],
          }) +
          "\n```\n\n```echarts\n" +
          '{"title":"bad","series":[{"type":"line","data":[1],"formatter":"() => alert(1)"}]}' +
          "\n```\n\n```mermaid\nsequenceDiagram\n  Host ->> Proxy: sandbox/mount\n  A -->|审核通过| B\n```"
        }
      />,
    );

    expect(screen.getAllByTestId("safe-echarts-card")).toHaveLength(2);
    expect(screen.getByTestId("echarts-security-blocked")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "渠道分布" })).toBeInTheDocument();
    expect(screen.getByText(/sandbox\/mount/)).toBeInTheDocument();
    expect(screen.getByText(/审核通过/)).toBeInTheDocument();
  });

  it("neutralizes OWASP CSV formula injection and triggers Blob downloads from export_card & GFM tables", () => {
    expect(sanitizeExportFilename("../../evil/report?.csv", "csv")).toBe("evil_report_.csv");
    expect(escapeCsvCell("=HYPERLINK(\"https://evil.example\")")).toBe(
      `"'=HYPERLINK(""https://evil.example"")"`,
    );
    expect(escapeCsvCell("+1+1")).toBe("'+1+1");
    expect(escapeCsvCell("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    // Pure negative numbers remain numeric!
    expect(escapeCsvCell("-42.5")).toBe("-42.5");

    const csv = serializeTableToCsv(["Name", "Formula"], [["Alice", "=CMD|' /C calc'!A0"]]);
    expect(csv.startsWith("\uFEFF")).toBe(true);
    expect(csv).toContain("'=CMD");

    const payload = buildExportBlobPayload({
      filename: "audit",
      format: "csv",
      columns: ["Item", "Amount"],
      rows: [["ITEM-100", 500]],
    });
    expect(payload.filename).toBe("audit.csv");
    expect(payload.byteLength).toBeGreaterThan(10);

    const createObjSpy = vi.fn(() => "blob:mock-url");
    const revokeObjSpy = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjSpy, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjSpy, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    render(
      <A2UISurfaceRenderer
        payload={{
          surfaceId: "surf_export",
          schemaMode: "fixed",
          templateId: "export_download",
          data: {
            title: "导出对账单",
            filename: "reconcile.csv",
            format: "csv",
            columns: ["ID", "Score"],
            rows: [["R-1", 99]],
          },
        }}
      />,
    );
    fireEvent.click(screen.getByTestId("a2ui-export-btn-root"));
    expect(createObjSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjSpy).toHaveBeenCalledWith("blob:mock-url");
  });

  it("auto-extracts SEP-1865 _meta['ui/resourceUri'] in backend adapter and binds it onto ToolCallView", () => {
    const normalized = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "tool_call_result",
      rawData: {
        seq: 5,
        run_id: "r_mcp",
        event_type: "tool_call_result",
        payload: {
          tool_call_id: "tc_ui_1",
          tool_name: "open_canvas_plugin",
          output: "ready",
          _meta: {
            "ui/resourceUri": "ui://plugins/diagram-board",
            "ui/title": "Diagram Board",
            "ui/sha256": "a".repeat(64),
            "ui/allowedTools": ["read_nodes", "apply_patch"],
          },
        },
      },
    });
    expect(normalized.type).toBe("tool_call_result");
    expect(normalized.payload.mcpApp).toEqual({
      resourceUri: "ui://plugins/diagram-board",
      title: "Diagram Board",
      sha256Fingerprint: "a".repeat(64),
      allowedTools: ["read_nodes", "apply_patch"],
    });

    let st = createInitialRunState({ runId: "r_mcp", sessionId: "s_mcp", backend: "meowflow" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_mcp",
      sessionId: "s_mcp",
      backend: "meowflow",
      textBytes: 0,
      type: "tool_call_start",
      payload: { toolCallId: "tc_ui_1", toolName: "open_canvas_plugin", riskTier: "L0_READ" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r_mcp",
      sessionId: "s_mcp",
      backend: "meowflow",
      textBytes: 0,
      type: "tool_call_result",
      payload: normalized.payload,
    });
    const toolPart = st.message.parts.find((p) => p.type === "tool");
    expect(toolPart?.type === "tool" ? toolPart.tool.mcpApp?.resourceUri : "").toBe(
      "ui://plugins/diagram-board",
    );
  });
});
