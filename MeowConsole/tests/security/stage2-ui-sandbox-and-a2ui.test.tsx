// @vitest-environment jsdom
import fs from "node:fs";
import path from "node:path";
import React from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as mcpAppsPost } from "@/app/api/mcp-apps/route";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import { MCPAppHost } from "@/components/mcp-apps/MCPAppHost";
import { A2UISurfaceRenderer } from "@/components/stream/ThinkingAndToolCards";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import { ConsoleRuntime, getConsoleRuntime, isValidMcpAppUri } from "@/server/runtime";
import { validateAndSanitizeA2UISurface } from "@/shared/a2ui-validator";

describe("Stage 2 Security Regression: A2UI DAG Render-Bomb, Partial Degradation, MCP App Tiering, Nonce & Anti-AI-Slop", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("blocks A2UI diamond DAG exponential render bombs, deep nesting, raw HTML & optimistic L2 flags while isolating single unsafe links", () => {
    // 1. 12-level diamond DAG (25 nodes -> 2^11 = 2048 expanded visits > MAX_RENDERED_A2UI_NODES=150)
    const nodes: Array<{ id: string; type: string; props: Record<string, unknown>; children: string[] }> = [
      { id: "root", type: "stack", props: {}, children: ["n0_a", "n0_b"] },
    ];
    for (let lvl = 0; lvl < 10; lvl += 1) {
      const nextA = `n${lvl + 1}_a`;
      const nextB = `n${lvl + 1}_b`;
      nodes.push({ id: `n${lvl}_a`, type: "card", props: {}, children: [nextA, nextB] });
      nodes.push({ id: `n${lvl}_b`, type: "card", props: {}, children: [nextA, nextB] });
    }
    nodes.push({ id: "n10_a", type: "badge", props: { label: "leafA" }, children: [] });
    nodes.push({ id: "n10_b", type: "badge", props: { label: "leafB" }, children: [] });

    const bombRes = validateAndSanitizeA2UISurface({ surfaceId: "surf_bomb", nodes });
    expect(bombRes.ok).toBe(false);
    expect(bombRes.errors.some((e) => e.includes("render budget"))).toBe(true);

    // 2. Single unsafe `action_link` degrades ONLY that node, preserving sibling metrics!
    const partialRes = validateAndSanitizeA2UISurface({
      surfaceId: "surf_partial",
      nodes: [
        { id: "root", type: "stack", title: "Panel", props: {}, children: ["m1", "bad_link"] },
        { id: "m1", type: "metric", title: "SLA", props: { value: "99.95%" }, children: [] },
        {
          id: "bad_link",
          type: "action_link",
          title: "Evil",
          props: { href: "//evil.example/steal" },
          children: [],
        },
      ],
    });
    expect(partialRes.ok).toBe(true);
    expect(partialRes.surface.nodes.find((n) => n.id === "m1")?.type).toBe("metric");
    expect(partialRes.surface.nodes.find((n) => n.id === "bad_link")?.type).toBe("fallback_readonly_card");
    expect(partialRes.warnings.some((w) => w.includes("BLOCKED_UNSAFE_ACTION_LINK"))).toBe(true);

    // 3. Raw HTML/script inside A2UI payload is rejected fail-closed
    const htmlRes = validateAndSanitizeA2UISurface({
      surfaceId: "surf_xss",
      nodes: [{ id: "root", type: "card", title: "X", props: { body: "<script>alert(1)</script>" }, children: [] }],
    });
    expect(htmlRes.ok).toBe(false);
    expect(htmlRes.errors).toContain("BLOCKED_UNSAFE_HTML_OR_SCRIPT");

    // 4. High-risk L2 card forces optimistic_update_allowed = false AND async_task_card strips unsafe URLs
    const optRes = validateAndSanitizeA2UISurface({
      surfaceId: "surf_opt",
      nodes: [
        {
          id: "root",
          type: "async_task_card",
          title: "Job",
          props: {
            task_id: "j1",
            optimistic_update_allowed: true,
            status_url: "//evil.example/hijack",
          },
          children: [],
        },
      ],
    });
    expect(optRes.ok).toBe(true);
    expect(optRes.surface.nodes[0]?.props.optimistic_update_allowed).toBe(false);
    expect(optRes.surface.nodes[0]?.props.status_url).toBeUndefined();

    // 5. Trojan Source BiDi inside A2UI card surfaces alert and escapes <U+202E>
    render(
      <A2UISurfaceRenderer
        payload={{
          surfaceId: "surf_bidi",
          nodes: [
            {
              id: "root",
              type: "card",
              title: "Review",
              props: { body: "Approve \u202eBYPASS\u202c now" },
              children: [],
            },
          ],
        }}
      />,
    );
    expect(screen.getByTestId("a2ui-bidi-alert")).toBeInTheDocument();
    expect(screen.getByText(/<U\+202E>BYPASS<U\+202C>/)).toBeInTheDocument();
  });

  it("enforces ui:// URI scheme, tiered L0 vs L2 reverse tool gate, host SHA-256 pre-check & ui/update-model-context", async () => {
    expect(isValidMcpAppUri("ui://vendor/board")).toBe(true);
    expect(isValidMcpAppUri("mcp-app://billing-widget")).toBe(true);
    expect(isValidMcpAppUri("https://evil.example/app.html")).toBe(false);
    expect(isValidMcpAppUri("javascript:alert(1)")).toBe(false);
    expect(isValidMcpAppUri("ui://vendor/../../etc")).toBe(false);

    const isolated = new ConsoleRuntime(":memory:");
    expect(() =>
      isolated.registerMcpApp("tenant_default", {
        resourceUri: "https://evil.example/x",
        title: "Bad Scheme",
        html: "<p>x</p>",
        allowedTools: [],
      }),
    ).toThrow(/INVALID_MCP_APP_URI/);

    // Register tiered MCP App on live singleton runtime: L0 readOnly vs L2 write
    const rt = getConsoleRuntime();
    const regApp = rt.registerMcpApp("tenant_default", {
      resourceUri: "ui://stage2/board",
      title: "Stage 2 Board",
      html: "<div>board</div>",
      allowedTools: ["read_board_state", "commit_board_change"],
      readOnlyTools: ["read_board_state"],
    });

    const { token, principal } = createSignedSessionToken("engineer");
    // L0 read-only reverse tool executes cleanly without creating an HITL ticket
    const l0Res = await mcpAppsPost(
      new NextRequest("http://localhost:3000/api/mcp-apps", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:3000",
          "x-csrf-token": principal.csrfToken,
          cookie: `${SESSION_COOKIE_NAME}=${token}`,
        },
        body: JSON.stringify({
          resourceUri: regApp.resourceUri,
          toolName: "read_board_state",
          arguments: { filter: "active" },
        }),
      }),
    );
    expect(l0Res.status).toBe(200);
    const l0Json = (await l0Res.json()) as { ok: boolean; requiresApproval: boolean; riskTier: string };
    expect(l0Json.ok).toBe(true);
    expect(l0Json.requiresApproval).toBe(false);
    expect(l0Json.riskTier).toBe("L0_READ");

    // L2 write tool STILL requires cryptographic HITL approval ticket!
    const l2Res = await mcpAppsPost(
      new NextRequest("http://localhost:3000/api/mcp-apps", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:3000",
          "x-csrf-token": principal.csrfToken,
          cookie: `${SESSION_COOKIE_NAME}=${token}`,
        },
        body: JSON.stringify({
          resourceUri: regApp.resourceUri,
          toolName: "commit_board_change",
          arguments: { delta: 42 },
        }),
      }),
    );
    expect(l2Res.status).toBe(200);
    const l2Json = (await l2Res.json()) as { ok: boolean; requiresApproval: boolean; ticket?: { ticketId: string } };
    expect(l2Json.requiresApproval).toBe(true);
    expect(l2Json.ticket?.ticketId).toBeTruthy();

    // Host-side SHA-256 pre-check blocks mismatched fingerprint from BFF before mounting
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          html: "<div>tampered</div>",
          sha256Fingerprint: "f".repeat(64),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const { unmount: unmountTamper } = render(
      <MCPAppHost
        resourceUri="ui://stage2/tampered"
        title="Tampered"
        expectedSha256={"a".repeat(64)}
        allowedTools={[]}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
        sandboxOriginOverride="https://sandbox.isolated.example"
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId("mcp-app-bridge-log")).toHaveTextContent("宿主前置验签拦截");
    });
    unmountTamper();

    // ui/update-model-context callback & ui/open-link protocol guard
    const onContext = vi.fn();
    const posted: Array<{ msg: Record<string, unknown>; target: string }> = [];
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ html: "<div>ok</div>", sha256Fingerprint: "b".repeat(64) }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    render(
      <MCPAppHost
        resourceUri="ui://stage2/context"
        title="Context App"
        expectedSha256={"b".repeat(64)}
        allowedTools={[]}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
        sandboxOriginOverride="https://sandbox.isolated.example"
        onModelContextUpdate={onContext}
      />,
    );
    const iframe = document.querySelector("iframe")!;
    const fakeWin = {
      postMessage: (msg: Record<string, unknown>, target: string) => {
        posted.push({ msg, target });
      },
    } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", { value: fakeWin, configurable: true });

    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "https://sandbox.isolated.example",
          source: fakeWin,
          data: {
            jsonrpc: "2.0",
            id: "ctx_1",
            method: "ui/update-model-context",
            params: { summary: "用户调整了流程图节点顺序", contextPatch: { nodeOrder: ["A", "C", "B"] } },
          },
        }),
      );
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "https://sandbox.isolated.example",
          source: fakeWin,
          data: {
            jsonrpc: "2.0",
            id: "link_bad",
            method: "ui/open-link",
            params: { url: "javascript:alert(1)" },
          },
        }),
      );
    });

    expect(onContext).toHaveBeenCalledWith({
      resourceUri: "ui://stage2/context",
      summary: "用户调整了流程图节点顺序",
      contextPatch: { nodeOrder: ["A", "C", "B"] },
    });
    expect(
      posted.some(
        (p) => p.msg.id === "link_bad" && (p.msg.error as { code?: number } | undefined)?.code === -32602,
      ),
    ).toBe(true);
  });

  it("wires sanitizeInlineCiteTags into stream-reducer and verifies Anti-AI-Slop constraints & theme tokens", () => {
    let st = createInitialRunState({ runId: "r_cite", sessionId: "s_cite", backend: "meowrag" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_cite",
      sessionId: "s_cite",
      backend: "meowrag",
      textBytes: 0,
      type: "citation_ready",
      payload: {
        citations: [
          {
            handle: "chunk://1",
            docId: "doc1",
            title: "Manual",
            pageNo: 3,
            verbatimQuote: "verified quote",
            bboxVisuallyVerified: true,
          },
        ],
      },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r_cite",
      sessionId: "s_cite",
      backend: "meowrag",
      textBytes: 0,
      type: "text_delta",
      payload: {
        delta:
          '合法 <cite doc="doc1" page="3" box="10,20,30,40" /> 与幻觉 <cite doc="doc1" page="9" box="1,2,3,4" /> [chunk://99]',
      },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 3,
      epoch: 1,
      revision: 0,
      ts: 1002,
      runId: "r_cite",
      sessionId: "s_cite",
      backend: "meowrag",
      textBytes: 0,
      type: "run_completed",
      payload: { finishReason: "stop" },
    });

    const textPart = st.message.parts.find((p) => p.type === "text");
    const finalText = textPart?.type === "text" ? textPart.text : "";
    expect(finalText).toContain('page="3" box="10,20,30,40"');
    expect(finalText).not.toContain('box="1,2,3,4"');
    expect(finalText).not.toContain("[chunk://99]");

    // Verify AGENTS.md <design_and_scope_constraints> and globals.css dual-theme Design Tokens
    const root = process.cwd();
    const agentsMd = fs.readFileSync(path.join(root, "AGENTS.md"), "utf8");
    expect(agentsMd).toContain("<design_and_scope_constraints>");
    expect(agentsMd).toContain("prefers-reduced-motion");

    const globalsCss = fs.readFileSync(path.join(root, "src/app/globals.css"), "utf8");
    expect(globalsCss).toContain("--surface-canvas");
    expect(globalsCss).toContain("prefers-reduced-motion");
  });
});
