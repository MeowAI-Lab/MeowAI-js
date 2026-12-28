import { describe, expect, it } from "vitest";

import {
  AnthropicMessagesAdapter,
  CacheSafeToolCatalog,
  CoreIsolatedMcpHostPool,
  CoreShellAstGuard,
  GeminiGenerateContentAdapter,
  OpenAIChatAdapter,
  OpenAICompatibleConfig,
  OpenAIResponsesAdapter,
  ShellDecision,
  SideEffectTier,
  ToolRegistry,
  VendorAdapterConfig,
  VisionCropValidationError,
  computeServerResizedSize,
  decodeCursor,
  encodeCursor,
  formatHeadTailPreview,
  isCircuitBreakerFault,
  makeCanonicalToolFailure,
  mapCropToOriginal,
  validateAbsolutePixelBox,
} from "../src/index.js";

describe("Stage 2 MeowCore ToolRegistry, Cache-Safe Loading, ShellGuard & Vision Crop", () => {
  it("enforces 4-gate dispatch pipeline and runtime-fault-only circuit breaker", async () => {
    let now = 100.0;
    const reg = new ToolRegistry({ failureThreshold: 3, cooldownSeconds: 300.0, clock: () => now });

    reg.defineTool(
      {
        name: "read_item",
        description: "Read a record by ID",
        tier: "L1_READ",
        input_schema: {
          type: "object",
          properties: { item_id: { type: "string" }, fail_kind: { type: "string" } },
          required: ["item_id"],
          additionalProperties: false,
        },
      },
      async (args) => {
        if (args["fail_kind"] === "business") {
          return makeCanonicalToolFailure({ errorCode: "NOT_FOUND", hint: "Try another item_id." });
        }
        if (args["fail_kind"] === "crash") throw new Error("upstream 503");
        return { item_id: args["item_id"], value: 42 };
      },
    );

    reg.defineTool(
      {
        name: "draft_record",
        description: "Create draft record",
        tier: "L2_DRAFT",
        requires_idempotency_key: true,
        supports_dry_run: true,
        input_schema: {
          type: "object",
          properties: { title: { type: "string" }, dry_run: { type: "boolean" } },
          required: ["title"],
          additionalProperties: false,
        },
      },
      async (args) => ({ title: args["title"], preview_only: Boolean(args["dry_run"]) }),
    );

    reg.defineTool(
      { name: "mutate_prod", description: "Destructive mutation", tier: "L3_MUTATE" },
      async () => ({ mutated: true }),
    );

    // Gate 1: UNKNOWN_TOOL
    const unk = await reg.dispatch("read_itm", { item_id: "1" });
    expect(unk.ok).toBe(false);
    expect(unk.error_code).toBe("UNKNOWN_TOOL");
    expect(unk.hint).toContain("read_item");

    // Gate 2a: L3_MUTATE default hard-deny
    const l3 = await reg.dispatch("mutate_prod", {});
    expect(l3.ok).toBe(false);
    expect(l3.error_code).toBe("PERMISSION_DENIED");
    const l3Ok = await reg.dispatch("mutate_prod", {}, { allowL3Approved: true });
    expect(l3Ok.ok).toBe(true);

    // Gate 2b: L2_DRAFT requires idempotency_key + dry_run
    const noIdem = await reg.dispatch("draft_record", { title: "spec" });
    expect(noIdem.ok).toBe(false);
    expect(noIdem.error_code).toBe("IDEMPOTENCY_KEY_REQUIRED");
    const dry = await reg.dispatch("draft_record", { title: "spec", dry_run: true }, { idempotencyKey: "idem-1" });
    expect(dry.ok).toBe(true);
    expect(dry.dry_run).toBe(true);

    // Gate 3: Schema & business errors NEVER trip circuit breaker
    for (let i = 0; i < 5; i += 1) {
      const bad = await reg.dispatch("read_item", { wrong: 1 });
      expect(bad.error_code).toBe("INVALID_ARGUMENTS");
      const biz = await reg.dispatch("read_item", { item_id: "x", fail_kind: "business" });
      expect(biz.error_code).toBe("NOT_FOUND");
    }
    const stillOk = await reg.dispatch("read_item", { item_id: "ok-1" });
    expect(stillOk.ok).toBe(true);

    // Optimistic lock conflict
    const conflict = await reg.dispatch(
      "draft_record",
      { title: "v2" },
      {
        idempotencyKey: "idem-2",
        optimisticLockCheck: () => [false, "Version drifted"] as const,
      },
    );
    expect(conflict.error_code).toBe("CONFLICT");

    // Gate 4: 3 consecutive crashes trip breaker for 300s
    for (let i = 0; i < 3; i += 1) {
      const cr = await reg.dispatch("read_item", { item_id: "x", fail_kind: "crash" });
      expect(cr.error_code).toBe("TOOL_RUNTIME_ERROR");
    }
    const open = await reg.dispatch("read_item", { item_id: "ok-2" });
    expect(open.error_code).toBe("CIRCUIT_OPEN");
    now += 301.0;
    const recovered = await reg.dispatch("read_item", { item_id: "ok-3" });
    expect(recovered.ok).toBe(true);
  });

  it("preserves static tool prefixes across OpenAI, Anthropic & Gemini and expands deferred tools via tool_reference", async () => {
    const specs = [
      { name: "read_file", description: "Read workspace file", tier: SideEffectTier.L0_READ },
      { name: "edit_file", description: "Edit workspace file", tier: SideEffectTier.L1_REVERSIBLE_WRITE },
      ...Array.from({ length: 30 }, (_, i) => ({
        name: `connector_${String(i).padStart(3, "0")}`,
        description: `Long-tail connector ${i} for metrics export`,
        tier: SideEffectTier.L0_READ,
        defer_loading: true,
        tags: ["metrics", "export"],
      })),
    ];
    const catalog = new CacheSafeToolCatalog(specs);
    const beforeHash = catalog.prefixSha256;
    const sr = catalog.searchDeferredTools("metrics export", { limit: 4 });
    expect(sr.ok).toBe(true);
    expect(sr.tool_references.length).toBe(4);
    expect(catalog.prefixSha256).toBe(beforeHash);

    const toolsPair = [
      { name: "read_file", description: "Read", input_schema: { type: "object", properties: {}, required: [], additionalProperties: false } },
      { name: "write_file", description: "Write", input_schema: { type: "object", properties: {}, required: [], additionalProperties: false } },
    ];

    // OpenAI Chat
    const seenChat: Array<Record<string, unknown>> = [];
    const chat = new OpenAIChatAdapter(
      new OpenAICompatibleConfig({ baseUrl: "https://api.test/v1", apiKey: "k", model: "gpt-4o-mini" }),
      {
        transport: async (req) => {
          seenChat.push(JSON.parse(req.body ?? "{}") as Record<string, unknown>);
          return new Response(
            JSON.stringify({
              model: "gpt-4o-mini",
              choices: [{ finish_reason: "stop", message: { role: "assistant", content: "ok" } }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      },
    );
    await chat.completeUnified({
      messages: [{ role: "user", content: "inspect" }],
      tools: toolsPair,
      allowed_tools: ["read_file"],
    });
    expect((seenChat[0]!["tools"] as Array<{ function: { name: string } }>).map((t) => t.function.name)).toEqual([
      "read_file",
      "write_file",
    ]);
    expect(seenChat[0]!["tool_choice"]).toEqual({
      type: "allowed_tools",
      mode: "auto",
      tools: [{ type: "function", function: { name: "read_file" } }],
    });

    // OpenAI Responses
    const seenResp: Array<Record<string, unknown>> = [];
    const resp = new OpenAIResponsesAdapter(
      new VendorAdapterConfig({ provider: "openai_responses", baseUrl: "https://api.test/v1", apiKey: "k", model: "gpt-4o-mini" }),
      {
        transport: async (req) => {
          seenResp.push(JSON.parse(req.body ?? "{}") as Record<string, unknown>);
          return new Response(
            JSON.stringify({ model: "gpt-4o-mini", status: "completed", output: [] }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      },
    );
    await resp.completeUnified({
      messages: [{ role: "user", content: "inspect" }],
      tools: toolsPair,
      allowed_tools: ["read_file"],
    });
    expect((seenResp[0]!["tools"] as Array<{ name: string }>).map((t) => t.name)).toEqual([
      "read_file",
      "write_file",
    ]);
    expect(seenResp[0]!["tool_choice"]).toEqual({
      type: "allowed_tools",
      mode: "auto",
      tools: [{ type: "function", name: "read_file" }],
    });

    // Anthropic defer_loading + tool_reference
    const seenAnt: Array<Record<string, unknown>> = [];
    const ant = new AnthropicMessagesAdapter(
      new VendorAdapterConfig({ provider: "anthropic", baseUrl: "https://api.test/v1", apiKey: "k", model: "claude-sonnet-4-20250514" }),
      {
        transport: async (req) => {
          seenAnt.push(JSON.parse(req.body ?? "{}") as Record<string, unknown>);
          return new Response(
            JSON.stringify({ model: "claude-sonnet-4-20250514", stop_reason: "end_turn", content: [{ type: "text", text: "ok" }] }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      },
    );
    await ant.completeUnified({
      messages: [
        { role: "user", content: "search" },
        { role: "tool", tool_call_id: "t1", tool_name: "tool_search", content: "found", tool_references: ["connector_001"] },
      ],
      tools: [
        { name: "tool_search", description: "Search", input_schema: { type: "object", properties: {}, required: [], additionalProperties: false } },
        { name: "connector_001", description: "Long tail", input_schema: { type: "object", properties: {}, required: [], additionalProperties: false }, defer_loading: true },
      ],
    });
    expect((seenAnt[0]!["tools"] as Array<Record<string, unknown>>)[1]!["defer_loading"]).toBe(true);
    const trMsg = (seenAnt[0]!["messages"] as Array<{ content: Array<{ content: unknown[] }> }>)[1]!.content[0]!;
    expect(trMsg.content).toContainEqual({ type: "tool_reference", tool_name: "connector_001" });

    // Gemini toolConfig.allowedFunctionNames
    const seenGem: Array<Record<string, unknown>> = [];
    const gem = new GeminiGenerateContentAdapter(
      new VendorAdapterConfig({ provider: "gemini", baseUrl: "https://api.test/v1beta", apiKey: "k", model: "gemini-2.5-flash" }),
      {
        transport: async (req) => {
          seenGem.push(JSON.parse(req.body ?? "{}") as Record<string, unknown>);
          return new Response(
            JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: "ok" }] } }] }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      },
    );
    await gem.completeUnified({
      messages: [{ role: "user", content: "read" }],
      tools: toolsPair,
      allowed_tools: ["read_file"],
    });
    const decls = ((seenGem[0]!["tools"] as Array<{ functionDeclarations: Array<{ name: string }> }>)[0]!).functionDeclarations;
    expect(decls.map((d) => d.name)).toEqual(["read_file", "write_file"]);
    expect((seenGem[0]!["toolConfig"] as { functionCallingConfig: { allowedFunctionNames: string[] } }).functionCallingConfig.allowedFunctionNames).toEqual([
      "read_file",
    ]);
  });

  it("blocks interactive TTY commands, opt-in readonly tool bypass, normalized vision floats & validates helpers", () => {
    const defGuard = new CoreShellAstGuard();
    for (const cmd of ["vim app.ts", "less README.md", "top", "python3", "node"]) {
      const r = defGuard.evaluate(cmd);
      expect(r.decision).toBe(ShellDecision.DENY);
      expect(r.reason).toContain("INTERACTIVE_COMMAND_FORBIDDEN");
    }
    expect(defGuard.evaluate("cat README.md").decision).toBe(ShellDecision.ALLOW);

    const aciGuard = CoreShellAstGuard.strictAci();
    const bypass = aciGuard.evaluate("cat README.md");
    expect(bypass.decision).toBe(ShellDecision.DENY);
    expect(bypass.reason).toContain("use_read_file");

    const [rw, rh] = computeServerResizedSize(4000, 3000);
    expect(Math.max(rw, rh)).toBeLessThanOrEqual(1568);
    const box = validateAbsolutePixelBox({ imageWidth: rw, imageHeight: rh, x1: 10, y1: 20, x2: 110, y2: 220 });
    const mapped = mapCropToOriginal({ cropBoxAbs: box, resizedDims: [rw, rh], originalDims: [4000, 3000] });
    expect(mapped[2]).toBeGreaterThan(mapped[0]);

    expect(() =>
      validateAbsolutePixelBox({ imageWidth: 1000, imageHeight: 1000, x1: 0.1, y1: 0.2, x2: 0.8, y2: 0.9 }),
    ).toThrow(VisionCropValidationError);

    expect(decodeCursor(encodeCursor(200))).toBe(200);
    const preview = formatHeadTailPreview(`HEAD_${"x".repeat(3000)}_TAIL`, { maxChars: 400 });
    expect(preview.startsWith("HEAD_")).toBe(true);
    expect(preview.endsWith("_TAIL")).toBe(true);
    expect(isCircuitBreakerFault("TOOL_TIMEOUT")).toBe(true);
    expect(isCircuitBreakerFault("INVALID_ARGUMENTS")).toBe(false);
    expect(CoreIsolatedMcpHostPool.namespace("my-srv", "get-item")).toBe("mcp__my_srv__get_item");
  });
});
