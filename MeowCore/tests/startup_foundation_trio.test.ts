/**
 * Tests for the Anti-Lock-In & Startup Foundation Trio in MeowCore (JS).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  CallableTokenProvider,
  FaultSpec,
  MIN_OLLAMA_NUM_CTX,
  MockModelAdapter,
  ModelAdapterError,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  PreflightError,
  VendorAdapterConfig,
  VersionedPromptRegistry,
  assertStartupPreflight,
  createModelAdapter,
  createPromptAsset,
  createSchemaAsset,
  createStateContractAsset,
  runLivePreflight,
  runStaticPreflight,
  validateEndpointUrl,
} from "../src/index.js";

describe("Startup Foundation Trio (MeowCore JS): Preflight, Keyless Auth, Ollama num_ctx, MockLLM & Prompt Assets", () => {
  it("validates endpoint regex, required env vars, keyless auth, Ollama num_ctx & RAG embedding dim", () => {
    expect(validateEndpointUrl("https://api.openai.com/v1", { environment: "production" }).ok).toBe(true);
    expect(validateEndpointUrl("not-a-url", { environment: "dev" }).code).toBe("ENDPOINT_URL_INVALID");
    expect(validateEndpointUrl("https://api.openai.com/v1/chat/completions").code).toBe(
      "ENDPOINT_DUPLICATE_SUFFIX",
    );
    expect(validateEndpointUrl("https://user:pass@api.openai.com/v1").code).toBe(
      "ENDPOINT_EMBEDDED_CREDENTIALS_FORBIDDEN",
    );
    expect(validateEndpointUrl("http://api.example.com/v1", { environment: "production" }).code).toBe(
      "ENDPOINT_PLAINTEXT_HTTP_FORBIDDEN",
    );
    expect(validateEndpointUrl("http://127.0.0.1:11434/v1", { environment: "production" }).ok).toBe(true);

    const badEnv = runStaticPreflight({
      service: "meowharness",
      environment: "production",
      provider: "scripted",
      requiredEnvVars: ["MEOW_REQUIRED_FOO"],
      env: {},
    });
    expect(badEnv.ok).toBe(false);
    expect(() => assertStartupPreflight(badEnv)).toThrow(PreflightError);

    const keylessRep = runStaticPreflight({
      service: "meowharness",
      environment: "production",
      provider: "openai_compat",
      config: new VendorAdapterConfig({ baseUrl: "https://api.openai.com/v1", apiKey: "" }),
      env: { AZURE_CLIENT_ID: "mi-client-123" },
    });
    expect(keylessRep.ok).toBe(true);
    expect(keylessRep.auth_mode).toBe("keyless_managed_identity");

    const staticProd = runStaticPreflight({
      service: "meowharness",
      environment: "production",
      provider: "openai_compat",
      config: new VendorAdapterConfig({ baseUrl: "https://api.openai.com/v1", apiKey: "sk-live-secret-123" }),
      env: {},
    });
    expect(staticProd.ok).toBe(true);
    expect(staticProd.warnings).toContain("AUTH_STATIC_KEY_PREFER_KEYLESS");

    const ollamaBad = runStaticPreflight({
      service: "meowharness",
      provider: "openai_compat",
      config: new OpenAICompatibleConfig({
        baseUrl: "http://localhost:11434/v1",
        selfHostedProfile: { engine: "ollama", num_ctx: 4096 },
      }),
      env: {},
    });
    expect(ollamaBad.ok).toBe(false);
    expect(ollamaBad.failed_checks).toContain("OLLAMA_NUM_CTX_TOO_SMALL");

    const ollamaOk = runStaticPreflight({
      service: "meowharness",
      provider: "openai_compat",
      config: new OpenAICompatibleConfig({
        baseUrl: "http://localhost:11434/v1",
        selfHostedProfile: { engine: "ollama", num_ctx: 16384 },
      }),
      env: {},
    });
    expect(ollamaOk.ok).toBe(true);
    expect(ollamaOk.auth_mode).toBe("local_no_auth");

    const dimBad = runStaticPreflight({
      service: "meowrag",
      provider: "scripted",
      requireEmbeddingDim: 1536,
      configuredEmbeddingDim: 768,
      env: {},
    });
    expect(dimBad.ok).toBe(false);
    expect(dimBad.failed_checks).toContain("EMBEDDING_DIM_MISMATCH");
  });

  it("distinguishes 401 vs 403, checks live embedding dim, and prefers Keyless bearer token", async () => {
    const seenAuth: string[] = [];
    const makeTransport = (modelsStatus: number, embDim = 8) => async (req: {
      path: string;
      headers: Record<string, string>;
    }) => {
      seenAuth.push(req.headers["Authorization"] ?? req.headers["authorization"] ?? "");
      if (req.path.endsWith("/models")) {
        return new Response(JSON.stringify(modelsStatus === 200 ? { data: [] } : { error: "denied" }), {
          status: modelsStatus,
        });
      }
      if (req.path.endsWith("/embeddings")) {
        return new Response(
          JSON.stringify({ data: [{ index: 0, embedding: Array(embDim).fill(0.1) }] }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    };

    const tokProvider = new CallableTokenProvider(() => "oidc-short-lived-token", {
      providerLabel: "azure_msi",
    });
    const cfg = new VendorAdapterConfig({
      baseUrl: "https://gateway.example.com/v1",
      apiKey: "static-ignored",
    });

    const repOk = await runLivePreflight({
      service: "meowrag",
      environment: "production",
      provider: "openai_compat",
      config: cfg,
      tokenProvider: tokProvider,
      expectedEmbeddingDim: 8,
      transport: makeTransport(200, 8),
      env: {},
    });
    expect(repOk.ok).toBe(true);
    expect(repOk.auth_mode).toBe("keyless_managed_identity");
    expect(seenAuth[0]).toBe("Bearer oidc-short-lived-token");

    const rep401 = await runLivePreflight({
      service: "meowharness",
      provider: "openai_compat",
      config: cfg,
      tokenProvider: tokProvider,
      transport: makeTransport(401),
      env: {},
    });
    expect(rep401.ok).toBe(false);
    expect(rep401.failed_checks).toContain("PREFLIGHT_AUTH_401");

    const rep403 = await runLivePreflight({
      service: "meowharness",
      provider: "openai_compat",
      config: cfg,
      tokenProvider: tokProvider,
      transport: makeTransport(403),
      env: {},
    });
    expect(rep403.ok).toBe(false);
    expect(rep403.failed_checks).toContain("PREFLIGHT_RBAC_403");

    const repDimBad = await runLivePreflight({
      service: "meowrag",
      provider: "openai_compat",
      config: cfg,
      tokenProvider: tokProvider,
      expectedEmbeddingDim: 16,
      transport: makeTransport(200, 8),
      env: {},
    });
    expect(repDimBad.ok).toBe(false);
    expect(repDimBad.failed_checks).toContain("PREFLIGHT_EMBEDDING_DIM_MISMATCH");
  });

  it("enforces Ollama options.num_ctx >= 8192 and refreshes Keyless bearer tokens per call", async () => {
    const capturedPayloads: Array<Record<string, unknown>> = [];
    const capturedHeaders: Array<Record<string, string>> = [];
    const transport = async (req: { headers: Record<string, string>; body: string }) => {
      capturedHeaders.push({ ...req.headers });
      capturedPayloads.push(JSON.parse(req.body) as Record<string, unknown>);
      return new Response(
        JSON.stringify({
          model: "qwen2.5:14b",
          choices: [{ message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
          usage: { prompt_tokens: 10, completion_tokens: 5 },
        }),
        { status: 200 },
      );
    };

    const ollamaAdapter = new OpenAICompatibleChatAdapter(
      new OpenAICompatibleConfig({ baseUrl: "http://127.0.0.1:11434/v1", model: "qwen2.5:14b" }),
      { transport },
    );
    const r1 = await ollamaAdapter.complete([{ role: "user", content: "hi" }]);
    expect(r1.content).toBe("ok");
    expect(capturedPayloads[0]!["options"]).toEqual({ num_ctx: MIN_OLLAMA_NUM_CTX });
    await ollamaAdapter.aclose();

    const ollamaClamp = new OpenAICompatibleChatAdapter(
      new OpenAICompatibleConfig({
        baseUrl: "http://127.0.0.1:11434/v1",
        model: "qwen2.5:14b",
        selfHostedProfile: { engine: "ollama", num_ctx: 2048 },
      }),
      { transport },
    );
    const r2 = await ollamaClamp.complete([{ role: "user", content: "hi" }]);
    expect(capturedPayloads[1]!["options"]).toEqual({ num_ctx: MIN_OLLAMA_NUM_CTX });
    expect((r2.parameter_warnings ?? []).some((w) => w.includes("OLLAMA_NUM_CTX_CLAMPED_TO_8192"))).toBe(true);
    await ollamaClamp.aclose();

    const ollamaBig = new OpenAICompatibleChatAdapter(
      new OpenAICompatibleConfig({
        baseUrl: "http://127.0.0.1:11434/v1",
        model: "qwen2.5:14b",
        selfHostedProfile: { engine: "ollama", num_ctx: 32768 },
      }),
      { transport },
    );
    await ollamaBig.complete([{ role: "user", content: "hi" }]);
    expect(capturedPayloads[2]!["options"]).toEqual({ num_ctx: 32768 });
    await ollamaBig.aclose();

    let calls = 0;
    const vendor = createModelAdapter(
      "openai_compat",
      new VendorAdapterConfig({
        baseUrl: "https://api.example.com/v1",
        apiKey: "static-ignored",
        model: "gpt-4o-mini",
      }),
      {
        transport,
        tokenProvider: new CallableTokenProvider(async () => {
          calls += 1;
          return `keyless-tok-${calls}`;
        }),
      },
    );
    await vendor.completeUnified({ messages: [{ role: "user", content: "ping" }] });
    await vendor.completeUnified({ messages: [{ role: "user", content: "pong" }] });
    expect(capturedHeaders.at(-2)?.["Authorization"]).toBe("Bearer keyless-tok-1");
    expect(capturedHeaders.at(-1)?.["Authorization"]).toBe("Bearer keyless-tok-2");
    await vendor.aclose();
  });

  it("supports MockModelAdapter 4 properties and FaultSpec injection", async () => {
    const toolDef = {
      name: "lookup_status",
      description: "Read status",
      input_schema: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
        additionalProperties: false,
      },
    };
    const mock = new MockModelAdapter([
      FaultSpec.rateLimit429({ retryAfter: 0.02 }),
      FaultSpec.overloaded529(),
      FaultSpec.timeout(),
      FaultSpec.maxTokensTruncation({ partialContent: "half-done", truncatedToolName: "lookup_status" }),
      FaultSpec.http200Refusal({ reason: "Policy refusal" }),
      {
        content: "",
        tool_calls: [
          {
            call_id: "tc_1",
            name: "lookup_status",
            arguments: { id: "A1" },
            raw_arguments: null,
            malformed_json: false,
            repaired_json: false,
          },
        ],
        reasoning_blocks: [],
        refusal: null,
        finish_reason: "tool_calls",
        stop_reason: "tool_calls",
        model: "mock-v1",
        provider: "mock",
        prompt_tokens: 40,
        completion_tokens: 15,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: [],
        raw_response: {},
      },
      {
        content: "Status is healthy.",
        tool_calls: [],
        reasoning_blocks: [],
        refusal: null,
        finish_reason: "stop",
        stop_reason: "stop",
        model: "mock-v1",
        provider: "mock",
        prompt_tokens: 60,
        completion_tokens: 12,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: [],
        raw_response: {},
      },
    ]);

    const baseSys = { role: "system" as const, content: "Immutable static system instructions." };
    const req1 = {
      messages: [baseSys, { role: "user" as const, content: "check A1" }],
      tools: [toolDef],
    };

    await expect(mock.completeUnified(req1)).rejects.toMatchObject({
      errorCategory: "rate_limit_429",
      retryAfterSeconds: 0.02,
    });
    await expect(mock.completeUnified(req1)).rejects.toBeInstanceOf(ModelAdapterError);
    await expect(mock.completeUnified(req1)).rejects.toThrow(/timeout/i);

    const trunc = await mock.completeUnified(req1);
    expect(trunc.stop_reason).toBe("max_tokens");
    expect(trunc.tool_calls[0]?.truncated).toBe(true);

    const ref = await mock.completeUnified(req1);
    expect(ref.stop_reason).toBe("refusal");

    const turn1 = await mock.completeUnified(req1);
    expect(turn1.stop_reason).toBe("tool_calls");

    const turn2 = await mock.completeUnified({
      messages: [
        baseSys,
        { role: "user", content: "check A1" },
        { role: "assistant", content: "", tool_calls: turn1.tool_calls },
        { role: "tool", content: '{"ok": true}', tool_call_id: "tc_1", tool_name: "lookup_status" },
      ],
      tools: [toolDef],
    });
    expect(turn2.content).toBe("Status is healthy.");

    mock.assertStaticPrefixUnchanged();
    mock.assertToolPairingValid();
    mock.assertAllScriptedConsumed();

    const driftMock = new MockModelAdapter([
      {
        content: "a",
        tool_calls: [],
        reasoning_blocks: [],
        refusal: null,
        finish_reason: "stop",
        stop_reason: "stop",
        model: "m",
        provider: "mock",
        prompt_tokens: 1,
        completion_tokens: 1,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: [],
        raw_response: {},
      },
      {
        content: "b",
        tool_calls: [],
        reasoning_blocks: [],
        refusal: null,
        finish_reason: "stop",
        stop_reason: "stop",
        model: "m",
        provider: "mock",
        prompt_tokens: 1,
        completion_tokens: 1,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: [],
        raw_response: {},
      },
    ]);
    await driftMock.completeUnified({
      messages: [
        { role: "system", content: "sys v1" },
        { role: "user", content: "1" },
      ],
    });
    await driftMock.completeUnified({
      messages: [
        { role: "system", content: "sys v2 timestamp=123" },
        {
          role: "assistant",
          content: "",
          tool_calls: [
            {
              call_id: "orphan_1",
              name: "x",
              arguments: {},
              raw_arguments: null,
              malformed_json: false,
              repaired_json: false,
            },
          ],
        },
      ],
    });
    expect(() => driftMock.assertStaticPrefixUnchanged()).toThrow(/STATIC_PREFIX_DRIFT_DETECTED/);
    expect(() => driftMock.assertToolPairingValid()).toThrow(/TOOL_PAIRING_VIOLATION/);
  });

  it("loads independently versioned plain-text prompts, strict JSON schemas & state contracts", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-prompts-"));
    try {
      fs.writeFileSync(
        path.join(dir, "system.md"),
        "---\nid: core_system\nversion: 2.1.0\n---\nYou are a strict domain-neutral assistant.\n",
        "utf8",
      );
      fs.writeFileSync(
        path.join(dir, "search_tool.json"),
        JSON.stringify({
          schema_id: "search_tool_input",
          version: "1.3.0",
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
          additionalProperties: false,
        }),
        "utf8",
      );

      const reg = new VersionedPromptRegistry();
      expect(reg.loadDirectory(dir, { strictSchemas: true })).toEqual({ prompts: 1, schemas: 1 });
      expect(reg.getPrompt("core_system").version).toBe("2.1.0");
      expect(reg.getSchema("search_tool_input").strict_lint_passed).toBe(true);
      reg.registerState(
        createStateContractAsset({
          stateId: "run_state",
          version: "1.0.0",
          fields: { step: "number", phase: "string" },
        }),
      );
      expect(reg.promptBundleSha256()).toHaveLength(64);
      expect(reg.schemaBundleSha256()).toHaveLength(64);

      expect(() =>
        createSchemaAsset({
          schemaId: "bad_schema",
          schema: { type: "object", properties: { a: { type: "string" } }, required: ["a"] },
          strict: true,
        }),
      ).toThrow(/STRICT_SCHEMA_ASSET_INVALID/);
      expect(createPromptAsset({ assetId: "p1", content: "hello", version: "1.0.0" }).sha256).toHaveLength(64);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
