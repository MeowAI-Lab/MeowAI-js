/**
 * Phase 0 unit & architectural invariant tests (zero API cost, zero Docker).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it, vi } from "vitest";

import { main as cliMain } from "../../src/cli.js";
import {
  ApprovalDecisionType,
  ConfidentialityLabel,
  DeterministicEnv,
  IntegrityLabel,
  PermissionTier,
  Principal,
  ReceiptVerificationError,
  ScriptedApprover,
  ScriptedLLM,
  ScriptedSandbox,
  ScriptedTool,
  StopReason,
  TaintLabels,
  ToolResultEnvelope,
  ToolSpec,
  TransientInfraError,
  UsageMetrics,
  createApprovalResolution,
  createMessage,
  createModelResponse,
  createToolCall,
  hasToolUse,
  scrubExceptionChain,
  sha256Hex,
} from "../../src/index.js";
import {
  type FixtureOrderRequest,
  buildTestCatalog,
  evaluateTestDiscountGuardrail,
} from "../fixtures.js";

const DOMAIN_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../src/domain");
const FORBIDDEN_DOMAIN_IMPORTS = [
  "fastify",
  "@modelcontextprotocol/sdk",
  "@temporalio",
  "openai",
  "anthropic",
  "pg",
  "ioredis",
  "redis",
];

describe("Phase 0 domain & scripted doubles", () => {
  it("keeps src/domain/ free of external framework imports", () => {
    const tsFiles = fs
      .readdirSync(DOMAIN_DIR)
      .filter((f) => f.endsWith(".ts"))
      .sort();
    expect(tsFiles.length).toBeGreaterThan(0);
    for (const file of tsFiles) {
      const text = fs.readFileSync(path.join(DOMAIN_DIR, file), "utf8");
      for (const forbidden of FORBIDDEN_DOMAIN_IMPORTS) {
        expect(text).not.toMatch(new RegExp(`from\\s+["']${forbidden}`));
      }
    }
  });

  it("produces deterministic Clock/IdGen/Rng outputs and canonical SHA-256", () => {
    const envA = DeterministicEnv.deterministic({ namespace: "run", seed: 123 });
    const envB = DeterministicEnv.deterministic({ namespace: "run", seed: 123 });

    expect(envA.clock.nowUtc().toISOString()).toBe(envB.clock.nowUtc().toISOString());
    expect(envA.id_gen.nextId("evt")).toBe("evt_run000001");
    expect(envB.id_gen.nextId("evt")).toBe("evt_run000001");
    expect(envA.rng.random()).toBe(envB.rng.random());

    const digest1 = sha256Hex({ b: 2, a: 1 });
    const digest2 = sha256Hex({ a: 1, b: 2 });
    expect(digest1).toBe(digest2);
    expect(digest1).toHaveLength(64);
  });

  it("enforces ToolResultEnvelope self-healing hint invariant", () => {
    const okEnv = ToolResultEnvelope.success({ item_id: "ITEM-100" });
    expect(okEnv.ok).toBe(true);
    expect(okEnv.status).toBe("success");

    const partialEnv = ToolResultEnvelope.success({ rows: [] }, { hasMore: true, nextCursor: "c2" });
    expect(partialEnv.status).toBe("partial");

    const errEnv = ToolResultEnvelope.failure({
      errorCode: "VERSION_CONFLICT",
      hint: "Re-read latest project snapshot and retry with updated expected_version.",
    });
    expect(errEnv.ok).toBe(false);
    expect(errEnv.status).toBe("error");

    expect(
      () => new ToolResultEnvelope({ status: "error", ok: false, error_code: "ERR", hint: "   " }),
    ).toThrow();
    expect(
      () =>
        new ToolResultEnvelope({
          status: "error",
          ok: true,
          error_code: "ERR",
          hint: "bad ok flag",
        }),
    ).toThrow();
  });

  it("scrubs exception chains and clears cause with secret redaction", () => {
    const secretKey = "sk-live-secret-9876543210abcdef";
    const inner = new Error(`upstream failed with key=${secretKey}`);
    const outer = new Error(
      "outer failure with bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
      { cause: inner },
    );
    expect(outer.cause).toBeDefined();
    const cleaned = scrubExceptionChain(outer, { extraSecrets: [secretKey] });
    expect(cleaned.cause).toBeUndefined();
    expect(cleaned.message).not.toContain(secretKey);
    expect(cleaned.message).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(cleaned.message).toContain("[REDACTED]");
  });

  it("rejects bools and reasoning token double-counting in UsageMetrics", () => {
    const usage = new UsageMetrics({
      input_tokens: 1000,
      output_tokens: 500,
      reasoning_tokens: 300,
      cache_read_tokens: 4000,
      cache_write_tokens: 500,
    });
    expect(usage.full_context_tokens).toBe(5500);
    expect(usage.total_tokens).toBe(6000);

    expect(
      () => new UsageMetrics({ input_tokens: 100, output_tokens: 200, reasoning_tokens: 250 }),
    ).toThrow();
    expect(() => new UsageMetrics({ input_tokens: true, output_tokens: 10 })).toThrow();
  });

  it("uses hasToolUse as sole continuation truth", () => {
    const emptyToolResp = createModelResponse({
      response_id: "r1",
      model: "mock-gpt",
      provider: "scripted",
      message: createMessage({ message_id: "m1", role: "assistant", content: "" }),
      stop_reason: StopReason.TOOL_USE,
    });
    expect(hasToolUse(emptyToolResp)).toBe(false);

    const realToolResp = createModelResponse({
      response_id: "r2",
      model: "mock-gpt",
      provider: "scripted",
      message: createMessage({
        message_id: "m2",
        role: "assistant",
        tool_calls: [
          createToolCall({ call_id: "c1", name: "get_item", arguments: { item_id: "ITEM-100" } }),
        ],
      }),
      stop_reason: StopReason.TOOL_USE,
    });
    expect(hasToolUse(realToolResp)).toBe(true);
  });

  it("validates strict ToolSpec JSON Schemas", () => {
    const valid = new ToolSpec({
      name: "lookup_enterprise_sku",
      description: "Read SKU catalog item by exact SKU code.",
      input_schema: {
        type: "object",
        properties: { sku: { type: "string" } },
        required: ["sku"],
        additionalProperties: false,
      },
      strict: true,
    });
    expect(valid.permission_tier).toBe(PermissionTier.L0_READ);

    expect(
      () =>
        new ToolSpec({
          name: "bad_additional_props",
          description: "Missing additionalProperties: false",
          input_schema: {
            type: "object",
            properties: { sku: { type: "string" } },
            required: ["sku"],
          },
          strict: true,
        }),
    ).toThrow();

    expect(
      () =>
        new ToolSpec({
          name: "bad_missing_required",
          description: "Missing required field in strict schema",
          input_schema: {
            type: "object",
            properties: { sku: { type: "string" }, note: { type: "string" } },
            required: ["sku"],
            additionalProperties: false,
          },
          strict: true,
        }),
    ).toThrow();
  });

  it("enforces TaintLabels lattice join and Principal monotonic narrowing", () => {
    const trustedPublic = new TaintLabels({
      integrity: IntegrityLabel.TRUSTED,
      confidentiality: ConfidentialityLabel.PUBLIC,
      source: "user",
    });
    const untrustedConf = new TaintLabels({
      integrity: IntegrityLabel.UNTRUSTED,
      confidentiality: ConfidentialityLabel.CONFIDENTIAL,
      source: "external_doc",
    });
    const joined = trustedPublic.join(untrustedConf);
    expect(joined.integrity).toBe(IntegrityLabel.UNTRUSTED);
    expect(joined.confidentiality).toBe(ConfidentialityLabel.CONFIDENTIAL);

    const parent = new Principal({
      tenant_id: "tenant_default",
      user_id: "sales_alice",
      roles: ["sales", "analyst"],
      scopes: ["read", "propose_discount"],
    });
    const child = parent.narrowForSubagent({
      allowedRoles: ["analyst", "superadmin"],
      allowedScopes: ["read", "drop_db"],
    });
    expect(child.roles).toEqual(["analyst"]);
    expect(child.scopes).toEqual(["read"]);
    expect(child.human_sponsor).toBe("sales_alice");
    expect(child.delegation_depth).toBe(1);

    const grandchild = child.narrowForSubagent({ maxDepth: 2 });
    expect(() => grandchild.narrowForSubagent({ maxDepth: 2 })).toThrow(/exceeds hard cap/);
  });

  it("verifies discount guardrail fixtures", () => {
    const catalog = buildTestCatalog();
    const item = catalog["ITEM-100"]!;
    expect(
      evaluateTestDiscountGuardrail({ item, requestedUnitPrice: "240.00" }).verdict,
    ).toBe("auto_approve_l1");
    expect(
      evaluateTestDiscountGuardrail({ item, requestedUnitPrice: "210.00" }).verdict,
    ).toBe("require_dual_approval_l2");
    expect(
      evaluateTestDiscountGuardrail({ item, requestedUnitPrice: "170.00" }).verdict,
    ).toBe("hard_reject_margin");

    const req: FixtureOrderRequest = {
      request_id: "req_001",
      tenant_id: "tenant_default",
      account_name: "Tenant Alpha",
      item_id: "ITEM-100",
      quantity: 500,
    };
    expect(req.quantity).toBe(500);
  });

  it("verifies all 4 scripted test doubles (LLM, Tool, Sandbox, Approver)", async () => {
    const principal = new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["sales"],
      scopes: ["read", "write"],
    });

    // 1. ScriptedLLM
    const resp = createModelResponse({
      response_id: "resp_1",
      model: "mock-frontier",
      provider: "scripted",
      message: createMessage({ message_id: "msg_1", role: "assistant", content: "Verified ROI." }),
      stop_reason: StopReason.COMPLETED,
      usage: new UsageMetrics({ input_tokens: 40, output_tokens: 15 }),
    });
    const llm = new ScriptedLLM([
      new TransientInfraError("429 rate limited", { statusCode: 429 }),
      resp,
    ]);
    const userMsg = createMessage({
      message_id: "u_1",
      role: "user",
      content: "Calculate ROI",
    });
    expect(
      await llm.countInputTokens({ model: "mock-frontier", messages: [userMsg] }),
    ).toBeGreaterThanOrEqual(1);
    await expect(
      llm.generate({ model: "mock-frontier", messages: [userMsg] }),
    ).rejects.toThrow(TransientInfraError);
    const actual = await llm.generate({ model: "mock-frontier", messages: [userMsg] });
    expect(actual.message.content).toBe("Verified ROI.");
    expect(llm.recorded_calls).toHaveLength(2);

    // 2. ScriptedTool (idempotency prevents duplicate side effects)
    let callCounter = 0;
    const tool = new ScriptedTool(
      new ToolSpec({
        name: "commit_order",
        description: "Idempotent order commit",
        permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      }),
      [],
      {
        handler: (args, _p, idem) => {
          callCounter += 1;
          return ToolResultEnvelope.success(
            { count: callCounter, args },
            { idempotencyKey: idem },
          );
        },
      },
    );
    const r1 = await tool.execute({
      arguments: { qty: 10 },
      principal,
      idempotencyKey: "idem_001",
    });
    const r2 = await tool.execute({
      arguments: { qty: 10 },
      principal,
      idempotencyKey: "idem_001",
    });
    expect(r1.data).toEqual(r2.data);
    expect(callCounter).toBe(1);

    // 3. ScriptedSandbox
    const sb = new ScriptedSandbox([
      { exit_code: 0, stdout: "payback=12.4\n", stderr: "" },
    ]);
    await sb.reset();
    const out = await sb.execShell(["node", "calc_roi.js"]);
    expect(out["exit_code"]).toBe(0);
    expect((await sb.state())["commands"]).toBe(1);
    await sb.close();
    await expect(sb.execShell(["echo", "hi"])).rejects.toThrow(/already closed/);

    // 4. ScriptedApprover
    const approver = new ScriptedApprover();
    const args = { project_id: "proj_1", unit_price: "210.00" };
    const digest = sha256Hex({ tool_name: "approve_project_discount", arguments: args });
    const ticketId = await approver.requestApproval({
      runId: "run_1",
      toolName: "approve_project_discount",
      arguments: args,
      actionDigest: digest,
      principal,
    });
    await approver.resolveApproval({
      ticketId,
      resolution: createApprovalResolution({
        ticket_id: ticketId,
        decision: ApprovalDecisionType.APPROVE,
        approver_id: "director_bob",
      }),
    });
    expect(() =>
      approver.consumeForExecution({
        ticketId,
        toolName: "approve_project_discount",
        arguments: { project_id: "proj_1", unit_price: "150.00" },
      }),
    ).toThrow(ReceiptVerificationError);
    const resolved = approver.consumeForExecution({
      ticketId,
      toolName: "approve_project_discount",
      arguments: args,
    });
    expect(resolved.approver_id).toBe("director_bob");
    expect(() =>
      approver.consumeForExecution({
        ticketId,
        toolName: "approve_project_discount",
        arguments: args,
      }),
    ).toThrow(/already consumed/);
  });

  it("emits pure_template metadata on CLI info", async () => {
    let stdout = "";
    const spy = vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      stdout += String(chunk);
      return true;
    });
    try {
      const rc = await cliMain(["info"]);
      expect(rc).toBe(0);
      const captured = JSON.parse(stdout) as Record<string, unknown>;
      expect(captured["name"]).toBe("MeowFlow");
      expect(captured["mode"]).toBe("pure_template");
    } finally {
      spy.mockRestore();
    }
  });
});
