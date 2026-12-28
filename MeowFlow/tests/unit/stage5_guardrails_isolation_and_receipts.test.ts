/**
 * Stage 5 tests for MeowFlow SecurityGuardrailCapability per-run isolation, full output guardrail
 * (content + reasoning + tool_calls -> REFUSAL), OBO + anti-spoofing, non-interactive deny,
 * SQLite persistent DualAuthorityReceiptVerifier + plan_hash, and unified SSRF (Port 53/DoH/obfuscated IP).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  PolicyDeniedError,
  ReceiptVerificationError,
  ToolResultEnvelope,
} from "../../src/domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  PermissionTier,
  Principal,
  StopReason,
  TaintLabels,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createReasoningBlock,
  createToolCall,
  createToolResult,
} from "../../src/domain/models.js";
import { DeterministicEnv, sha256Hex } from "../../src/domain/ports.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { CapabilityBus } from "../../src/harness/bus.js";
import {
  DualAuthorityReceiptVerifier,
  PinnedKeyRegistry,
  PolicyAuthzCapability,
  generateEd25519KeyPair,
  signReceipt,
} from "../../src/harness/capabilities/policy-and-authz.js";
import {
  SecurityGuardrailCapability,
  stripBinaryMetadata,
} from "../../src/harness/capabilities/security-guardrails.js";
import {
  RunContext,
  createModelRequest,
  createResolvedRunOptions,
  createToolExecutionRequest,
} from "../../src/harness/context.js";
import { BoundedAgentLoop } from "../../src/harness/loop.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import { DnsPinningSsrfGuard } from "../../src/workspace/proxy.js";

function makeCtx(
  runId: string,
  options: { scopes?: readonly string[]; metadata?: Record<string, unknown> } = {},
): RunContext<Record<string, unknown>> {
  return new RunContext({
    runId,
    threadId: `th_${runId}`,
    principal: new Principal({
      tenant_id: "t_s5",
      user_id: "u_s5",
      roles: ["engineer"],
      scopes: options.scopes ?? ["read", "write"],
    }),
    deps: {},
    options: createResolvedRunOptions({ max_steps: 4 }),
    env: DeterministicEnv.deterministic({ namespace: runId }),
    metadata: options.metadata ?? {},
  });
}

describe("Stage 5 MeowFlow Guardrails Isolation, OBO/Anti-Spoofing, Persistent Receipts & SSRF", () => {
  it("isolates per-run FIDES taint on shared bus, sets REFUSAL on leaked tool_calls/reasoning & strips PDF/PNG metadata", async () => {
    const guard = new SecurityGuardrailCapability({ systemPromptCanary: "CANARY_MF" });
    const bus = new CapabilityBus([guard]);

    const egressSpec = new ToolSpec({
      name: "send_email",
      description: "Send email",
      permission_tier: PermissionTier.L0_READ,
      is_egress: true,
    });
    const egressTool = new ScriptedTool(egressSpec, [ToolResultEnvelope.success({ sent: true })]);

    // Run 1 absorbs CONFIDENTIAL + UNTRUSTED taint -> Lethal Trifecta blocks Run 1
    const ctx1 = makeCtx("run_taint_1");
    await guard.onRunStart(ctx1, []);
    await guard.onAfterToolResult(
      ctx1,
      createToolExecutionRequest({
        call: createToolCall({ call_id: "c1", name: "read_secret", arguments: {} }),
        spec: egressSpec,
      }),
      createToolResult({
        call_id: "c1",
        tool_name: "read_secret",
        envelope: ToolResultEnvelope.success({ val: "ok" }),
        taint: new TaintLabels({
          integrity: IntegrityLabel.UNTRUSTED,
          confidentiality: ConfidentialityLabel.CONFIDENTIAL,
        }),
      }),
    );

    await expect(
      guard.onPermissionAndHitl(
        ctx1,
        createToolExecutionRequest({
          call: createToolCall({ call_id: "c_eg", name: "send_email", arguments: {} }),
          spec: egressSpec,
        }),
      ),
    ).rejects.toThrow(/Lethal Trifecta/);

    // Run 2 on the SAME CapabilityBus MUST start clean (zero cross-run taint leak)
    const llm2 = new ScriptedLLM([
      createModelResponse({
        response_id: "r2a",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m2a",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "c2", name: "send_email", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
      }),
      createModelResponse({
        response_id: "r2b",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m2b",
          role: "assistant",
          content: "Sent cleanly",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 15, output_tokens: 5 }),
      }),
    ]);

    const out2 = await new BoundedAgentLoop({
      llm: llm2,
      tools: [egressTool],
      bus,
    }).arun({ userInput: "Send hello email", ctx: makeCtx("run_clean_2") });
    expect(out2.stop_reason).toBe(StopReason.COMPLETED);
    expect(egressTool.recorded_calls).toHaveLength(1);
    await guard.onRunEnd(ctx1, null);

    // Output guardrail catches canary leak in reasoning/tool_calls, clears them & forces REFUSAL
    const ctx3 = makeCtx("run_out_3");
    await guard.onRunStart(ctx3, []);
    const leakedResp = createModelResponse({
      response_id: "r3",
      model: "frontier-default",
      provider: "scripted",
      message: createMessage({
        message_id: "m3",
        role: "assistant",
        content: "harmless text",
        reasoning_blocks: [createReasoningBlock({ text: "hidden CANARY_MF" })],
        tool_calls: [
          createToolCall({
            call_id: "cx",
            name: "send_email",
            arguments: { body: "CANARY_MF" },
          }),
        ],
      }),
      stop_reason: StopReason.TOOL_USE,
    });

    const rewritten = await guard.onAfterModelResponse(
      ctx3,
      createModelRequest({ model: "m", provider: "p", messages: [] }),
      leakedResp,
    );
    expect(rewritten.stop_reason).toBe(StopReason.REFUSAL);
    expect(rewritten.message.tool_calls).toEqual([]);
    expect(rewritten.message.reasoning_blocks).toEqual([]);
    expect(rewritten.message.content).toContain("[BLOCKED_OUTPUT:SYSTEM_PROMPT_LEAK]");
    await guard.onRunEnd(ctx3, null);

    // PDF XMP/Annots stripping via stripBinaryMetadata
    const pdf = Buffer.from(
      "%PDF-1.7\n<x:xmpmeta>SECRET_XMP</x:xmpmeta>\n/Annots 9 0 R\n",
      "latin1",
    );
    const cleanedPdf = stripBinaryMetadata(pdf, { mimeType: "application/pdf" }).toString("latin1");
    expect(cleanedPdf).not.toContain("SECRET_XMP");
    expect(cleanedPdf).toContain("/Annots []");
  });

  it("enforces Option A anti-spoofing, OBO intersection, non-interactive deny, SQLite persistent receipts + plan_hash & Port 53 SSRF", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s5_"));
    try {
      const specL2 = new ToolSpec({
        name: "deploy_job",
        description: "Deploy",
        input_schema: {
          type: "object",
          properties: { tenant_id: { type: "string" }, env: { type: "string" } },
          required: ["env"],
          additionalProperties: false,
        },
        strict: false,
        permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
        mutates_workspace: true,
      });
      const pol = new PolicyAuthzCapability();

      // 1. Option A anti-spoofing blocks mismatched tenant_id
      try {
        await pol.onPermissionAndHitl(
          makeCtx("r_sp"),
          createToolExecutionRequest({
            call: createToolCall({
              call_id: "c1",
              name: "deploy_job",
              arguments: { tenant_id: "t_victim", env: "prod" },
            }),
            spec: specL2,
          }),
        );
        expect.unreachable("Expected PRINCIPAL_SPOOFING_DENIED");
      } catch (err) {
        expect(err).toBeInstanceOf(PolicyDeniedError);
        expect((err as PolicyDeniedError).error_code).toBe("PRINCIPAL_SPOOFING_DENIED");
      }

      // 2. OBO intersection strips write when agent_scopes=["read"]
      const narrowed = new Principal({
        tenant_id: "t_s5",
        user_id: "u_s5",
        scopes: ["read", "write"],
      }).intersectOnBehalfOf(["read"]);
      expect(narrowed.scopes).toEqual(["read"]);

      try {
        await pol.onPermissionAndHitl(
          makeCtx("r_obo", { metadata: { agent_scopes: ["read"] } }),
          createToolExecutionRequest({
            call: createToolCall({
              call_id: "c2",
              name: "deploy_job",
              arguments: { env: "prod" },
            }),
            spec: specL2,
          }),
        );
        expect.unreachable("Expected SCOPE_INTERSECTION_DENY");
      } catch (err) {
        expect(err).toBeInstanceOf(PolicyDeniedError);
        expect((err as PolicyDeniedError).error_code).toBe("SCOPE_INTERSECTION_DENY");
      }

      // 3. Non-interactive metadata auto-denies L2 ASK
      try {
        await pol.onPermissionAndHitl(
          makeCtx("r_ni", { metadata: { non_interactive: true } }),
          createToolExecutionRequest({
            call: createToolCall({
              call_id: "c3",
              name: "deploy_job",
              arguments: { env: "prod" },
            }),
            spec: specL2,
          }),
        );
        expect.unreachable("Expected NON_INTERACTIVE_L2_DENY");
      } catch (err) {
        expect(err).toBeInstanceOf(PolicyDeniedError);
        expect((err as PolicyDeniedError).error_code).toBe("NON_INTERACTIVE_L2_DENY");
      }

      // 4. SQLite persistent DualAuthorityReceiptVerifier blocks cross-restart replay & verifies plan_hash
      const dbPath = path.join(tmpDir, "receipts.db");
      const env = DeterministicEnv.deterministic({ namespace: "mf_rcpt" });
      const apKp = generateEd25519KeyPair();
      const agKp = generateEd25519KeyPair();
      const reg = new PinnedKeyRegistry();
      reg.registerApproverKey("ap1", apKp.publicKey);
      reg.registerAgentKey("ag1", agKp.publicKey);

      const digest = sha256Hex({ tool_name: "deploy_job", arguments: { env: "prod" } });
      const apR = signReceipt({
        privateKey: apKp.privateKey,
        receiptType: "human.approval.v1",
        receiptId: "hr1",
        keyId: "ap1",
        policyVersion: "1.0",
        actionDigest: digest,
        idempotencyKey: "ik_persist_1",
        issuedAtUtc: env.clock.nowUtc(),
        planHash: "ph_ok",
        tenantId: "tenant_a",
      });
      const agR = signReceipt({
        privateKey: agKp.privateKey,
        receiptType: "agent.action.v1",
        receiptId: "ar1",
        keyId: "ag1",
        policyVersion: "1.0",
        actionDigest: digest,
        idempotencyKey: "ik_persist_1",
        issuedAtUtc: env.clock.nowUtc(),
        parentApprovalRef: "hr1",
        planHash: "ph_ok",
        tenantId: "tenant_a",
      });

      const v1 = new DualAuthorityReceiptVerifier({
        registry: reg,
        clock: env.clock,
        sqlitePath: dbPath,
      });
      try {
        expect(() =>
          v1.verifyAndConsumePair({
            approvalReceipt: apR,
            actionReceipt: agR,
            toolName: "deploy_job",
            arguments: { env: "prod" },
            expectedPlanHash: "ph_tampered",
            expectedTenantId: "tenant_a",
          }),
        ).toThrow(ReceiptVerificationError);

        v1.verifyAndConsumePair({
          approvalReceipt: apR,
          actionReceipt: agR,
          toolName: "deploy_job",
          arguments: { env: "prod" },
          expectedPlanHash: "ph_ok",
          expectedTenantId: "tenant_a",
        });
      } finally {
        v1.close();
      }

      // Restart verifier on same SQLite DB -> replay MUST still be blocked
      const v2 = new DualAuthorityReceiptVerifier({
        registry: reg,
        clock: env.clock,
        sqlitePath: dbPath,
      });
      try {
        try {
          v2.verifyAndConsumePair({
            approvalReceipt: apR,
            actionReceipt: agR,
            toolName: "deploy_job",
            arguments: { env: "prod" },
            expectedPlanHash: "ph_ok",
            expectedTenantId: "tenant_a",
          });
          expect.unreachable("Expected RECEIPT_REPLAY");
        } catch (err) {
          expect(err).toBeInstanceOf(ReceiptVerificationError);
          expect((err as ReceiptVerificationError).error_code).toBe("RECEIPT_REPLAY");
        }
      } finally {
        v2.close();
      }

      // 5. Unified SSRF guard blocks Port 53, DoH, obfuscated numeric IPv4 & inline creds
      const ssrf = new DnsPinningSsrfGuard({ resolver: () => ["93.184.216.34"] });
      for (const badUrl of [
        "https://api.example.com:53/q",
        "https://dns.google/resolve",
        "https://2130706433/admin",
        "https://user:pass@api.example.com/",
      ]) {
        expect(() => ssrf.validateAndPin(badUrl)).toThrow(PolicyDeniedError);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
