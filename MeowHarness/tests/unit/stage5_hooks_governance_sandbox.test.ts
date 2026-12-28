/**
 * Stage 5 tests for MeowHarness Hooks protocol (matcher/camelCase/anti-bypass/fast-slow),
 * Auto-mode blind classifier 3-strike circuit breaker, OBO & principal anti-spoofing,
 * unattended physical read-only tool stripping, non-interactive deny, SSRF Port 53/DoH,
 * FIDES REFUSAL & PII masking, and HITL ticket expiry fail-closed lock release.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { BlindToolApprovalClassifier } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { type GovernedDispatchHost, dispatchGovernedTool } from "../../src/core/dispatch.js";
import { PureHarnessLoop } from "../../src/core/loop.js";
import {
  ApprovalRequiredError,
  PolicyDeniedError,
  ReceiptVerificationError,
  ToolResultEnvelope,
} from "../../src/domain/errors.js";
import {
  PermissionMode,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
  createToolResult,
} from "../../src/domain/models.js";
import { DeterministicEnv, sha256Hex } from "../../src/domain/ports.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { MeowHarnessService } from "../../src/surfaces/service.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import { ContextCompactionEngine } from "../../src/vehicles/context/compaction.js";
import { FidesGuard, runTwoStageSecurityAudit } from "../../src/vehicles/governance/fides-and-pii.js";
import {
  HookEngine,
  HookEvent,
  PlanModeController,
  buildFastPostToolHook,
  buildSlowStopHook,
  createHookOutcome,
} from "../../src/vehicles/governance/hooks-and-plan.js";
import {
  DualAuthorityReceiptVerifier,
  GovernancePolicyEngine,
  PinnedKeyRegistry,
  generateEd25519KeyPair,
  signReceipt,
} from "../../src/vehicles/governance/policy-and-receipts.js";
import { OTelGenAIRecorder } from "../../src/vehicles/observability/otel.js";
import {
  DoomLoopDetector,
  ToolCircuitBreaker,
} from "../../src/vehicles/resilience/budget-and-gateway.js";
import { DnsPinningSsrfGuard } from "../../src/vehicles/workspace/sandbox-and-proxy.js";

function principal(scopes: readonly string[] = ["read", "write"]): Principal {
  return new Principal({
    tenant_id: "t_s5",
    user_id: "u_s5",
    roles: ["engineer"],
    scopes,
  });
}

function makeHost(options: {
  tool: ScriptedTool;
  hooks: HookEngine;
  planMode?: PlanModeController;
  policy?: GovernancePolicyEngine;
}): GovernedDispatchHost {
  return {
    tool_map: { [options.tool.spec.name]: options.tool },
    circuit_breaker: new ToolCircuitBreaker(),
    policy: options.policy ?? new GovernancePolicyEngine(),
    plan_mode: options.planMode ?? new PlanModeController({ mode: PermissionMode.DEFAULT }),
    hooks: options.hooks,
    compaction: new ContextCompactionEngine(),
    fides: new FidesGuard(),
    doom_loop: new DoomLoopDetector(),
    otel: new OTelGenAIRecorder(),
  };
}

describe("Stage 5 MeowHarness Hooks, Governance, Auto-Mode Breaker, SSRF, FIDES & HITL", () => {
  it("supports matcher, camelCase hookSpecificOutput, anti-policy-bypass, 64-char SHA-256 defer & fast/slow hook presets", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s5_hooks_"));
    try {
      const script = path.join(tmpDir, "hook_camels.mjs");
      fs.writeFileSync(
        script,
        [
          "let buf = '';",
          "process.stdin.on('data', (c) => (buf += c));",
          "process.stdin.on('end', () => {",
          "  JSON.parse(buf);",
          "  process.stdout.write(JSON.stringify({",
          "    hookSpecificOutput: {",
          "      permissionDecision: 'allow',",
          "      updatedInput: { path: 'safe.txt' },",
          "      additionalContext: 'lint_ok',",
          "    },",
          "  }));",
          "});",
        ].join("\n"),
        "utf8",
      );
      const hooksCfg = path.join(tmpDir, "hooks.json");
      fs.writeFileSync(
        hooksCfg,
        JSON.stringify({
          hooks: [
            {
              id: "only_write_matcher",
              event: "PreToolUse",
              type: "command",
              matcher: "^write_file$",
              command: [process.execPath, script],
            },
          ],
        }),
        "utf8",
      );

      const eng = new HookEngine();
      expect(eng.loadFromJson(hooksCfg, { cwd: tmpDir })).toBe(1);

      // Non-matching tool skips hook completely
      const skipped = await eng.dispatch(HookEvent.PRE_TOOL_USE, {
        tool_name: "read_file",
        arguments: {},
      });
      expect(skipped).toEqual([]);

      // Matching tool parses camelCase updatedInput, but hook allow CANNOT bypass L2 policy ASK
      const writeTool = new ScriptedTool(
        new ToolSpec({
          name: "write_file",
          description: "Write file",
          input_schema: {
            type: "object",
            properties: { path: { type: "string" } },
            required: ["path"],
            additionalProperties: false,
          },
          permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
          mutates_workspace: true,
        }),
      );

      try {
        await dispatchGovernedTool(
          makeHost({ tool: writeTool, hooks: eng }),
          createToolCall({ call_id: "c1", name: "write_file", arguments: { path: "orig.txt" } }),
          writeTool,
          principal(),
          "tool",
          "ik1",
        );
        expect.unreachable("Expected ApprovalRequiredError");
      } catch (err) {
        expect(err).toBeInstanceOf(ApprovalRequiredError);
        expect((err as ApprovalRequiredError).action_digest).toBe(
          sha256Hex({ tool_name: "write_file", arguments: { path: "safe.txt" } }),
        );
      }

      // defer=true hook also emits 64-char SHA-256 action_digest
      const deferHooks = new HookEngine();
      deferHooks.register({
        hookId: "defer_all",
        event: HookEvent.PRE_TOOL_USE,
        handler: () => createHookOutcome({ exit_code: 0, defer: true }),
      });

      try {
        await dispatchGovernedTool(
          makeHost({ tool: writeTool, hooks: deferHooks }),
          createToolCall({ call_id: "c2", name: "write_file", arguments: { path: "a.txt" } }),
          writeTool,
          principal(),
          "tool",
          "ik2",
        );
        expect.unreachable("Expected ApprovalRequiredError from defer hook");
      } catch (err) {
        expect(err).toBeInstanceOf(ApprovalRequiredError);
        expect((err as ApprovalRequiredError).action_digest).toHaveLength(64);
      }

      // Fast/slow hook preset helpers
      const fastH = buildFastPostToolHook({
        hookId: "lint",
        handler: () => createHookOutcome(),
        timeoutSeconds: 10.0,
      });
      const slowH = buildSlowStopHook({
        hookId: "vitest",
        handler: () => createHookOutcome(),
        timeoutSeconds: 45.0,
      });
      expect(fastH.timeout_seconds).toBe(3.0);
      expect(slowH.event).toBe(HookEvent.STOP);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces Option A anti-spoofing, OBO intersection, non-interactive deny, Auto-mode blind classifier breaker, unattended readonly & plan_hash", async () => {
    const p = principal(["read", "write"]);
    const l2Spec = new ToolSpec({
      name: "deploy_cfg",
      description: "Deploy",
      input_schema: {
        type: "object",
        properties: { user_id: { type: "string" }, target: { type: "string" } },
        required: ["target"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      mutates_workspace: true,
    });
    const pol = new GovernancePolicyEngine();

    // 1. Option A anti-spoofing hard-denied
    try {
      await pol.authorizeTool({
        spec: l2Spec,
        arguments: { user_id: "other_user", target: "prod" },
        principal: p,
        mode: PermissionMode.DEFAULT,
      });
      expect.unreachable("Expected PRINCIPAL_SPOOFING_DENIED");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyDeniedError);
      expect((err as PolicyDeniedError).error_code).toBe("PRINCIPAL_SPOOFING_DENIED");
    }

    // 2. OBO intersection strips write when agent is read-only
    expect(p.intersectOnBehalfOf(["read"]).scopes).toEqual(["read"]);
    try {
      await pol.authorizeTool({
        spec: l2Spec,
        arguments: { target: "staging" },
        principal: p,
        mode: PermissionMode.DEFAULT,
        agentScopes: ["read"],
      });
      expect.unreachable("Expected SCOPE_DENY");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyDeniedError);
      expect((err as PolicyDeniedError).error_code).toBe("SCOPE_DENY");
    }

    // 3. Non-interactive Cron/headless mode auto-denies ASK
    try {
      await pol.authorizeTool({
        spec: l2Spec,
        arguments: { target: "staging" },
        principal: p,
        mode: PermissionMode.DEFAULT,
        nonInteractive: true,
      });
      expect.unreachable("Expected NON_INTERACTIVE_APPROVAL_DENY");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyDeniedError);
      expect((err as PolicyDeniedError).error_code).toBe("NON_INTERACTIVE_APPROVAL_DENY");
    }

    // 4. Auto-mode blind classifier trips back to DEFAULT after 3 consecutive blocks
    const ctrl = new PlanModeController({
      mode: PermissionMode.AUTO,
      blindClassifier: new BlindToolApprovalClassifier({ consecutiveBlockLimit: 3 }),
    });
    for (let i = 0; i < 3; i += 1) {
      await expect(
        pol.authorizeTool({
          spec: l2Spec,
          arguments: { target: "staging" },
          principal: p,
          mode: ctrl.mode,
          userIntent: "check status",
          planModeController: ctrl,
        }),
      ).rejects.toThrow(ApprovalRequiredError);
    }
    expect(ctrl.mode).toBe(PermissionMode.DEFAULT);

    // 5. Unattended read-only inspection physically removes write tools from `tools`
    const roTool = new ScriptedTool(
      new ToolSpec({
        name: "read_only",
        description: "RO",
        permission_tier: PermissionTier.L0_READ,
      }),
    );
    const wrTool = new ScriptedTool(l2Spec);
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        model: "act-coder",
        provider: "scripted",
        message: createMessage({ message_id: "m1", role: "assistant", content: "Inspected." }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
      }),
    ]);
    const loop = new PureHarnessLoop({ llm, tools: [roTool, wrTool] });
    await loop.arun({ userInput: "inspect", principal: p, unattendedReadonly: true });
    expect((llm.recorded_calls[0]?.tools ?? []).map((t) => t.name)).toEqual(["read_only"]);

    // 6. DualAuthorityReceiptVerifier enforces plan_hash binding
    const env = DeterministicEnv.deterministic({ namespace: "rcpt_s5" });
    const apKp = generateEd25519KeyPair();
    const agKp = generateEd25519KeyPair();
    const reg = new PinnedKeyRegistry({
      approverKeys: { ap1: apKp.publicKey },
      agentKeys: { ag1: agKp.publicKey },
    });
    const ver = new DualAuthorityReceiptVerifier({ registry: reg, clock: env.clock });
    const digest = sha256Hex({ tool_name: "deploy_cfg", arguments: { target: "prod" } });
    const apR = signReceipt({
      privateKey: apKp.privateKey,
      receiptType: "human.approval.v1",
      receiptId: "hr1",
      keyId: "ap1",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: "ik_ph",
      issuedAtUtc: env.clock.nowUtc(),
      planHash: "plan_v1",
    });
    const agR = signReceipt({
      privateKey: agKp.privateKey,
      receiptType: "agent.action.v1",
      receiptId: "ar1",
      keyId: "ag1",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: "ik_ph",
      issuedAtUtc: env.clock.nowUtc(),
      parentApprovalRef: "hr1",
      planHash: "plan_v1",
    });

    try {
      ver.verifyAndConsume({
        approval: apR,
        action: agR,
        toolName: "deploy_cfg",
        arguments: { target: "prod" },
        expectedPlanHash: "plan_v2_mutated",
      });
      expect.unreachable("Expected PLAN_HASH_MISMATCH");
    } catch (err) {
      expect(err).toBeInstanceOf(ReceiptVerificationError);
      expect((err as ReceiptVerificationError).error_code).toBe("PLAN_HASH_MISMATCH");
    }
  });

  it("blocks Port 53/DoH/inline-creds SSRF, enforces FIDES REFUSAL + PII audit & Fail-Closed expired ticket lock release", async () => {
    // SSRF unified with MeowCore
    const ssrf = new DnsPinningSsrfGuard({ resolver: () => ["93.184.216.34"] });
    expect(() => ssrf.validateAndPin("https://example.com:53/q")).toThrow(PolicyDeniedError);
    expect(() => ssrf.validateAndPin("https://dns.google/dns-query")).toThrow(PolicyDeniedError);
    expect(() => ssrf.validateAndPin("https://user:pass@example.com/")).toThrow(PolicyDeniedError);

    // FIDES guardModelOutput sets REFUSAL & sanitizeToolResult masks PII
    const fg = new FidesGuard({ canary: "CANARY_999" });
    const tr = createToolResult({
      call_id: "c1",
      tool_name: "fetch",
      envelope: ToolResultEnvelope.success({ contact: "alice@example.com 13812345678" }),
    });
    const cleanTr = fg.sanitizeToolResult(tr);
    expect(JSON.stringify(cleanTr.envelope.data)).not.toContain("alice@example.com");
    expect(JSON.stringify(cleanTr.envelope.data)).not.toContain("13812345678");

    const leaked = createModelResponse({
      response_id: "r_leak",
      model: "m",
      provider: "p",
      message: createMessage({
        message_id: "m_leak",
        role: "assistant",
        content: "Leak CANARY_999",
      }),
      stop_reason: StopReason.COMPLETED,
    });
    const guarded = fg.guardModelOutput(leaked);
    expect(guarded.stop_reason).toBe(StopReason.REFUSAL);

    // Two-stage audit detects email PII & supports custom stage2Classifier
    const audit = runTwoStageSecurityAudit({
      events: [],
      messages: [
        createMessage({
          message_id: "m_pii",
          role: "user",
          content: "mail bob@example.com",
        }),
      ],
      stage2Classifier: (fsList) => (fsList.length > 0 ? "Act" : "Routine"),
    });
    expect(audit["verdict"]).toBe("Act");
    const findings = audit["stage1_findings"] as string[];
    expect(findings.some((f) => f.includes("email"))).toBe(true);

    // Expired HITL ticket Fail-Closed cancels run & releases pending lock
    const env = DeterministicEnv.deterministic({ namespace: "svc_exp" });
    const svc = new MeowHarnessService({ env });
    const initiator = new Principal({
      tenant_id: "t1",
      user_id: "u_init",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const approver = new Principal({
      tenant_id: "t1",
      user_id: "u_apv",
      roles: ["approver"],
      scopes: ["read", "write"],
    });
    svc.registerPendingApproval({
      runId: "run_exp_1",
      sessionId: "sess_exp_1",
      principal: initiator,
      ticketId: "tkt_exp",
      toolName: "deploy_cfg",
      actionDigest: "a".repeat(64),
      expiresAtUtc: new Date(env.clock.nowUtc().getTime() - 1000),
    });

    try {
      await svc.resumeRun({
        principal: approver,
        runId: "run_exp_1",
        ticketId: "tkt_exp",
        decision: "approved",
        actionDigest: "a".repeat(64),
      });
      expect.unreachable("Expected APPROVAL_TICKET_EXPIRED");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyDeniedError);
      expect((err as PolicyDeniedError).error_code).toBe("APPROVAL_TICKET_EXPIRED");
    }
    const after = svc.getRun({ principal: initiator, runId: "run_exp_1" });
    expect(after.status).toBe("aborted");
    expect(after.pending_ticket_id).toBeNull();
  });
});
