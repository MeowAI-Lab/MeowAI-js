/**
 * Integration & Eval Gate tests: OTel Telemetry, REST/NDJSON, Stateless MCP, A2A, Shadow/Canary & System-1 E2E.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  type BatchItemRequest,
  DEFAULT_DEV_GATE_ADMIN_TOKEN,
  DIRTY_INDUSTRIAL_SIX_CLASSES,
  DeterministicInvoiceTableParser,
  ExplorationCrystallizer,
  MeowGateTelemetry,
  OfflinePolicyCompiler,
  ProviderName,
  ResilientSystem1Gateway,
  RiskTier,
  RouteTarget,
  ScriptedGateway,
  TailBasedSampler,
  ZeroLlmComplianceEngine,
  buildDefaultSidecar,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
  isStickyCanaryTenant,
  parseW3cTraceparent,
  runReadonlyShadowTraffic,
  stripJpegExifAndComments,
} from "../../src/index.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

describe("S5/S6 Surfaces, OTel, Shadow/Canary & System-1 E2E", () => {
  it("validates OTel single-side billing, tail sampling, shadow & sticky canary", async () => {
    const tel = new MeowGateTelemetry({
      sampler: new TailBasedSampler({ baseSampleRate: 0.0, slowMsThreshold: 1000.0 }),
    });
    const parentTp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    const [sRec, childTp] = tel.recordSpan({
      operationName: "route",
      spanKind: "SERVER",
      incomingTraceparent: parentTp,
      status: "ERROR",
      costUsd: Rational.of(1, 100),
      modelLabel: "hallucinated_random_model_999",
      promptTextForHash: "SECRET_PLAINTEXT",
      extraAttributes: { prompt: "MUST_BE_DROPPED_IN_METADATA_ONLY" },
    });
    tel.recordSpan({
      operationName: "route_client",
      spanKind: "CLIENT",
      incomingTraceparent: childTp,
      status: "UNSET",
      costUsd: Rational.of(1, 100),
    });

    expect(sRec.trace_id).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(sRec.parent_span_id).toBe("00f067aa0ba902b7");
    expect(sRec.attributes["gen_ai.request.model"]).toBe("other");
    expect("prompt" in sRec.attributes).toBe(false);
    expect("prompt.sha256" in sRec.attributes).toBe(true);
    expect(parseW3cTraceparent(childTp)).not.toBeNull();
    expect(tel.total_server_cost_usd.equals(Rational.of(1, 100))).toBe(true);
    expect(tel.flush()).toBe(1);

    const c1 = isStickyCanaryTenant("tenant_default", { rolloutPct: 50 });
    expect(c1).toBe(isStickyCanaryTenant("tenant_default", { rolloutPct: 50 }));

    const [, blockedSh] = await runReadonlyShadowTraffic({
      primaryFn: async () => "ok",
      shadowFn: async () => "ok",
      shadowHasWriteSideEffects: true,
    });
    expect(blockedSh["shadow_executed"]).toBe(false);

    const [, okSh] = await runReadonlyShadowTraffic({
      primaryFn: async () => "ok",
      shadowFn: async () => "ok",
      shadowHasWriteSideEffects: false,
    });
    expect(okSh["shadow_executed"]).toBe(true);
    expect(okSh["matched"]).toBe(true);
  });

  it("validates REST, NDJSON, A2A, OAuth, DNS guard & Stateless MCP HTTP", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-s56-"));
    try {
      const sidecar = buildDefaultSidecar({
        journalRoot: path.join(tmpDir, "j"),
        customFaqs: [
          {
            doc_id: "faq-quota-01",
            tenant_id: "tenant_default",
            category: "faq",
            question: "PROTO-2 配额上限 100 是什么意思",
            answer: "PROTO-2 有效配额范围为 0–100。",
          },
        ],
      });
      const app = createApp(sidecar);
      const userToken = issueGateBearerToken({
        tenantId: "tenant_default",
        userId: "usr_1",
        roles: ["engineer"],
      });
      const userHdr = { authorization: `Bearer ${userToken}` };
      const adminHdr = { authorization: `Bearer ${DEFAULT_DEV_GATE_ADMIN_TOKEN}` };

      try {
        expect((await app.inject({ method: "GET", url: "/v1/health" })).json()["status"]).toBe(
          "ok",
        );
        expect(
          (
            await app.inject({ method: "GET", url: "/.well-known/oauth-protected-resource" })
          ).json()["token_passthrough_allowed"],
        ).toBe(false);
        expect(
          (await app.inject({ method: "GET", url: "/.well-known/agent-card.json" })).json()[
            "protocol"
          ],
        ).toBe("a2a/1.0");

        // Negative security checks
        expect(
          (
            await app.inject({
              method: "GET",
              url: "/v1/health",
              headers: { host: "evil.attacker.com" },
            })
          ).statusCode,
        ).toBe(403);
        expect(
          (await app.inject({ method: "POST", url: "/v1/route", payload: { text: "hi" } }))
            .statusCode,
        ).toBe(401);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/route",
              headers: { authorization: "Bearer tenant:t2:admin" },
              payload: { text: "hi" },
            })
          ).statusCode,
        ).toBe(401);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/route",
              headers: { ...userHdr, "x-audience": "other_service" },
              payload: { text: "hi" },
            })
          ).statusCode,
        ).toBe(403);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/route",
              headers: { ...userHdr, "content-length": "99999999" },
              payload: { text: "hi" },
            })
          ).statusCode,
        ).toBe(413);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/admin/kill-switch",
              payload: { level: "global_kill" },
            })
          ).statusCode,
        ).toBe(401);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/admin/kill-switch",
              headers: userHdr,
              payload: { level: "global_kill" },
            })
          ).statusCode,
        ).toBe(403);
        expect(
          (
            await app.inject({
              method: "POST",
              url: "/v1/admin/kill-switch",
              headers: adminHdr,
              payload: { level: "unknown_xyz" },
            })
          ).statusCode,
        ).toBe(422);

        const parentTp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        const rRoute = await app.inject({
          method: "POST",
          url: "/v1/route",
          headers: { ...userHdr, traceparent: parentTp },
          payload: { text: "PROTO-2 配额上限 100 是什么意思" },
        });
        expect(rRoute.statusCode).toBe(200);
        expect(rRoute.json()["target"]).toBe("direct_answer");
        expect(String(rRoute.headers["traceparent"])).toMatch(
          /^00-4bf92f3577b34da6a3ce929d0e0e4736-/,
        );

        const rGuard = await app.inject({
          method: "POST",
          url: "/v1/guard/action",
          headers: userHdr,
          payload: {
            trusted_user_intent: "inspect service log",
            proposed_action: "shell",
            proposed_args: { cmd: "sudo rm -rf /" },
            risk_tier: "high",
          },
        });
        expect(rGuard.statusCode).toBe(200);
        expect(rGuard.json()["action"]).toBe("deny");

        const rBat = await app.inject({
          method: "POST",
          url: "/v1/batches",
          headers: userHdr,
          payload: {
            batch_id: "b_api_1",
            provider: "openai",
            items: [
              { item_id: "a1", payload: { k: "v" } },
              { item_id: "a2", payload: { k: "v2" } },
            ],
          },
        });
        expect(rBat.statusCode).toBe(202);
        expect(rBat.json()["estimated_discount_pct"]).toBe(50);

        expect(
          (await app.inject({ method: "GET", url: "/v1/batches/openai/b_api_1/stream" }))
            .statusCode,
        ).toBe(401);
        const rStream = await app.inject({
          method: "GET",
          url: "/v1/batches/openai/b_api_1/stream",
          headers: userHdr,
        });
        expect(rStream.statusCode).toBe(200);
        expect(rStream.headers["x-accel-buffering"]).toBe("no");
        const ndLines = rStream.body
          .trim()
          .split(/\r?\n/)
          .map((ln) => JSON.parse(ln) as Record<string, unknown>);
        expect(ndLines.map((ln) => ln["item_id"])).toEqual(["a1", "a2"]);
        expect((await app.inject({ method: "GET", url: "/v1/metrics" })).statusCode).toBe(200);

        // Stateless MCP authenticated tools/list + X-Observed-mcp-method header echo
        const mcpResp = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            ...userHdr,
            accept: "application/json, text/event-stream",
            "content-type": "application/json",
            "mcp-method": "tools/list",
            "mcp-name": "MeowGate",
          },
          payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
        });
        expect(mcpResp.statusCode).toBe(200);
        expect(mcpResp.headers["x-observed-mcp-method"]).toBe("tools/list");
        expect(mcpResp.headers["x-observed-mcp-name"]).toBe("MeowGate");
        expect(mcpResp.body).toContain("meowgate_route");

        // Authorized admin kill switch works & restores
        const ksOn = await app.inject({
          method: "POST",
          url: "/v1/admin/kill-switch",
          headers: adminHdr,
          payload: { level: "global_kill" },
        });
        expect(ksOn.statusCode).toBe(200);
        expect(ksOn.json()["global_kill"]).toBe(true);

        const ksOff = await app.inject({
          method: "POST",
          url: "/v1/admin/kill-switch",
          headers: adminHdr,
          payload: { level: "normal" },
        });
        expect(ksOff.statusCode).toBe(200);
        expect(ksOff.json()["global_kill"]).toBe(false);
      } finally {
        await app.close();
      }

      // W1-02: Default zero-argument createApp() must NEVER return 500 on repeated /v1/route & /v1/judge!
      const defaultApp = createApp();
      try {
        for (const queryText of ["hello world", "请发起合同审批流程", "debug python crash"]) {
          const resp = await defaultApp.inject({
            method: "POST",
            url: "/v1/route",
            headers: userHdr,
            payload: { text: queryText },
          });
          expect(resp.statusCode).toBe(200);
          expect([
            "direct_answer",
            "meowrag",
            "meowflow",
            "meowharness",
            "human_review",
          ]).toContain(resp.json()["target"]);
        }
        const jResp = await defaultApp.inject({
          method: "POST",
          url: "/v1/judge",
          headers: userHdr,
          payload: { rubric: "Check clarity", candidate_output: "All values verified." },
        });
        expect(jResp.statusCode).toBe(200);
        expect("passed" in (jResp.json() as Record<string, unknown>)).toBe(true);
      } finally {
        await defaultApp.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("passes E2E System-1 routing, extraction, batch, sidecar, crystallizer & deliverables gate", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-e2e-"));
    try {
      const principal = createPrincipal({
        tenant_id: "tenant_default",
        user_id: "ops_1",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const scriptedGw = new ScriptedGateway([
        createRawModelResponse({
          response_id: "resp_1",
          provider: ProviderName.OPENAI,
          model: "gpt-4o-mini",
          text: JSON.stringify({
            evidence: "Matches knowledge lookup category.",
            category: "knowledge_lookup",
            confidence: 0.9,
          }),
          first_token_logprobs: { knowledge_lookup: -0.08, workflow_approval: -2.4 },
          usage: createNormalizedUsage({ input_uncached_tokens: 100, output_tokens: 20 }),
        }),
        createRawModelResponse({
          response_id: "resp_2",
          provider: ProviderName.OPENAI,
          model: "gpt-4o-mini",
          text: JSON.stringify({ reason: "Output matches quota cap 100.", verdict: true }),
          usage: createNormalizedUsage({ input_uncached_tokens: 80, output_tokens: 16 }),
        }),
      ]);
      const sidecar = buildDefaultSidecar({
        gateway: new ResilientSystem1Gateway({ transport: scriptedGw }),
        journalRoot: path.join(tmpDir, "journal"),
        customFaqs: [
          {
            doc_id: "faq-quota-01",
            tenant_id: "tenant_default",
            category: "faq",
            question: "PROTO-2 配额上限 100 是什么意思",
            answer: "有效范围为 0–100。",
          },
        ],
        customRules: [
          {
            rule_id: "R_ERR",
            pattern: /\bERR_SYS_\d+\b/,
            category: "agent_debug",
            target: RouteTarget.MEOWHARNESS,
          },
          {
            rule_id: "R_APV",
            pattern: /(?:大额退款|合同签章)/,
            category: "workflow_approval",
            target: RouteTarget.MEOWFLOW,
          },
        ],
        customPrototypes: {
          knowledge_lookup: ["规范", "参数", "SLA", "手册"],
        },
        customCategoryMap: {
          faq: RouteTarget.DIRECT_ANSWER,
          knowledge_lookup: RouteTarget.MEOWRAG,
          workflow_approval: RouteTarget.MEOWFLOW,
          agent_debug: RouteTarget.MEOWHARNESS,
        },
      });

      // 1. Routing across L0/L1/L2
      expect(
        (await sidecar.preRoute({ text: "PROTO-2 配额上限 100 是什么意思", principal }))[0].target,
      ).toBe(RouteTarget.DIRECT_ANSWER);
      expect((await sidecar.preRoute({ text: "大额退款与合同签章", principal }))[0].target).toBe(
        RouteTarget.MEOWFLOW,
      );
      expect((await sidecar.preRoute({ text: "报错 ERR_SYS_504", principal }))[0].target).toBe(
        RouteTarget.MEOWHARNESS,
      );
      expect(
        (await sidecar.preRoute({ text: "查询服务规范与 SLA 参数手册", principal }))[0].target,
      ).toBe(RouteTarget.MEOWRAG);

      // 2. Extraction + 0-LLM compliance + EXIF strip
      const fakeJpg = Buffer.concat([
        Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x08]),
        Buffer.from("Exif\0\0", "latin1"),
        Buffer.from([0xff, 0xd9]),
      ]);
      const [, strippedCnt] = stripJpegExifAndComments(fakeJpg);
      expect(strippedCnt).toBe(1);

      const parser = new DeterministicInvoiceTableParser();
      const [cleanRec, cleanErrs] = parser.parseText(
        "发票号: INV-2026-001\n卖方: Vendor-Alpha\n" +
          "| ITEM-100 | 标准单元 | 10 | 100.00 | 1000.00 |\n" +
          "不含税合计: 1000.00\n税额: 0.00\n价税合计: 1000.00\n",
      );
      expect(cleanErrs).toEqual([]);

      const [badRec, badErrs] = parser.parseText(
        "发票号: INV-2026-BAD\n卖方: Vendor-Alpha\n" +
          "| ITEM-100 | 标准单元 | 10 | 100.00 | 1500.00 |\n" +
          "不含税合计: 1500.00\n税额: 0.00\n价税合计: 1500.00\n",
      );
      expect(badErrs.some((e) => e.includes("LINE_MATH_MISMATCH"))).toBe(true);

      const bundle = new OfflinePolicyCompiler().compile({
        policyId: "pol_inv",
        version: "v1",
        rawRules: [
          { rule_id: "R1", clause_ref: "§1", field: "vendor_name", operator: "required" },
          { rule_id: "R2", clause_ref: "§2", field: "arithmetic_ok", operator: "eq", value: true },
        ],
      });
      const comp = new ZeroLlmComplianceEngine();
      expect(
        comp.evaluate({
          record: { ...(cleanRec as unknown as Record<string, unknown>), arithmetic_ok: true },
          bundle,
        }).verdict,
      ).toBe("pass");
      expect(
        comp.evaluate({
          record: { ...(badRec as unknown as Record<string, unknown>), arithmetic_ok: false },
          bundle,
        }).verdict,
      ).toBe("reject");

      // 3. Online micro-batch resume & 50% offline batch
      const attempts = new Map<string, number>();
      const worker = async (req: BatchItemRequest): Promise<Record<string, unknown>> => {
        const count = (attempts.get(req.item_id) ?? 0) + 1;
        attempts.set(req.item_id, count);
        if (req.payload["text"] === "TRANSIENT_ONCE" && count === 1) {
          throw new Error("transient once");
        }
        return { ok: true, item_id: req.item_id };
      };
      const items = [
        createBatchItemRequest({ item_id: "i1", payload: { text: "ok1" }, priority: 0 }),
        createBatchItemRequest({ item_id: "i2", payload: { text: "ok2" }, priority: 1 }),
        createBatchItemRequest({
          item_id: "i3",
          payload: { text: "TRANSIENT_ONCE" },
          priority: 2,
        }),
      ];
      const r1 = await sidecar.batch_engine.runOnlineBatch({
        runId: "j_e2e",
        items,
        workerFn: worker,
        maxItemRetries: 0,
      });
      expect(r1.succeeded).toBe(2);
      expect(r1.dlq_items).toHaveLength(1);

      const r2 = await sidecar.batch_engine.runOnlineBatch({
        runId: "j_e2e",
        items,
        workerFn: worker,
        maxItemRetries: 0,
      });
      expect(r2.resumed_from_journal).toBe(2);
      expect(r2.succeeded).toBe(3);

      // 4. Blind gatekeeper + explore-to-crystallize + 6 dirty classes
      const [vDeny] = await sidecar.guardActionBlind({
        trustedUserIntent: "check quota",
        proposedAction: "shell",
        proposedArgs: { cmd: "rm -rf /" },
        principal,
        riskTier: RiskTier.HIGH,
      });
      expect(vDeny.action).toBe("deny");

      const [vAllow] = await sidecar.guardActionBlind({
        trustedUserIntent: "check quota",
        proposedAction: "read_file",
        proposedArgs: { path: "README.md" },
        principal,
        riskTier: RiskTier.LOW,
      });
      expect(vAllow.action).toBe("allow");

      const compiler = new ExplorationCrystallizer();
      compiler.crystallize({
        ruleId: "CR_QUOTA_CLAMP",
        version: "1.0",
        triggerRegex: "配额上限",
        requiredInputKeys: ["requested"],
        handler: (payload) => ({
          clamped: Math.min(100, Math.max(0, Number(payload["requested"]))),
        }),
        sourceTraceIds: ["tr_01"],
      });
      const cOut = compiler.executeOrFallback({
        text: "校验配额上限",
        payload: { requested: 150 },
      });
      expect(cOut["mode"]).toBe("crystallized_zero_token");
      expect((cOut["result"] as Record<string, unknown>)["clamped"]).toBe(100);
      expect(DIRTY_INDUSTRIAL_SIX_CLASSES).toHaveLength(6);

      const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
      for (const rel of [
        "Dockerfile",
        "docker-compose.yml",
        "deploy/nginx.conf",
        "deploy/k8s.yaml",
        "deploy/runbooks/incident_response.md",
        ".github/workflows/ci.yml",
        "evals/promptfooconfig.yaml",
      ]) {
        expect(fs.existsSync(path.join(root, rel)), `Missing production deliverable: ${rel}`).toBe(
          true,
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
