/**
 * D4 integration contract tests: MeowGate Pre-Router <-> Standalone MeowWiki `/v1/wiki/probe`.
 */

import { describe, expect, it } from "vitest";

import {
  type Principal,
  RemoteMeowWikiProbeAdapter,
  RouteTarget,
  SevenStagePreRouter,
  createPrincipal,
} from "../../src/index.js";

describe("MeowGate <-> MeowWiki 0-LLM probe adapter", () => {
  it("handles strong-signal 0-LLM shortcut, concept route & graceful fallback on outage", async () => {
    const principal = createPrincipal({
      tenant_id: "tenant_default",
      user_id: "support_01",
      roles: ["support"],
    });

    // 1. Strong-signal hit (top>=0.85, gap>=0.15, cov>=0.80) -> 0-LLM DIRECT_ANSWER!
    const strongProbe = async (_p: Principal, _q: string): Promise<Record<string, unknown>> => ({
      shortcut_eligible: true,
      top_score: 0.94,
      score_gap: 0.32,
      coverage: 0.91,
      top_slug: "entities/err-sys-402",
      top_title: "ERR-SYS-402 排查卡",
      top_snippet: "核对 PROTO-2 链路配置与超时阈值，排查连接中断。",
      version: 4,
    });

    const routerStrong = new SevenStagePreRouter({
      wikiProbeAdapter: new RemoteMeowWikiProbeAdapter({ probeFn: strongProbe }),
    });
    const decision = await routerStrong.route({ text: "ERR-SYS-402 怎么排查？", principal });
    expect(decision.target).toBe(RouteTarget.DIRECT_ANSWER);
    expect(decision.stage_resolved).toBe("L1_meowwiki_0llm_probe");
    expect(decision.direct_payload).not.toBeNull();
    expect(decision.direct_payload?.["slug"]).toBe("entities/err-sys-402");
    expect(routerStrong.metrics.zero_llm_hits).toBe(1);

    // 2. Concept-level hit (not shortcut-eligible, score >= 0.55) -> RouteTarget.MEOWWIKI!
    const conceptProbe = async (_p: Principal, _q: string): Promise<Record<string, unknown>> => ({
      shortcut_eligible: false,
      top_score: 0.68,
      score_gap: 0.08,
      coverage: 0.6,
      top_slug: "concepts/proto2-architecture",
      top_title: "PROTO-2 架构总览",
      top_snippet: "系统级架构概述与协议选型对比...",
      version: 2,
    });

    const routerConcept = new SevenStagePreRouter({
      wikiProbeAdapter: new RemoteMeowWikiProbeAdapter({ probeFn: conceptProbe }),
    });
    const conceptDec = await routerConcept.route({
      text: "对比 PROTO-2 与 gRPC 架构差异",
      principal,
    });
    expect(conceptDec.target).toBe(RouteTarget.MEOWWIKI);
    expect(conceptDec.stage_resolved).toBe("L1b_meowwiki_concept_route");
    expect(routerConcept.metrics.zero_llm_hits).toBe(1);

    // 3. External MeowWiki outage -> graceful skip (`degraded_calls == 1`) & fallthrough to prototype router!
    const unreachableProbe = async (_p: Principal, _q: string): Promise<Record<string, unknown>> => {
      throw new Error("MeowWiki :8020 unreachable");
    };

    const degradedAdapter = new RemoteMeowWikiProbeAdapter({ probeFn: unreachableProbe });
    const routerFallback = new SevenStagePreRouter({
      wikiProbeAdapter: degradedAdapter,
      prototypeLexicon: { rma_workflow: ["退换货", "审批", "RMA", "工单"] },
      categoryToTarget: { rma_workflow: RouteTarget.MEOWFLOW },
    });
    const fallbackDec = await routerFallback.route({
      text: "请帮我走 RMA 退换货 工单 审批",
      principal,
    });
    expect(degradedAdapter.degraded_calls).toBe(1);
    expect(fallbackDec.target).toBe(RouteTarget.MEOWFLOW);
    expect(fallbackDec.stage_resolved).toBe("L2_prototype_router");
  });
});
