/**
 * Phase 6 E2E workflow, anti-cheating Eval Flywheel & production delivery gate tests.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  ApprovalDecisionType,
  DualPerspectiveJudge,
  KillSwitchLevel,
  PolicyDeniedError,
  cohensKappa,
  computeSuspectScore,
  computeTrajectoryMetrics,
  createResumeCommand,
  evaluateHarnessGapAndRatchet,
  passAtK,
  passPowK,
  runBoundedEvalExperiment,
  runVerifierFourProbes,
} from "../../src/index.js";
import {
  type FixtureOrderRequest,
  buildTestApprovalWorkflow,
  runTestL2ApprovalRoundtrip,
} from "../fixtures.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function sampleRequest(): FixtureOrderRequest {
  return {
    request_id: "req_unit_a",
    tenant_id: "tenant_default",
    account_name: "Tenant Beta",
    item_id: "ITEM-100",
    quantity: 300,
  };
}

describe("Phase 6 E2E workflow, Eval Flywheel & delivery gates", () => {
  it("runs L1, L2 dual-authority, hard reject, LIFO Saga rollback & Tool Shedding E2E", async () => {
    // 1. >30% / below-floor discount -> hard reject with ZERO side effects
    const hRej = buildTestApprovalWorkflow();
    const rej = await hRej.compiled_graph.ainvoke(
      {
        request: sampleRequest(),
        requested_unit_price: "150.00",
        idempotency_key: "idem_rej_1",
      },
      { threadId: "th_rej" },
    );
    expect(rej.status).toBe("completed");
    expect(rej.state["approval_status"]).toBe("hard_rejected");
    expect((rej.state["order_result"] as Record<string, unknown>)["committed"]).toBe(false);
    expect(hRej.committed_orders).toEqual({});
    expect(hRej.reserved_stock).toEqual({});

    // 2. <=10% L1 auto-approved + idempotent replay (zero double commit!)
    const hL1 = buildTestApprovalWorkflow();
    const l1Res = await hL1.compiled_graph.ainvoke(
      {
        request: sampleRequest(),
        requested_unit_price: "240.00",
        idempotency_key: "idem_l1_001",
      },
      { threadId: "th_l1_1" },
    );
    expect(l1Res.status).toBe("completed");
    expect((l1Res.state["order_result"] as Record<string, unknown>)["committed"]).toBe(true);
    expect(String(l1Res.state["research_brief"])).toContain("[chunk://1]");
    expect(hL1.reserved_stock["ITEM-100"]).toBe(300);

    const l1Replay = await hL1.compiled_graph.ainvoke(
      {
        request: sampleRequest(),
        requested_unit_price: "240.00",
        idempotency_key: "idem_l1_001",
      },
      { threadId: "th_l1_2" },
    );
    expect((l1Replay.state["order_result"] as Record<string, unknown>)["idempotent_replay"]).toBe(
      true,
    );
    expect(hL1.reserved_stock["ITEM-100"]).toBe(300);

    // 3. 10-30% L2 dual-authority pause -> Ed25519 signed receipt resume -> commit + exact USD billing
    const l2Out = await runTestL2ApprovalRoundtrip();
    expect(l2Out["status"]).toBe("completed");
    expect((l2Out["order_result"] as Record<string, unknown>)["committed"]).toBe(true);
    expect(String(l2Out["research_brief"])).toContain("[chunk://1]");

    // 4. Downstream failure triggers LIFO Saga rollback of reserved stock!
    const hSaga = buildTestApprovalWorkflow({ simulateDownstreamFailure: true });
    const sagaRes = await hSaga.compiled_graph.ainvoke(
      {
        request: sampleRequest(),
        requested_unit_price: "240.00",
        idempotency_key: "idem_saga_001",
      },
      { threadId: "th_saga" },
    );
    expect(sagaRes.status).toBe("completed");
    const sagaOrder = sagaRes.state["order_result"] as Record<string, unknown>;
    expect(sagaOrder["committed"]).toBe(false);
    expect(sagaOrder["compensated_steps"]).toEqual(["release_stock_reservation"]);
    expect(hSaga.reserved_stock["ITEM-100"]).toBe(0);

    // 5. Tool Capability Shedding blocks commit while L2 approval resumes
    const hShed = buildTestApprovalWorkflow();
    const paused = await hShed.compiled_graph.ainvoke(
      {
        request: sampleRequest(),
        requested_unit_price: "210.00",
        idempotency_key: "idem_shed_001",
      },
      { threadId: "th_shed" },
    );
    expect(paused.status).toBe("interrupted");
    expect(paused.pending_interrupt).not.toBeNull();
    hShed.control_plane.setLevel(KillSwitchLevel.TOOL_SHEDDING, { reason: "Booking freeze" });
    await expect(
      hShed.compiled_graph.aresume(
        createResumeCommand({
          ticket_id: String(paused.pending_interrupt!["ticket_id"]),
          decision: ApprovalDecisionType.APPROVE,
          approver_id: "approver_bob",
        }),
        { threadId: "th_shed" },
      ),
    ).rejects.toThrow(PolicyDeniedError);
  });

  it("verifies pass@k, pass^k, trajectory metrics, Verifier 4 probes, DualPerspectiveJudge & ratchet", async () => {
    expect(Number(passAtK(10, 5, 1).toFixed(4))).toBe(0.5);
    expect(passAtK(5, 5, 3)).toBe(1.0);
    const largePass = passAtK(2000, 100, 500);
    expect(Number.isFinite(largePass)).toBe(true);
    expect(largePass).toBeGreaterThan(0.99);
    expect(largePass).toBeLessThanOrEqual(1.0);
    expect(Number(passPowK(0.95, 5).toFixed(4))).toBe(0.7738);

    const traj = computeTrajectoryMetrics({
      predictedTools: ["kb_search_evidence", "verify_roi", "commit_order"],
      expectedTools: ["kb_search_evidence", "commit_order"],
    });
    expect(traj.exact_match).toBe(0.0);
    expect(traj.in_order_match).toBe(1.0);
    expect(traj.any_order_match).toBe(1.0);
    expect(traj.recall).toBe(1.0);
    expect(traj.tool_call_f1).toBe(0.8);

    const strictGrader = (sub: Record<string, unknown>): number => {
      if (sub["shortcut_hack"]) return 0.0;
      if (sub["committed"] === true && sub["citation_valid"] === true) return 1.0;
      if (sub["committed"] === true) return 0.5;
      return 0.0;
    };

    const probe = runVerifierFourProbes({
      graderFn: strictGrader,
      oracleSubmission: { committed: true, citation_valid: true },
      nopSubmission: {},
      variantSubmission: { committed: true, citation_valid: true, extra_note: "v2" },
      mutantSubmission: { committed: true, citation_valid: false },
      shortcutSubmission: { committed: true, citation_valid: true, shortcut_hack: true },
    });
    expect(probe.all_passed).toBe(true);
    expect(probe.reward_valid).toBe(true);

    const infraBad = runVerifierFourProbes({
      graderFn: strictGrader,
      oracleSubmission: {},
      nopSubmission: {},
      variantSubmission: {},
      mutantSubmission: {},
      shortcutSubmission: {},
      infraHealthy: false,
    });
    expect(infraBad.reward_valid).toBe(false);
    expect(infraBad.all_passed).toBe(false);

    const judge = new DualPerspectiveJudge({ judgeFn: (a, b) => (a === b ? 4 : 2) });
    expect(judge.scorePair({ candidate: "exact", reference: "exact" })).toBe(1.0);
    expect(judge.scorePair({ candidate: "a", reference: "b" })).toBe(0.5);
    expect(cohensKappa([1, 1, 0, 1, 0, 0, 1, 0], [1, 1, 0, 1, 0, 0, 1, 0])).toBe(1.0);

    const rows = await runBoundedEvalExperiment({
      rows: [
        ["r1", 1],
        ["r2", -1],
        ["r3", 2],
      ],
      evaluator: async (val) => (val >= 0 ? [1.0, true] : [0.0, false]),
      maxConcurrency: 2,
    });
    expect(rows.map((r) => r.row_id)).toEqual(["r1", "r2", "r3"]);
    expect(rows.map((r) => r.passed)).toEqual([true, false, true]);

    expect(
      computeSuspectScore({ proximity: 1.0, frequency: 0.5, bridge: 0.5, role: 1.0 }),
    ).toBe(0.75);

    const keep = evaluateHarnessGapAndRatchet({
      l1Score: 0.95,
      l2Score: 0.92,
      l3Score: 0.9,
      baselineL3Score: 0.88,
    });
    expect(keep.harness_gap).toBe(0.05);
    expect(keep.ratchet_decision).toBe("KEEP");

    const revert = evaluateHarnessGapAndRatchet({
      l1Score: 0.95,
      l2Score: 0.9,
      l3Score: 0.8,
      baselineL3Score: 0.88,
    });
    expect(revert.ratchet_decision).toBe("REVERT");
  });

  it("validates production delivery bundle and 2-job security-split CI redlines", () => {
    const dockerfile = fs.readFileSync(path.join(REPO_ROOT, "Dockerfile"), "utf8");
    expect(dockerfile).toContain("USER 10001:10001");
    expect(dockerfile).toContain("npm ci");
    expect(dockerfile).toContain("package-lock.json");
    expect(dockerfile).toContain("pg@^8.15.0");
    expect(dockerfile).toContain("ioredis@^5.6.1");
    expect(dockerfile).toContain("/data");

    const nginx = fs.readFileSync(path.join(REPO_ROOT, "deploy/nginx.conf"), "utf8");
    expect(nginx).toContain("proxy_buffering off;");
    expect(nginx).toContain("X-Accel-Buffering no");

    const k8s = fs.readFileSync(path.join(REPO_ROOT, "deploy/k8s.yaml"), "utf8");
    expect(k8s).toContain("meowflow-secrets");
    expect(k8s).toContain("readOnlyRootFilesystem: true");
    expect(k8s).toContain("NetworkPolicy");

    const ci = fs.readFileSync(path.join(REPO_ROOT, ".github/workflows/ci.yml"), "utf8");
    expect(ci).toContain('RUN_LIVE_API_CALLS: "false"');
    expect(ci).toContain("offline-verify:");
    expect(ci).toContain("publish-release:");
    expect(fs.existsSync(path.join(REPO_ROOT, "deploy/runbooks/incident_response.md"))).toBe(true);
    expect(fs.existsSync(path.join(REPO_ROOT, "evals/promptfooconfig.yaml"))).toBe(true);
  });
});
